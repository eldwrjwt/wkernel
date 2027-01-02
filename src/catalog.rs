//! What Windows keeps of a file and the host's directories have no place for: attributes such as
//! hidden or system, the short name, and the security descriptor. What an image came with is in a table, which
//! `scripts/files.py` makes and docs/running.md describes; all processes share the mapping of it.
//!
//! Attributes that were set since are with the host's file, in `user.DOSATTRIB`, and count more.
//! That is the extended attribute of Samba, in the text form that its documentation has, so that
//! a share of the same directory agrees. Short names go by the path only: a file that is made
//! anew gets the same one, and a file that moves loses it.
use crate::{fs::{Host, Metadata}, nt::reparse, status::*};
use std::{
    ffi::CStr,
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Component, Path},
    sync::OnceLock,
};

pub const READ_ONLY: u32 = 1;
pub const HIDDEN: u32 = 2;
pub const SYSTEM: u32 = 4;
pub const ARCHIVE: u32 = 0x20;
pub const NORMAL: u32 = 0x80;
pub const REPARSE_POINT: u32 = 0x400;
/// What programs can set: also temporary, offline, not for the index, and what is to be kept of
/// files in a cloud.
pub const SETTABLE: u32 = READ_ONLY | HIDDEN | SYSTEM | ARCHIVE | 0x18_3100;

const NAME: &CStr = c"user.DOSATTRIB";
const SECURITY: &CStr = c"user.wkernel.security";
/// The most that Linux keeps in an attribute.
const MOST: usize = 65536;

/// The attributes as text: `0x` and a hexadecimal number, perhaps with a zero behind it. Anything
/// else is as good as nothing.
fn parse(text: &[u8]) -> Option<u32> {
    let digits = text.strip_suffix(b"\0").unwrap_or(text).strip_prefix(b"0x")?;
    let digits = std::str::from_utf8(digits).ok().filter(|d| d.bytes().all(|b| b.is_ascii_hexdigit()))?;
    u32::from_str_radix(digits, 16).ok()
}

const MAGIC: &[u8; 8] = b"wkfiles1";
const HEADER: usize = 24;
const ENTRY: usize = 32;

/// A header, then entries in the order of the hashes of their paths, then descriptors.
struct Table<'a> {
    entries: &'a [[u8; ENTRY]],
    all: &'a [u8],
}

#[derive(Debug, PartialEq)]
struct Entry<'a> {
    attributes: u32,
    short: &'a str,
    /// As Windows lays it out in one piece, or nothing.
    descriptor: &'a [u8],
}

fn number(b: &[u8]) -> u64 {
    b.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b))
}

/// FNV-1a.
fn hash(path: &str) -> u64 {
    path.bytes().fold(0xCBF2_9CE4_8422_2325, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01B3))
}

impl<'a> Table<'a> {
    fn new(b: &'a [u8]) -> Option<Table<'a>> {
        if b.get(..8)? != MAGIC || number(b.get(16..HEADER)?) != b.len() as u64 {
            return None;
        }
        let entries = b[HEADER..].as_chunks().0;
        Some(Table { entries: entries.get(..number(&b[8..12]) as usize)?, all: b })
    }

    /// Takes a path from the root, in lower case and with slashes.
    fn find(&self, path: &str) -> Option<Entry<'a>> {
        let h = hash(path);
        let e = &self.entries[self.entries.binary_search_by_key(&h, |e| number(&e[..8])).ok()?];
        let short = e[16..28].split(|b| *b == 0).next()?;
        Some(Entry {
            attributes: number(&e[8..12]) as u32 & SETTABLE,
            short: std::str::from_utf8(short).ok()?,
            descriptor: self.descriptor(number(&e[12..16]) as usize).unwrap_or_default(),
        })
    }

    /// The bytes of a descriptor, which are numbered from 1.
    fn descriptor(&self, number_of: usize) -> Option<&'a [u8]> {
        let places = self.all.get(HEADER + ENTRY * self.entries.len()..)?.as_chunks::<8>().0;
        let place = places.get(..number(&self.all[12..16]) as usize)?.get(number_of.checked_sub(1)?)?;
        let (at, n) = (number(&place[..4]) as usize, number(&place[4..]) as usize);
        self.all.get(at..at.checked_add(n)?)
    }
}

static TABLE: OnceLock<Table> = OnceLock::new();

pub fn load(path: &Path) -> Result<()> {
    let bad = |_| OBJECT_NAME_NOT_FOUND;
    let f = std::fs::File::open(path).map_err(bad)?;
    let n = f.metadata().map_err(bad)?.len() as usize;
    let at = unsafe { libc::mmap(std::ptr::null_mut(), n, libc::PROT_READ, libc::MAP_SHARED, f.as_raw_fd(), 0) };
    if at == libc::MAP_FAILED {
        return Err(host_error());
    }
    let t = Table::new(unsafe { std::slice::from_raw_parts(at.cast(), n) }).ok_or(FILE_INVALID)?;
    _ = TABLE.set(t);
    Ok(())
}

/// What came with a file of the image.
fn original(host: &Host) -> Option<Entry<'static>> {
    entry(&host.in_image()?)
}

fn entry(below_root: &Path) -> Option<Entry<'static>> {
    let table = TABLE.get()?;
    let mut path = String::new();
    for c in below_root.components() {
        let Component::Normal(c) = c else { return None };
        path.push('/');
        path.push_str(&c.to_str()?.to_lowercase());
    }
    table.find(if path.is_empty() { "/" } else { &path })
}

/// The short name of a file, if it has one besides its own. All of them have a `~`. It goes by
/// the name and not with the file.
pub fn short(host: &Host) -> &'static str {
    host.on_drive().and_then(entry).map_or("", |e| e.short)
}

/// The security descriptor that a file came with, in one piece.
pub fn original_security(host: &Host) -> Option<&'static [u8]> {
    original(host).map(|e| e.descriptor).filter(|d| !d.is_empty())
}

/// The one that it was given since.
pub fn own_security(at: &Host) -> Option<Vec<u8>> {
    at.attribute(SECURITY, MOST).ok()
}

pub fn set_security(at: &Host, m: &Metadata, data: &[u8]) -> io::Result<()> {
    // Linux wants write access even of the owner.
    let locked = m.mode() & 0o200 == 0;
    if locked {
        at.set_mode(m.mode() & 0o7777 | 0o200)?;
    }
    let done = at.set_attribute(SECURITY, data);
    if locked {
        at.set_mode(m.mode() & 0o7777)?;
    }
    done
}

fn own(at: &Host) -> Option<u32> {
    at.attribute(NAME, 16).ok().and_then(|b| parse(&b))
}

/// The attributes of a file without any of its own.
fn default(host: impl Fn() -> Host, dir: bool) -> u32 {
    let entry = TABLE.get().and_then(|_| original(&host()));
    entry.map_or(if dir { 0 } else { ARCHIVE }, |e| e.attributes)
}

/// The attributes of a file that can be reached by `at`, without what the host knows itself.
/// `host` tells its name, which takes a look that is not always needed.
pub fn of_open(at: &Host, host: impl Fn() -> Host, m: &Metadata) -> u32 {
    let own = own(at);
    let point = m.is_file() && reparse::is_one(at, m, own.unwrap_or(0) & REPARSE_POINT != 0);
    own.map_or_else(|| default(host, m.is_dir()), |a| a & SETTABLE)
        | if m.mode() & 0o222 == 0 { READ_ONLY } else { 0 }
        | if point { REPARSE_POINT } else { 0 }
}

pub fn of(host: &Host, m: &Metadata) -> u32 {
    of_open(host, || host.clone(), m)
}

/// Gives a file these attributes.
pub fn change(at: &Host, host: impl Fn() -> Host, m: &Metadata, to: u32) -> io::Result<()> {
    if of_open(at, host, m) == to {
        return Ok(());
    }
    reparse::renew(at, m)?;
    if to & READ_ONLY == 0 && m.mode() & 0o222 == 0 {
        at.set_mode(m.mode() & 0o6777 | 0o200)?;
    }
    write(at, to)
}

/// Gives a file that was just made these attributes.
pub fn made(host: &Host, dir: bool, to: u32) -> io::Result<()> {
    if default(|| host.clone(), dir) == to { Ok(()) } else { write(host, to) }
}

fn write(at: &Host, attributes: u32) -> io::Result<()> {
    at.set_attribute(NAME, format!("{:#x}", if attributes == 0 { NORMAL } else { attributes }).as_bytes())
}

/// Called before a file or directory gets another name. The table goes by names, so what it says
/// of the old one is written down, and what it says of the new one must not count.
pub fn moves(from: &Host, to: &Host) -> io::Result<()> {
    let m = from.own_metadata()?;
    if from.is_of_image() {
        // It is still known where that has it.
        return Ok(());
    }
    if m.is_symlink() || original(from).is_none() && original(to).is_none() {
        return Ok(());
    }
    if own(from).is_none() {
        let attributes = of(from, &m);
        reparse::renew(from, &m)?;
        write(from, attributes)?;
    }
    if let (Some(d), Err(_)) = (original_security(from), from.attribute(SECURITY, MOST)) {
        set_security(from, &from.metadata()?, d)?;
    }
    if m.is_dir() {
        for name in from.names()? {
            moves(&from.join(&name), &to.join(&name))?;
        }
    }
    Ok(())
}

/// Writes down what the table says of a file of the image with `to`, which will not be known
/// as its copy.
pub fn carry(image: &Path, to: &Host) -> io::Result<()> {
    let Some(e) = entry(image) else { return Ok(()) };
    let m = to.own_metadata()?;
    if own(to).is_none() {
        write(to, e.attributes | if m.mode() & 0o222 == 0 { READ_ONLY } else { 0 })?;
    }
    if !e.descriptor.is_empty() && to.attribute(SECURITY, MOST).is_err() {
        set_security(to, &m, e.descriptor)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(files: &[(&str, u32, &str)]) -> Vec<u8> {
        let mut all: Vec<_> = files.iter().map(|(p, a, s)| (hash(p), *a, *s)).collect();
        all.sort();
        let mut b = MAGIC.to_vec();
        b.extend((all.len() as u32).to_le_bytes());
        b.extend([0; 4]);
        // One descriptor of five bytes, which all have.
        let places = HEADER + ENTRY * all.len();
        b[12..].copy_from_slice(&1u32.to_le_bytes());
        b.extend(((places + 13) as u64).to_le_bytes());
        for (h, a, s) in all {
            b.extend(h.to_le_bytes());
            b.extend(a.to_le_bytes());
            b.extend(1u32.to_le_bytes());
            b.extend(s.as_bytes());
            b.resize(b.len() + 16 - s.len(), 0);
        }
        b.extend([places as u32 + 8, 5].map(u32::to_le_bytes).as_flattened());
        b.extend(b"owner");
        b
    }

    #[test]
    fn a_table_is_searched_by_path() {
        let b = table(&[("/", 0x16, ""), ("/program files", 0x11, "PROGRA~1"), ("/a", 0x80, ""), ("/b.longer", 0x26, "B23456~1.LON")]);
        let t = Table::new(&b).unwrap();
        assert_eq!(t.find("/"), Some(Entry { attributes: HIDDEN | SYSTEM, short: "", descriptor: b"owner" }));
        assert_eq!(t.find("/program files"), Some(Entry { attributes: READ_ONLY, short: "PROGRA~1", descriptor: b"owner" }));
        assert_eq!(t.find("/a"), Some(Entry { attributes: 0, short: "", descriptor: b"owner" }));
        assert_eq!(t.find("/b.longer").unwrap().short, "B23456~1.LON");
        assert_eq!(t.find("/c"), None);
        assert!(Table::new(&b[..b.len() - 1]).is_none() && Table::new(b"wkfiles1").is_none());
    }

    #[test]
    fn text_of_attributes() {
        assert_eq!(parse(b"0x26"), Some(0x26));
        assert_eq!(parse(b"0x2A\0"), Some(0x2A));
        for bad in [&b""[..], b"\0", b"26", b"0x", b"0x+2", b"0x2 ", b"0x2\0\0", b"0x123456789", b"0x\xFF", b"\0\0\x04\0"] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn what_was_changed_is_kept_with_the_file() {
        let file = Host::temporary(&format!("wkernel-catalog-{}", std::process::id()));
        file.store(b"").unwrap();
        let m = || file.metadata().unwrap();
        assert_eq!(of(&file, &m()), ARCHIVE);
        for a in [HIDDEN | SYSTEM, 0, READ_ONLY] {
            change(&file, || file.clone(), &m(), a).unwrap();
            assert_eq!(of(&file, &m()), a);
        }
        assert_eq!(file.attribute(NAME, 16).unwrap(), b"0x1");
        for bad in [&b"zz"[..], &[0x30; 300]] {
            file.set_attribute(NAME, bad).unwrap();
            assert_eq!(of(&file, &m()), ARCHIVE);
        }
        file.set_mode(0o444).unwrap();
        assert_eq!(of(&file, &m()), ARCHIVE | READ_ONLY);
        change(&file, || file.clone(), &m(), HIDDEN).unwrap();
        assert_eq!(of(&file, &m()), HIDDEN);
        file.remove().unwrap();
    }
}

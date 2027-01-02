//! The security descriptors of files. They are with the host's file, or else in the table that the
//! image came with, both in one piece as Windows lays them out. A file without one shows what
//! its directory hands on, or if that has none either, what its caller would give a new object.
use super::{
    access::MAXIMUM_ALLOWED,
    file, rights,
    rights::file as right,
    security::{self, Descriptor},
    token::{Token, effective},
};
use crate::{catalog, fs::{self, Host, Metadata}, kernel::kernel, lock::Mutex, ob::File, status::*};
use std::{
    collections::HashMap,
    io,
    os::unix::fs::MetadataExt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::*},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Owner, group, DACL and the whole SACL with its label.
const ALL: u32 = 0x1FF;

/// A descriptor in one piece, or nothing if nobody has said who may do what.
#[derive(Clone)]
enum Bytes {
    Image(&'static [u8]),
    Own(Arc<[u8]>),
    None,
}

impl Bytes {
    fn get(&self) -> Option<&[u8]> {
        match self {
            Bytes::Image(b) => Some(b),
            Bytes::Own(b) => Some(b),
            Bytes::None => None,
        }
    }
}

/// What was found for a file: by the host's number of it, with when the host changed it last, which a new
/// attribute does too.
struct Entry {
    changed: (i64, i64),
    bytes: Bytes,
}

/// The descriptors of files that were looked at, so that the host is asked once.
#[derive(Default)]
pub struct Seen {
    parts: [Mutex<HashMap<(u64, u64), Entry>>; 16],
    /// How often one was set.
    sets: AtomicU64,
}

impl Seen {
    const MOST: usize = 1024;

    fn part(&self, m: &Metadata) -> &Mutex<HashMap<(u64, u64), Entry>> {
        &self.parts[m.ino() as usize % self.parts.len()]
    }

    fn find(&self, m: &Metadata, look: impl FnOnce() -> Bytes) -> Bytes {
        let (key, changed) = ((m.dev(), m.ino()), (m.ctime(), m.ctime_nsec()));
        if let Some(e) = self.part(m).lock().get(&key).filter(|e| e.changed == changed) {
            return e.bytes.clone();
        }
        let sets = self.sets.load(Acquire);
        let bytes = look();
        let mut part = self.part(m).lock();
        // Somebody may have set one since.
        if self.sets.load(Acquire) == sets && is_settled(changed) {
            if part.len() >= Self::MOST {
                part.clear();
            }
            part.insert(key, Entry { changed, bytes: bytes.clone() });
        }
        bytes
    }

    /// What a directory hands on is also in the entries of others.
    fn forget(&self) {
        self.sets.fetch_add(1, AcqRel);
        self.parts.iter().for_each(|p| p.lock().clear());
    }
}

/// Whether another change would have another time. The host's clock for files goes in steps of up to 10 ms,
/// and a new file may have the number of one that has just gone.
fn is_settled((seconds, nanoseconds): (i64, i64)) -> bool {
    let changed = Duration::new(seconds.max(0) as u64, nanoseconds as u32);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    now.checked_sub(changed).is_some_and(|d| d > Duration::from_millis(20))
}

fn directory(host: &Host) -> Option<Host> {
    host.parent().filter(|_| host.on_drive().is_some())
}

fn bytes(host: &Host, m: &Metadata) -> Bytes {
    kernel().descriptors.find(m, || look(host, || host.clone(), m.is_dir()))
}

/// A file can be reached by `at`; `host` tells its name.
fn look(at: &Host, host: impl Fn() -> Host, dir: bool) -> Bytes {
    if let Some(own) = catalog::own_security(at) {
        return Bytes::Own(own.into());
    }
    let host = host();
    if let Some(b) = catalog::original_security(&host) {
        return Bytes::Image(b);
    }
    // It came by another way than through a program of the guest's.
    let above = directory(&host).and_then(|d| Some(bytes(&d, &d.metadata().ok()?)));
    let parent = above.as_ref().and_then(Bytes::get).and_then(Descriptor::parse);
    parent.map_or(Bytes::None, |p| {
        let given = Descriptor { owner: p.owner.clone(), group: p.group.clone(), ..Default::default() };
        let d = security::of_file(Some(given), Some(&p), dir, &Token::system());
        d.map_or(Bytes::None, |d| Bytes::Own(d.write(ALL).into()))
    })
}

fn of(at: &Host, host: impl Fn() -> Host, dir: bool) -> Option<Descriptor> {
    look(at, host, dir).get().and_then(Descriptor::parse)
}

/// What who copies files may do with them, by his privileges.
fn copier(token: &Token) -> u32 {
    security::copier(token, 0x12_0089 | right::EXECUTE, 0x12_0116 | rights::DELETE | rights::WRITE_DAC | rights::WRITE_OWNER)
}

/// What the directory of a file lets its caller do with that.
fn by_directory(host: &Host, token: &Token) -> u32 {
    let Some(d) = directory(host) else { return 0 };
    let Ok(m) = d.metadata() else { return 0 };
    let bytes = bytes(&d, &m);
    let has = bytes.get().map_or(!0, |b| security::ask("File", b, token, MAXIMUM_ALLOWED).unwrap_or(0));
    let gives = |of: u32, what: u32| if has & of != 0 { what } else { 0 };
    gives(right::READ_DATA, right::READ_ATTRIBUTES) | gives(right::DELETE_CHILD, rights::DELETE)
}

/// How a file is opened.
#[derive(Clone, Copy, Default)]
pub struct Way {
    /// Rights that it takes besides those that the handle gets.
    pub takes: u32,
    /// For a copy, or to put one back: then privileges count as well.
    pub backup: bool,
}

/// The rights of a handle to a file that the caller opens as `want`.
pub fn admit(host: &Host, m: &Metadata, want: u32, way: Way) -> Result<u32> {
    if crate::km::is_caller() {
        return Ok(security::spelled("File", want));
    }
    let token = effective();
    let r = judge(host, m, want, way, &token);
    security::settle_rights(security::FILES, r, || format!("file {host:?} for {want:#x}"), want)
}

fn judge(host: &Host, m: &Metadata, want: u32, way: Way, token: &Token) -> Result<u32> {
    security::may_act(token)?;
    let bytes = bytes(host, m);
    let Some(b) = bytes.get() else { return Ok(security::spelled("File", want)) };
    let (all, most) = (want & MAXIMUM_ALLOWED != 0, |rights| security::ask("File", b, token, rights));
    let asked = security::spelled("File", want & !MAXIMUM_ALLOWED);
    let need = asked | way.takes;
    if !all && let Ok(has) = most(need) {
        return Ok(has & asked);
    }
    let mut has = most(MAXIMUM_ALLOWED).unwrap_or(0) | if way.backup { copier(token) } else { 0 };
    if all || need & !has & !(right::READ_ATTRIBUTES | rights::DELETE) == 0 {
        has |= by_directory(host, token);
    }
    match need & !has {
        0 if all && has != 0 => Ok(has),
        0 if !all => Ok(asked),
        // It says what is wrong.
        _ => most(need | want & MAXIMUM_ALLOWED).and(Err(ACCESS_DENIED)),
    }
}

/// The rights of a handle to a file that the caller makes as `host`.
pub fn admit_new(host: &Host, dir: bool, want: u32, backup: bool) -> Result<u32> {
    let has = security::spelled("File", want);
    if crate::km::is_caller() {
        return Ok(has);
    }
    let add = if dir { right::APPEND_DATA } else { right::WRITE_DATA } | want & rights::SYSTEM_SECURITY;
    let token = effective();
    let r = match directory(host).map(|d| (d.metadata(), d)) {
        Some((Ok(m), d)) => security::may_act(&token).and_then(|()| match bytes(&d, &m).get() {
            Some(b) if !backup || copier(&token) & add != add => security::ask("File", b, &token, add).map(|_| has),
            _ => Ok(has),
        }),
        _ => Ok(has),
    };
    security::settle_rights(security::FILES, r, || format!("the directory, to make {host:?} in it"), want)
}

/// Whether the caller may pass through the directories to the file `path`, from `base` on. Nearly
/// everybody has the privilege to pass through all.
pub fn pass(path: &str, base: &str) -> Result<()> {
    let token = effective();
    if crate::km::is_caller() || security::passes(&token) {
        return Ok(());
    }
    let Some(rest) = fs::on_drive(path) else { return Ok(()) };
    let start = path.len() - rest.len();
    let base = if path.starts_with(base) { base.len().max(start) } else { start };
    // The root itself goes with its separator.
    let ends = path.match_indices('\\').filter(|(i, _)| *i >= start).map(|(i, _)| i.max(start + 1)).filter(|i| *i >= base);
    for end in ends {
        let Ok((host, Ok(m))) = fs::stat(&path[..end]) else { return Ok(()) };
        let r = security::may_act(&token).and_then(|()| match bytes(&host, &m).get() {
            Some(b) => security::ask("File", b, &token, right::EXECUTE),
            None => Ok(0),
        });
        security::settle_rights(security::FILES, r, || format!("the directory {host:?}, to pass through it"), 0)?;
    }
    Ok(())
}

/// The descriptor of a file that is to be made as `host`: `given` is the one in the guest's memory
/// that its maker wants, or zero. None if nothing says more than the defaults.
pub fn of_new(given: u64, host: &Host, dir: bool) -> Option<Descriptor> {
    let given = (given != 0).then(|| unsafe { Descriptor::read(given) });
    let above = host.parent().and_then(|p| Some(bytes(&p, &p.metadata().ok()?)));
    let parent = above.as_ref().and_then(Bytes::get).and_then(Descriptor::parse);
    security::of_file(given, parent.as_ref(), dir, &effective())
}

/// What the caller may do with a file, by what its descriptor says.
pub fn effective_access(host: &Host, m: &Metadata) -> u32 {
    bytes(host, m).get().map_or(0x1F_01FF, |b| security::ask("File", b, &effective(), MAXIMUM_ALLOWED).unwrap_or(0))
}

/// Gives a file that was just made its descriptor.
pub fn made(host: &Host, d: &Descriptor) -> io::Result<()> {
    catalog::set_security(host, &host.metadata()?, &d.write(ALL))?;
    kernel().descriptors.sets.fetch_add(1, AcqRel);
    Ok(())
}

/// What can have one: a file or directory of the guest, but no device of the host and nothing that
/// wkernel was started with.
fn place(f: &File) -> Option<(Host, Metadata)> {
    let m = file::stat(f).ok().filter(|m| !f.shared && !file::is_device(f) && (m.is_file() || m.is_dir()))?;
    Some((file::place_of(f), m))
}

pub fn get(f: &File) -> Option<Arc<Descriptor>> {
    let (at, m) = place(f)?;
    of(&at, || file::current(f).unwrap_or_default(), m.is_dir()).map(Arc::new)
}

/// Whether a file, which is `host` now, has this descriptor itself. What it has by its directory changes
/// with that, and when it is moved.
fn keeps(at: &Host, host: &Host, d: &[u8]) -> bool {
    let own = catalog::own_security(at);
    let now = own.as_deref().or_else(|| catalog::original_security(host));
    now.and_then(Descriptor::parse).is_some_and(|n| n.write(ALL) == d)
}

/// Keeps a descriptor with the file. False if it is none that can have one.
pub fn set(f: &File, d: &Descriptor) -> Result<bool> {
    let Some((at, m)) = place(f) else { return Ok(false) };
    let new = d.write(ALL);
    if keeps(&at, &file::current(f).unwrap_or_default(), &new) {
        // To write it again would cost a copy of the file, if it is the image's.
        return Ok(true);
    }
    catalog::set_security(&at, &m, &new).map_err(file::from_host)?;
    kernel().descriptors.forget();
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nt::token::sid;

    #[test]
    fn a_descriptor_stays_with_the_file() {
        // No directory above hands anything on.
        fs::set_root("/nowhere".as_ref());
        let file = Host::temporary(&format!("wkernel-security-{}", std::process::id()));
        let now = || of(&file, || file.clone(), false);
        file.store(b"").unwrap();
        assert!(now().is_none());
        let d = Descriptor { owner: sid(5, &[18]), group: sid(5, &[32, 544]), dacl: Some(vec![]), control: 0x1000, ..Default::default() };
        // Also with a file that may not be written to.
        file.set_mode(0o444).unwrap();
        assert!(!keeps(&file, &file, &d.write(ALL)));
        catalog::set_security(&file, &file.metadata().unwrap(), &d.write(ALL)).unwrap();
        assert!(keeps(&file, &file, &d.write(ALL)));
        assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o444);
        let back = now().unwrap();
        assert_eq!((&back.owner, &back.group, &back.dacl, &back.sacl, back.control), (&d.owner, &d.group, &d.dacl, &None, 0x1000));
        file.remove().unwrap();
    }

    #[test]
    fn a_file_is_looked_at_once() {
        let file = Host::temporary(&format!("wkernel-seen-{}", std::process::id()));
        file.store(b"").unwrap();
        let seen = Seen::default();
        let looks = std::cell::Cell::new(0);
        let find = |m: &Metadata| {
            let look = || {
                looks.set(looks.get() + 1);
                Bytes::Own([1].into())
            };
            assert_eq!(seen.find(m, look).get(), Some(&[1][..]));
            looks.get()
        };
        let m = file.metadata().unwrap();
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!((find(&m), find(&m)), (1, 1));
        seen.forget();
        assert_eq!((find(&m), find(&m)), (2, 2));
        // With another attribute the host has another time of change for it.
        while file.metadata().unwrap().ctime_nsec() == m.ctime_nsec() {
            file.set_mode(0o600).unwrap();
        }
        assert_eq!(find(&file.metadata().unwrap()), 3);
        file.remove().unwrap();
    }

    #[test]
    fn a_change_just_now_is_not_settled() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        assert!(is_settled((now - 1, 0)));
        assert!(!is_settled((now + 60, 0)));
    }
}

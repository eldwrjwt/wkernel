//! Reparse points: data by which whoever opens a file is to find something else. They are in an
//! extended attribute of the host's file, the one that Samba uses, and the attributes of the file
//! tell of them; see catalog.rs.
//!
//! Links are the host's: those are followed, and making one this way is refused.
use super::{Cx, file::metadata};
use crate::{catalog, ob::File, status::*, vm};
use std::{
    ffi::{CStr, CString},
    fs::{Metadata, Permissions},
    io,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
    },
    path::Path,
};

const SET: u32 = 0x9_00A4;
const GET: u32 = 0x9_00A8;
const DELETE: u32 = 0x9_00AC;

const NAME: &CStr = c"user.SmbReparse";
/// The name in directories from before, where the sticky bit told of it.
const OLD: &CStr = c"user.wkernel.reparse";
/// The most that a reparse point may have.
const MOST: usize = 16 * 1024;
/// A tag and the length of what follows; those that are not Microsoft's have a GUID as well.
const HEADER: usize = 8;
const GUID: usize = 16;
const MICROSOFT: u32 = 1 << 31;
/// The file stands for another name: a link.
const SURROGATE: u32 = 1 << 29;

fn is_old(m: &Metadata) -> bool {
    m.is_file() && m.mode() & libc::S_ISVTX != 0
}

/// Whether a file is one; `said` is whether its own attributes say so.
pub fn is_one(host: &Path, m: &Metadata, said: bool) -> bool {
    (said || is_old(m)) && get(host).is_ok()
}

/// The tag of a file, zero if it has none.
pub fn tag(host: &Path, attributes: u32) -> u32 {
    if attributes & catalog::REPARSE_POINT == 0 {
        return 0;
    }
    get(host).ok().and_then(|d| d.first_chunk().copied()).map_or(0, u32::from_le_bytes)
}

fn get(host: &Path) -> io::Result<Vec<u8>> {
    catalog::get(host, NAME, MOST).or_else(|_| catalog::get(host, OLD, MOST))
}

/// The attributes come last, so that a file that says it is one has data.
fn set(host: &Path, m: &Metadata, data: &[u8]) -> io::Result<()> {
    let attributes = catalog::of(host, m);
    renew(host, m)?;
    catalog::set(host, NAME, data)?;
    catalog::change(host, || host.into(), &host.metadata()?, attributes | catalog::REPARSE_POINT)
}

fn remove(host: &Path, m: &Metadata) -> io::Result<()> {
    catalog::change(host, || host.into(), m, catalog::of(host, m) & !catalog::REPARSE_POINT)?;
    take(host, NAME)
}

/// Called before the attributes of a file are written: what it has in the old way gets the name of
/// now.
pub fn renew(at: &Path, m: &Metadata) -> io::Result<()> {
    if !is_old(m) {
        return Ok(());
    }
    if let (Err(_), Ok(data)) = (catalog::get(at, NAME, MOST), catalog::get(at, OLD, MOST)) {
        catalog::set(at, NAME, &data)?;
        take(at, OLD)?;
    }
    std::fs::set_permissions(at, Permissions::from_mode(m.mode() & 0o6777))
}

fn take(at: &Path, name: &CStr) -> io::Result<()> {
    let path = CString::new(at.as_os_str().as_bytes())?;
    match unsafe { libc::removexattr(path.as_ptr(), name.as_ptr()) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// The tag of what a caller gives, if its length is right.
fn check(data: &[u8]) -> Result<u32> {
    let head: [u8; HEADER] = *data.first_chunk().ok_or(IO_REPARSE_DATA_INVALID)?;
    let (tag, len) = (u32::from_le_bytes([head[0], head[1], head[2], head[3]]), u16::from_le_bytes([head[4], head[5]]));
    let fixed = if tag & MICROSOFT != 0 { HEADER } else { HEADER + GUID };
    if data.len() > MOST || data.len() != fixed + usize::from(len) {
        return Err(IO_REPARSE_DATA_INVALID);
    }
    // Zero and one are reserved.
    if tag & 0xFFFF < 2 && tag & MICROSOFT == 0 { Err(IO_REPARSE_TAG_INVALID) } else { Ok(tag) }
}

/// A control that is about reparse points: the status and how much is returned.
pub fn control(cx: &Cx, f: &File, access: u32) -> Option<Result<(Status, u64)>> {
    let code = cx.d(5);
    matches!(code, SET | GET | DELETE).then(|| perform(cx, f, access, code))
}

fn perform(cx: &Cx, f: &File, access: u32, code: u32) -> Result<(Status, u64)> {
    let failed = |e: io::Error| from_errno(e.raw_os_error().unwrap_or(0));
    let m = metadata(&f.host)?;
    let is_one = catalog::of(&f.host, &m) & catalog::REPARSE_POINT != 0;
    let old = || if is_one { get(&f.host).map_err(failed) } else { Err(NOT_A_REPARSE_POINT) };
    if code == GET {
        let (old, room) = (old()?, cx.d(9) as usize);
        if room < HEADER {
            return Err(BUFFER_TOO_SMALL);
        }
        let n = old.len().min(room);
        unsafe { vm::store(cx.a(8), &old[..n]) };
        return Ok((if n < old.len() { BUFFER_OVERFLOW } else { SUCCESS }, n as u64));
    }
    /// To write data or attributes, or a right that includes them.
    const WRITE: u32 = 0x5200_0102;
    if access & WRITE == 0 {
        return Err(ACCESS_DENIED);
    }
    let n = cx.d(7) as usize;
    if cx.a(6) == 0 || n > MOST + HEADER + GUID {
        return Err(IO_REPARSE_DATA_INVALID);
    }
    let data = unsafe { vm::bytes(cx.a(6), n) };
    let tag = check(&data)?;
    if code == SET && (!m.is_file() || tag & SURROGATE != 0) {
        gap!("reparse point {tag:#x} for {}", f.path);
        return Err(NOT_SUPPORTED);
    }
    if (code == DELETE || is_one) && !old()?.starts_with(&tag.to_le_bytes()) {
        return Err(IO_REPARSE_TAG_MISMATCH);
    }
    let done = if code == SET { set(&f.host, &m, &data) } else { remove(&f.host, &m) };
    done.map_err(failed)?;
    Ok((SUCCESS, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_have_the_length_that_they_say() {
        let data = |tag: u32, len: u16, n: usize| [&tag.to_le_bytes()[..], &len.to_le_bytes(), &[0; 2], &vec![7; n]].concat();
        assert_eq!(check(&data(0x8000_001B, 5, 5)), Ok(0x8000_001B));
        assert_eq!(check(&data(0x8000_001B, 5, 4)), Err(IO_REPARSE_DATA_INVALID));
        assert_eq!(check(&data(0x1234, 5, 5)), Err(IO_REPARSE_DATA_INVALID));
        assert_eq!(check(&data(0x1234, 5, 21)), Ok(0x1234));
        assert_eq!(check(&data(1, 0, 16)), Err(IO_REPARSE_TAG_INVALID));
        assert_eq!(check(&[0; 7]), Err(IO_REPARSE_DATA_INVALID));
    }

    #[test]
    fn a_file_is_one_until_the_point_is_removed() {
        let file = std::env::temp_dir().join(format!("wkernel-reparse-{}", std::process::id()));
        std::fs::write(&file, b"").unwrap();
        let m = || metadata(&file).unwrap();
        let tag = || tag(&file, catalog::of(&file, &m()));
        assert_eq!(tag(), 0);
        let data = [0x1B, 0, 0, 0x80, 1, 0, 0, 0, 9];
        set(&file, &m(), &data).unwrap();
        assert_eq!(tag(), 0x8000_001B);
        assert_eq!(get(&file).unwrap(), data);
        assert_eq!(catalog::get(&file, c"user.DOSATTRIB", 16).unwrap(), b"0x420");
        remove(&file, &m()).unwrap();
        assert!(tag() == 0 && get(&file).is_err());
        assert_eq!(catalog::of(&file, &m()), catalog::ARCHIVE);

        // The attributes alone do not make one.
        catalog::set(&file, c"user.DOSATTRIB", b"0x400").unwrap();
        assert_eq!(catalog::of(&file, &m()), 0);
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn the_old_name_is_read_until_something_changes() {
        let file = std::env::temp_dir().join(format!("wkernel-reparse-old-{}", std::process::id()));
        std::fs::write(&file, b"").unwrap();
        let m = || metadata(&file).unwrap();
        let data = [0x1B, 0, 0, 0x80, 1, 0, 0, 0, 9];
        catalog::set(&file, OLD, &data).unwrap();
        assert_eq!(catalog::of(&file, &m()), catalog::ARCHIVE);
        std::fs::set_permissions(&file, Permissions::from_mode(0o1644)).unwrap();
        let point = catalog::ARCHIVE | catalog::REPARSE_POINT;
        assert_eq!((catalog::of(&file, &m()), tag(&file, point)), (point, 0x8000_001B));
        assert!(catalog::get(&file, NAME, MOST).is_err());

        let point = catalog::HIDDEN | catalog::REPARSE_POINT;
        catalog::change(&file, || file.clone(), &m(), point).unwrap();
        assert_eq!((catalog::of(&file, &m()), tag(&file, point)), (point, 0x8000_001B));
        assert_eq!(catalog::get(&file, NAME, MOST).unwrap(), data);
        assert!(catalog::get(&file, OLD, MOST).is_err() && !is_old(&m()));
        std::fs::remove_file(&file).unwrap();
    }
}

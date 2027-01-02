//! Files are host files, by descriptor. What the host has no notion of gets a fixed answer:
//! no alternate streams, no extended attributes.
use super::{
    Attributes, Blob, Cx, Handler, afd, condrv, device_security, devquery, file_security,
    input,
    io::{self, Call, Device, Request},
    memory::Landing,
    pipe, put, put_status, redirector, reparse, reply,
    access::MAXIMUM_ALLOWED,
    rights::{self, file as right},
    security::spelled,
    ustr, watch,
};
use crate::{
    catalog,
    fs,
    kernel::kernel,
    lock::Mutex,
    ob::{self, File, Object},
    status::*,
    vm,
};
use std::{
    collections::{HashMap, HashSet},
    ffi::CString,
    fs::Metadata,
    hash::{Hash, Hasher},
    io::ErrorKind,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering::{Acquire, Relaxed, Release}},
    },
};

const ATTR_DIRECTORY: u32 = 0x10;

pub const TABLE: &[(&str, Handler)] = &[
    ("NtCreateFile", |cx| match condrv::open(cx, cx.d(8), cx.d(6), (cx.a(9), cx.d(10)))? {
        Some(s) => Ok(s),
        None => match afd::open(cx, cx.d(8), (cx.a(9), cx.d(10)))? {
            Some(s) => Ok(s),
            None => open(cx, cx.d(5), cx.d(6), cx.d(7), cx.d(8)),
        },
    }),
    ("NtOpenFile", |cx| match condrv::open(cx, cx.d(5), cx.d(4), (0, 0))? {
        Some(s) => Ok(s),
        None => open(cx, 0, cx.d(4), 1, cx.d(5)),
    }),
    ("NtReadFile", |cx| transfer(cx, false)),
    ("NtWriteFile", |cx| transfer(cx, true)),
    ("NtReadFileScatter", |cx| segments(cx, false)),
    ("NtWriteFileGather", |cx| segments(cx, true)),
    ("NtCopyFileChunk", copy),
    ("NtFlushBuffersFile", |cx| flush(cx, 1)),
    ("NtFlushBuffersFileEx", |cx| flush(cx, 4)),
    ("NtLockFile", lock_file),
    ("NtUnlockFile", unlock_file),
    ("NtQueryInformationFile", query),
    ("NtSetInformationFile", set),
    ("NtQueryVolumeInformationFile", volume),
    ("NtQueryDirectoryFile", |cx| {
        io::at_once(cx, |cx| {
            let flags = u32::from(cx.d(10) & 0xFF != 0) | u32::from(cx.d(8) & 0xFF != 0) << 1;
            list(cx, flags)
        })
    }),
    ("NtQueryDirectoryFileEx", |cx| io::at_once(cx, |cx| list(cx, cx.d(8)))),
    ("NtQueryAttributesFile", |cx| {
        let (m, attributes) = by_name(cx.a(0))?;
        cx.put(1, <[u8; 40]>::try_from(basic(&m, attributes).0).unwrap());
        Ok(SUCCESS)
    }),
    ("NtQueryFullAttributesFile", |cx| {
        let (m, attributes) = by_name(cx.a(0))?;
        cx.put(1, <[u8; 56]>::try_from(network(&m, attributes).0).unwrap());
        Ok(SUCCESS)
    }),
    ("NtQueryInformationByName", |cx| {
        let (oa, iosb, buf, len, class) = (cx.a(0), cx.a(1), cx.a(2), cx.d(3), cx.d(4));
        let need = match class {
            STAT => 72,
            STAT_LX => 96,
            CASE => 4,
            STAT_BASIC => 104,
            // Those that only an open file has.
            4..=9 | 14 | 16..=18 | 21..=26 | 28 | 29 | 32..=35 | 41 | 43..=49 | 51 | 53..=55 | 58 | 59 | 62 | 67
            | 74..=76 | 82 => return Err(INVALID_PARAMETER),
            _ => return Err(INVALID_INFO_CLASS),
        };
        if len < need {
            return Err(INFO_LENGTH_MISMATCH);
        }
        match stat_by_name(oa, class) {
            Ok(b) => {
                unsafe { vm::store(buf, &b.0) };
                done(iosb, need.into())
            }
            Err(e) => {
                put_status(iosb, e, 0);
                Err(e)
            }
        }
    }),
    ("NtDeviceIoControlFile", |cx| {
        let (object, has) = opened(cx.a(0))?;
        for right in right::to_control(cx.d(5)) {
            needs(has, right)?;
        }
        match object {
            Object::Console(e) => condrv::control(cx, &e),
            Object::Socket(s) => {
                let r = afd::control(cx, &s);
                super::firewall::deliver();
                r
            }
            Object::Input(_) => io::at_once(cx, input::control),
            Object::Query(q) => devquery::control(cx, &q),
            Object::Software(m) => super::swdevice::control(cx, &m),
            Object::Filters(h) => super::wfp::control(cx, &h),
            _ => io::at_once(cx, control),
        }
    }),
    ("NtFsControlFile", |cx| {
        note!("file system control {:#x}", cx.d(5));
        let c = io::begin(cx)?;
        if let Object::Pipe(e) = c.object.clone() {
            return pipe::control(cx, c, &e);
        }
        if let Object::File(f) = c.object.clone()
            && let Some(result) = reparse::control(cx, &f, c.access)
        {
            return c.end(cx, result);
        }
        if matches!(&c.object, Object::File(f) if f.path.eq_ignore_ascii_case(REDIRECTOR)) {
            let result = redirector::control(cx);
            return c.end(cx, result);
        }
        Err(INVALID_DEVICE_REQUEST)
    }),
];

/// Fills an IO_STATUS_BLOCK for success.
fn done(iosb: u64, info: u64) -> Result<Status> {
    put_status(iosb, SUCCESS, info);
    Ok(SUCCESS)
}

fn flush(cx: &mut Cx, iosb: usize) -> Result<Status> {
    let iosb = cx.a(iosb);
    let (object, has) = opened(cx.a(0))?;
    match object {
        Object::Pipe(e) => pipe::flush(cx, &e, iosb),
        Object::Console(e) => condrv::flush(cx, &e, iosb),
        Object::File(_) => needs(has, right::WRITE).and_then(|()| done(iosb, 0)),
        _ => done(iosb, 0),
    }
}

/// The object of a handle, and the rights that it has.
fn opened(h: u64) -> Result<(Object, u32)> {
    let mut t = ob::tables();
    let h = t.handle(ob::holder(), h)?;
    Ok((t.object(h.id).clone(), h.access))
}

/// Whether a handle to a file has one of these rights, if there are any.
pub fn needs(has: u32, any: u32) -> Result<()> {
    if any != 0 && has & any == 0 { super::security::lacks("File", has, any) } else { Ok(()) }
}

const REDIRECTOR: &str = r"\device\lanmanredirector";

/// The terminal, or whatever else wkernel was started with.
fn started_with(path: &str) -> Option<i32> {
    [(r"\device\hostinput", 0), (r"\device\hostoutput", 1)].iter().find(|(n, _)| path.eq_ignore_ascii_case(n)).map(|x| x.1)
}

/// Devices that are host devices.
fn device(path: &str) -> Option<&'static str> {
    match path.to_ascii_lowercase().as_str() {
        r"\??\nul" | r"\device\null" | r"\dosdevices\nul" => Some("/dev/null"),
        r"\device\hostinput" => Some("/proc/self/fd/0"),
        r"\device\hostoutput" => Some("/proc/self/fd/1"),
        r"\device\cng" | r"\device\ksecdd" => Some("/dev/urandom"),
        r"\??\nsi" | r"\device\nsi" => Some("/dev/null"),
        r"\device\pcwdrv" | REDIRECTOR => Some("/dev/null"),
        r"\??\wmidatadevice" | r"\device\wmidatadevice" => Some("/dev/null"),
        r"\??\mountpointmanager" | r"\device\mountpointmanager" => Some("/dev/null"),
        // The plug and play manager.
        p if p.starts_with(r"\device\deviceapi\") => Some("/dev/null"),
        _ => None,
    }
}

/// Whether a device, the disk or a volume was opened, and not a file in one.
pub fn is_device(f: &File) -> bool {
    device(&f.path).is_some() || super::disk::is_disk(&f.path) || is_volume(&f.path)
}

pub(super) fn metadata(host: &Path) -> Result<Metadata> {
    host.metadata().map_err(|e| from_errno(e.raw_os_error().unwrap_or(0)))
}

/// Files take no part in transactions. Who has set one for the thread must not take for undone
/// later what is done at once.
fn no_transaction() -> Result<()> {
    const CURRENT: u64 = 0x17B8;
    // STATUS_RM_NOT_ACTIVE: the file system does not have them.
    const NOT_STARTED: Status = 0xC019_0005;
    let teb = crate::kernel::thread().teb;
    if teb == 0 || crate::km::is_caller() || unsafe { vm::read::<u64>(teb + CURRENT) } == 0 {
        return Ok(());
    }
    gap!("a file is used in a transaction");
    Err(NOT_STARTED)
}

fn by_name(oa: u64) -> Result<(Metadata, u32)> {
    no_transaction()?;
    let (_, m, attributes) = at_path(&path_of(oa)?)?;
    Ok((m, attributes))
}
fn path_of(oa: u64) -> Result<String> {
    let a = Attributes::read(oa);
    let full = a.full()?.ok_or(OBJECT_NAME_INVALID)?;
    let base = fs::by_letter(a.base(&full).into());
    let path = fs::by_letter(full);
    note!("path {path}");
    file_security::pass(&path, &base)?;
    Ok(path)
}
fn at_path(path: &str) -> Result<(PathBuf, Metadata, u32)> {
    let (host, m) = fs::stat(path)?;
    kernel().shares.check(&host, m.as_ref().ok())?;
    let m = m.map_err(from_host)?;
    file_security::admit(&host, &m, right::READ_ATTRIBUTES, Default::default())?;
    let attributes = shown(&m, catalog::of(&host, &m));
    Ok((host, m, attributes))
}

/// FILE_STAT_INFORMATION, FILE_STAT_LX_INFORMATION and FILE_STAT_BASIC_INFORMATION.
const STAT: u32 = 68;
const STAT_LX: u32 = 70;
const STAT_BASIC: u32 = 77;
const CASE: u32 = 71;

fn stat_by_name(oa: u64, class: u32) -> Result<Blob> {
    no_transaction()?;
    let path = path_of(oa)?;
    if device(&path).is_some() {
        return Err(INVALID_INFO_CLASS);
    }
    if is_volume(&path) {
        return Err(INVALID_PARAMETER);
    }
    let (host, m, attributes) = at_path(&path)?;
    if path.ends_with('\\') && !m.is_dir() {
        return Err(NOT_A_DIRECTORY);
    }
    // Windows 11 tells only of an open file whether case matters in its names.
    if class == CASE { Err(ACCESS_DENIED) } else { Ok(all_of(&host, &m, attributes, class)) }
}

fn all_of(host: &Path, m: &Metadata, attributes: u32, class: u32) -> Blob {
    let (alloc, size) = sizes(m);
    let b = times(m).into_iter().fold(Blob::default().q(m.ino()), Blob::q).q(alloc).q(size);
    let b = b.d(attributes).d(reparse::tag(host, attributes)).d(m.nlink() as u32);
    match class {
        // A disk, opened with the checks of its file system; then the ids, as FILE_ID_INFORMATION.
        STAT_BASIC => b.d(7).d(0x100).d(0).q(m.dev()).q(m.ino()).q(0),
        // Nothing of Linux is kept with a file.
        STAT_LX => b.d(file_security::effective_access(host, m)).zero(24),
        _ => b.d(file_security::effective_access(host, m)),
    }
}

/// Whether a path names the volume itself. Only with a backslash behind it is it the root
/// directory; the host has just the directory for both.
fn is_volume(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let name = [r"\??\", r"\dosdevices\", r"\device\"].iter().find_map(|d| p.strip_prefix(d));
    name.is_some_and(|n| matches!(n.as_bytes(), [b'a'..=b'z', b':']) || n == "harddiskvolume1")
}

const OPEN_REPARSE_POINT: u32 = 0x20_0000;

/// What NTFS keeps of the reparse points of a volume, in its root directory. Links of the
/// host are followed and do not show as reparse points, and those of files are not listed here,
/// so there are no entries.
const REPARSE_INDEX: &str = r"$Extend\$Reparse:$R:$INDEX_ALLOCATION";

type Key = (u64, u64);

#[derive(Default)]
struct ShareEntry {
    open: u32,
    readers: u32,
    writers: u32,
    deleters: u32,
    shared_read: u32,
    shared_write: u32,
    shared_delete: u32,
    /// Those that it is open by.
    names: Vec<Name>,
}

/// A name of a file, as its hash. It may be marked to be deleted: then nobody else opens it, and it
/// goes with the last that has the file open by it.
struct Name {
    hash: u64,
    open: u32,
    doomed: bool,
}

/// The files that are open, by `(dev, ino)` of the host.
#[derive(Default)]
pub struct Shares {
    files: Mutex<HashMap<Key, ShareEntry>>,
    /// How many names are marked.
    doomed: AtomicU32,
}

fn hash(name: &Path) -> u64 {
    let mut h = std::hash::DefaultHasher::new();
    name.as_os_str().as_bytes().hash(&mut h);
    h.finish()
}

impl Shares {
    /// Whether a file, or the directory it would be in, is marked to be deleted.
    fn check(&self, name: &Path, m: Option<&Metadata>) -> Result<()> {
        if self.doomed.load(Acquire) == 0 {
            return Ok(());
        }
        let up = || name.parent().and_then(|up| Some((up, up.metadata().ok()?)));
        let Some((name, m)) = m.map(|m| (name, m.clone())).or_else(up) else { return Ok(()) };
        let (files, name) = (self.files.lock(), hash(name));
        let marked = files.get(&(m.dev(), m.ino())).is_some_and(|e| e.names.iter().any(|n| n.doomed && n.hash == name));
        if marked { Err(DELETE_PENDING) } else { Ok(()) }
    }
}

#[derive(Clone, Copy)]
struct ShareMask {
    read: bool,
    write: bool,
    delete: bool,
    sr: bool,
    sw: bool,
    sd: bool,
}

impl ShareMask {
    fn from(access: u32, share: u32) -> Option<Self> {
        let read = access & 0xB000_0021 != 0;
        let write = access & 0x5000_0006 != 0;
        let delete = access & 0x1001_0000 != 0;
        if !(read || write || delete) {
            return None;
        }
        Some(Self {
            read,
            write,
            delete,
            sr: share & 1 != 0,
            sw: share & 2 != 0,
            sd: share & 4 != 0,
        })
    }
}

/// Held while a file handle stays open; dropping it removes its share counts.
pub struct Share {
    shares: &'static Shares,
    key: Key,
    /// None if it reads and writes only attributes, which hinders nobody.
    mask: Option<ShareMask>,
    /// Which of the names it is open by.
    name: usize,
}

impl Share {
    fn is_for(&self, m: &Metadata) -> bool {
        self.key == (m.dev(), m.ino())
    }

    fn acquire(shares: &'static Shares, m: &Metadata, name: &Path, mask: Option<ShareMask>) -> Result<Share> {
        let (key, hash) = ((m.dev(), m.ino()), hash(name));
        let mut all = shares.files.lock();
        if let Some(e) = all.get(&key) {
            if e.names.iter().any(|n| n.doomed && n.hash == hash) {
                return Err(DELETE_PENDING);
            }
            if let Some(mask) = mask
                && e.open > 0
                && ((mask.read && e.shared_read < e.open)
                    || (mask.write && e.shared_write < e.open)
                    || (mask.delete && e.shared_delete < e.open)
                    || (!mask.sr && e.readers > 0)
                    || (!mask.sw && e.writers > 0)
                    || (!mask.sd && e.deleters > 0))
            {
                return Err(SHARING_VIOLATION);
            }
        }
        let e = all.entry(key).or_default();
        if let Some(mask) = mask {
            e.open += 1;
            e.readers += u32::from(mask.read);
            e.writers += u32::from(mask.write);
            e.deleters += u32::from(mask.delete);
            e.shared_read += u32::from(mask.sr);
            e.shared_write += u32::from(mask.sw);
            e.shared_delete += u32::from(mask.sd);
        }
        let name = e.names.iter().position(|n| n.hash == hash).or_else(|| e.names.iter().position(|n| n.open == 0));
        let name = name.unwrap_or(e.names.len());
        match e.names.get_mut(name) {
            Some(n) => *n = Name { hash, open: n.open + 1, ..*n },
            None => e.names.push(Name { hash, open: 1, doomed: false }),
        }
        Ok(Share { shares, key, mask, name })
    }

    /// What `f` makes of the name. It may be there twice, if somebody opened the file by its new name
    /// while it was renamed.
    fn with<R>(&self, f: impl FnOnce(&mut [&mut Name]) -> R) -> R {
        let mut all = self.shares.files.lock();
        let names = &mut all.get_mut(&self.key).expect("open files are listed").names;
        let hash = names[self.name].hash;
        f(&mut names.iter_mut().filter(|n| n.hash == hash).collect::<Vec<_>>())
    }

    fn doom(&self, on: bool) {
        self.with(|names| {
            for n in names.iter_mut().filter(|n| n.doomed != on) {
                n.doomed = on;
                if on { self.shares.doomed.fetch_add(1, Release) } else { self.shares.doomed.fetch_sub(1, Release) };
            }
        });
    }

    fn is_doomed(&self) -> bool {
        self.with(|names| names.iter().any(|n| n.doomed))
    }

    fn rename(&self, to: &Path) {
        let mut all = self.shares.files.lock();
        all.get_mut(&self.key).expect("open files are listed").names[self.name].hash = hash(to);
    }

    /// How many names of the file are marked.
    fn marked(&self) -> u32 {
        let all = self.shares.files.lock();
        let marked = all.get(&self.key).map(|e| e.names.iter().filter(|n| n.doomed).map(|n| n.hash).collect::<HashSet<_>>());
        marked.map_or(0, |m| m.len() as u32)
    }

    /// Whether the name is to go now that this one closes it: with the last, or at once.
    fn goes(&self, at_once: bool) -> bool {
        self.with(|names| names.iter().any(|n| n.doomed) && (at_once || names.iter().map(|n| n.open).sum::<u32>() == 1))
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        if self.goes(false) {
            self.doom(false);
        }
        let mut all = self.shares.files.lock();
        let Some(e) = all.get_mut(&self.key) else { return };
        e.names[self.name].open -= 1;
        if let Some(mask) = self.mask {
            e.open -= 1;
            e.readers -= u32::from(mask.read);
            e.writers -= u32::from(mask.write);
            e.deleters -= u32::from(mask.delete);
            e.shared_read -= u32::from(mask.sr);
            e.shared_write -= u32::from(mask.sw);
            e.shared_delete -= u32::from(mask.sd);
        }
        if e.names.iter().all(|n| n.open == 0) {
            all.remove(&self.key);
        }
    }
}

const DELETE_ON_CLOSE: u32 = 0x1000;
/// FILE_OPEN_FOR_BACKUP_INTENT
const BACKUP: u32 = 0x4000;
/// The rights to replace a file by an empty one.
const OVERWRITE: u32 = right::WRITE_DATA | 0x10 | right::WRITE_ATTRIBUTES;

/// Whether a file that is there may be opened, as far as its attributes have a say in it:
/// what is read-only is not written to, and who replaces a hidden or system file has to know that
/// it is one.
fn allowed(now: u32, given: u32, write: bool, replace: bool, options: u32) -> Result<()> {
    let special = now & (catalog::HIDDEN | catalog::SYSTEM);
    match now & catalog::READ_ONLY != 0 {
        true if write => Err(ACCESS_DENIED),
        true if options & DELETE_ON_CLOSE != 0 => Err(CANNOT_DELETE),
        _ if replace && given & special != special => Err(ACCESS_DENIED),
        _ => Ok(()),
    }
}

fn open(cx: &mut Cx, given: u32, share_access: u32, disposition: u32, options: u32) -> Result<Status> {
    if let Some(s) = pipe::open(cx, disposition, options)? {
        return Ok(s);
    }
    no_transaction()?;
    let access = cx.d(1);
    let a = Attributes::read(cx.a(2));
    let full = a.full()?.ok_or(OBJECT_NAME_INVALID)?;
    let base = fs::by_letter(a.base(&full).into());
    let path = fs::by_letter(full);
    note!("path {path}");
    if let Some(s) = input::open(cx, &path, options)? {
        return Ok(s);
    }
    if let Some(s) = devquery::open(cx, &path, options)? {
        return Ok(s);
    }
    if let Some(s) = super::swdevice::open(cx, &path, options)? {
        return Ok(s);
    }
    if let Some(s) = super::wfp::open(cx, &path, options)? {
        return Ok(s);
    }
    // Stands in for the directories of the mailslot file system.
    let slots = path.to_ascii_lowercase().starts_with(r"\device\mailslot\");
    let dev = device(&path).or((slots && (options & 1 != 0 || path.ends_with('\\'))).then_some("/dev/null"));
    // What the disk is can be told from the root directory. It is not a file of it.
    let disk = super::disk::is_disk(&path);
    let file = dev.is_none() && !disk;
    // These have a descriptor of their own, and not that of the directory.
    let is_device = dev.is_some() || disk || is_volume(&path);
    if !is_device {
        if options & DELETE_ON_CLOSE != 0 && spelled("File", access) & (rights::DELETE | MAXIMUM_ALLOWED) == 0 {
            return Err(INVALID_PARAMETER);
        }
        file_security::pass(&path, &base)?;
        if access == 0 {
            return Err(ACCESS_DENIED);
        }
    }
    let (host, before) = match dev {
        Some(d) => (d.into(), Path::new(d).metadata()),
        None if disk => fs::stat(r"\??\C:\")?,
        None => fs::stat(path.strip_suffix(REPARSE_INDEX).unwrap_or(&path))?,
    };
    let below_file = before.as_ref().is_err_and(|e| e.kind() == ErrorKind::NotADirectory);
    let before = before.ok();
    let attributes = before.as_ref().filter(|_| file).map_or(0, |m| catalog::of(&host, m));
    if file {
        kernel().shares.check(&host, before.as_ref())?;
        let trailing = path.ends_with('\\') && before.is_none() && options & 1 == 0;
        match &before {
            _ if trailing => return Err(OBJECT_NAME_INVALID),
            None if below_file => return Err(OBJECT_PATH_NOT_FOUND),
            None if matches!(disposition, 1 | 4) => return Err(OBJECT_NAME_NOT_FOUND),
            Some(_) if disposition == 2 => return Err(OBJECT_NAME_COLLISION),
            // Who can make something of its data opens the point itself.
            Some(_) if options & OPEN_REPARSE_POINT == 0 && attributes & catalog::REPARSE_POINT != 0 => {
                return Err(IO_REPARSE_TAG_NOT_HANDLED);
            }
            Some(m) if options & 1 != 0 && !m.is_dir() => return Err(NOT_A_DIRECTORY),
            Some(m) if options & 0x40 != 0 && m.is_dir() && !is_volume(&path) => {
                return Err(FILE_IS_A_DIRECTORY);
            }
            _ => {}
        }
    }
    let dir = before.as_ref().map_or(options & 1 != 0, Metadata::is_dir);
    let security = if file && before.is_none() {
        file_security::of_new(a.security, &host, dir)
    } else {
        None
    };
    let replace = matches!(disposition, 0 | 4 | 5) && file && !dir;
    let mut maximum = access & MAXIMUM_ALLOWED != 0;
    let backup = options & BACKUP != 0;
    let mut has = match &before {
        _ if is_device => device_security::admit(&path, access)?,
        None => file_security::admit_new(&host, dir, access, backup)?,
        Some(m) => {
            let write = access & 0x5000_0006 != 0;
            // What is read-only may be superseded, as another file takes its place.
            let write = write && !dir || replace && disposition != 0;
            allowed(attributes, given, write, replace, options)?;
            let takes = match disposition {
                _ if !replace => 0,
                0 => OVERWRITE | rights::DELETE,
                _ => OVERWRITE,
            };
            file_security::admit(&host, m, access, file_security::Way { takes, backup })?
        }
    };
    if maximum && attributes & catalog::READ_ONLY != 0 {
        has &= !(right::WRITE | right::DELETE_CHILD);
    }
    maximum &= has & right::WRITE != 0;
    if dir && before.is_none() {
        std::fs::create_dir(&host).map_err(|e| from_errno(e.raw_os_error().unwrap_or(0)))?;
    }
    let read = has & (right::READ_DATA | right::EXECUTE) != 0;
    let write = has & right::WRITE != 0 && !maximum;
    if options & DELETE_ON_CLOSE != 0 && file && !dir && before.as_ref().is_some_and(super::section::is_mapped) {
        return Err(CANNOT_DELETE);
    }
    let share_bits = has | if options & DELETE_ON_CLOSE != 0 { 0x1_0000 } else { 0 };
    let mask = ShareMask::from(share_bits, share_access);
    let share = |m: &Metadata| Share::acquire(&kernel().shares, m, &host, mask);
    let mut share_guard = before.as_ref().filter(|_| file).map(share).transpose()?;
    let mut flags = match () {
        _ if dir => libc::O_RDONLY | libc::O_DIRECTORY,
        _ if write || maximum => libc::O_RDWR,
        _ if read => libc::O_RDONLY,
        // Attributes only: this needs no right to the content.
        _ if before.is_some() && matches!(disposition, 1 | 3) => libc::O_PATH,
        _ => libc::O_RDWR,
    };
    if !dir && file {
        flags |= match disposition {
            0 | 5 => libc::O_CREAT | libc::O_TRUNC,
            2 => libc::O_CREAT | libc::O_EXCL,
            3 => libc::O_CREAT,
            4 => libc::O_TRUNC,
            _ => 0,
        };
    }
    let name = CString::new(host.as_os_str().as_bytes()).map_err(|_| OBJECT_NAME_INVALID)?;
    let writes = |flags| !dir && file && flags & libc::O_PATH == 0 && flags & (libc::O_RDWR | libc::O_TRUNC) != 0;
    let mut writer = None;
    if let Some(m) = before.as_ref().filter(|_| writes(flags)) {
        match super::section::writer(m) {
            Ok(w) => writer = Some(w),
            Err(e) if write || flags & libc::O_TRUNC != 0 => return Err(e),
            Err(_) => flags &= !libc::O_ACCMODE,
        }
    }
    let ours = started_with(&path);
    let sys = |f| match ours {
        // Opened by its name a file would have another position, and lose O_APPEND.
        Some(fd) => unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) },
        None => unsafe { libc::open(name.as_ptr(), f | libc::O_CLOEXEC, 0o644) },
    };
    let gets_empty = before.as_ref().filter(|_| flags & libc::O_TRUNC != 0);
    let still = gets_empty.map(super::section::emptying).transpose()?;
    if let Some(m) = before.as_ref().filter(|_| replace && attributes & catalog::READ_ONLY != 0) {
        catalog::change(&host, || host.clone(), m, attributes & !catalog::READ_ONLY).map_err(from_host)?;
    }
    let mut fd = sys(flags);
    drop(still);
    if fd < 0 && maximum && !write {
        flags &= !libc::O_ACCMODE;
        writer = None;
        fd = sys(flags);
    }
    if fd < 0 {
        return Err(host_error());
    }
    let fd = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    if file && (mask.is_some() || before.is_none()) {
        let m = fd.metadata().map_err(|_| ACCESS_DENIED)?;
        if share_guard.as_ref().is_none_or(|s| !s.is_for(&m)) {
            drop(share_guard.take());
            share_guard = Some(share(&m)?);
        }
    }
    if writes(flags) {
        // It may be new, and an overlay makes another file of one that is written to.
        let m = fd.metadata().map_err(|_| ACCESS_DENIED)?;
        if writer.as_ref().is_none_or(|w| !w.is_for(&m)) {
            writer = Some(super::section::writer(&m)?);
        }
    }
    if file && (before.is_none() || replace) {
        // Only what is superseded loses those that it had.
        let kept = if disposition == 0 { catalog::REPARSE_POINT } else { !0 };
        let attributes = attributes & kept | given & catalog::SETTABLE | if dir { 0 } else { catalog::ARCHIVE };
        let done = match &before {
            Some(m) => catalog::change(&host, || host.clone(), m, attributes),
            None => catalog::made(&host, dir, attributes),
        };
        if let Err(e) = done {
            gap!("attributes {given:#x} of {path} are lost: {e}");
        }
    }
    if let Some(Err(e)) = security.map(|d| file_security::made(&host, &d)) {
        gap!("the security descriptor of {path} is lost: {e}");
    }
    let opened = File {
        fd: fd.into(),
        path,
        host,
        dir: dir && !disk,
        pos: Mutex::new(0),
        append: has & right::WRITE == right::APPEND_DATA,
        shared: ours.is_some(),
        listing: Mutex::new(None),
        watcher: Mutex::new(None),
        doomed: (if options & DELETE_ON_CLOSE != 0 && file { ON_CLOSE } else { 0 }).into(),
        writer: writer.map(Arc::new),
        share: Mutex::new(share_guard),
        io: io::Io::new(options),
    };
    if file {
        if before.is_none() {
            watch::report(watch::ADDED, dir, &opened.host);
        } else if matches!(disposition, 0 | 4 | 5) {
            watch::report(watch::MODIFIED, dir, &opened.host);
        }
    }
    let flags = a.handle();
    cx.put(0, ob::create_as(Object::File(opened.into()), None, has, flags)?.0);
    let info = match (before.is_some(), disposition) {
        (false, _) => 2,
        (true, 0) => 0,
        (true, 4 | 5) => 3,
        _ => 1,
    };
    done(cx.a(3), info)
}

fn transfer(cx: &mut Cx, write: bool) -> Result<Status> {
    let mut c = io::begin(cx)?.counts_as(write);
    let result = match c.object.clone() {
        Object::Pipe(e) => return pipe::transfer(cx, c, &e, write),
        Object::Console(e) => return condrv::transfer(cx, c, &e, write),
        Object::Socket(s) => return afd::transfer(cx, c, &s, write),
        Object::Input(e) if !write => return input::read(cx, c, &e),
        Object::File(f) if super::disk::is_disk(&f.path) || is_volume(&f.path) => {
            ob::tables().find(cx.a(0), if write { 2 } else { 1 }).and_then(|_| {
                gap!("the blocks of {} are not there", f.path);
                Err(INVALID_DEVICE_REQUEST)
            })
        }
        Object::File(f) => {
            needs(c.access, if write { right::WRITE } else { right::READ_DATA })?;
            let r = transfer_host(cx, &mut c, &f, write);
            if write && r.is_ok() {
                watch::report(watch::MODIFIED, false, &f.host);
            }
            r
        }
        _ => Err(OBJECT_TYPE_MISMATCH),
    };
    c.end(cx, result)
}

/// Where a transfer starts, from its eighth argument.
fn place(cx: &Cx, f: &File, pos: u64, write: bool) -> Result<u64> {
    let end = || unsafe { libc::lseek(f.fd.as_raw_fd(), 0, libc::SEEK_END) }.max(0) as u64;
    Ok(match cx.a(7) {
        _ if f.append => end(),
        0 => pos,
        p => match unsafe { vm::read::<i64>(p) } {
            -2 => pos,
            -1 if write => end(),
            o if o < 0 => return Err(INVALID_PARAMETER),
            o => o as u64,
        },
    })
}

/// Whether no lock is in the way of a transfer. `key` is where the key is that it has for locks, if
/// it has one. Views of the file are not asked.
fn unlocked(f: &File, key: u64, start: u64, len: u64, write: bool) -> Result<()> {
    let locks = &kernel().file_locks;
    if f.shared || len == 0 || locks.files.load(Acquire) == 0 {
        return Ok(());
    }
    let key = if key == 0 { 0 } else { unsafe { vm::read(key) } };
    let m = stat(f)?;
    let l = ByteLock::new(owner(f), key, start, len, write);
    let map = locks.map.lock();
    if map.get(&(m.dev(), m.ino())).is_some_and(|all| all.hinders(&l)) { Err(FILE_LOCK_CONFLICT) } else { Ok(()) }
}

/// Cuts a transfer into the pages it is from or to; the last may be used in part.
fn pages(len: usize, page: impl Fn(u64) -> u64) -> Vec<libc::iovec> {
    let part = |i: usize| libc::iovec {
        iov_base: page(i as u64) as *mut _,
        iov_len: (len - i * 4096).min(4096),
    };
    (0..len.div_ceil(4096)).map(part).collect()
}

/// NtReadFileScatter and NtWriteFileGather: one piece of the file, but pages that lie apart.
fn segments(cx: &mut Cx, write: bool) -> Result<Status> {
    let c = io::begin(cx)?.counts_as(write);
    let Object::File(f) = c.object.clone() else { return Err(INVALID_PARAMETER) };
    needs(c.access, if write { right::WRITE } else { right::READ_DATA })?;
    let (list, len) = (cx.a(5), cx.d(6) as usize);
    let mut v = pages(len, |i| unsafe { vm::read(list + 8 * i) });
    let mut to = vec![];
    if !write {
        to.extend(v.iter().map(|p| Landing::new(p.iov_base as u64, p.iov_len)));
        v.iter_mut().zip(&mut to).for_each(|(p, l)| p.iov_base = l.at() as *mut _);
    }
    let fd = f.fd.as_raw_fd();
    let mut pos = f.pos.lock();
    let at = place(cx, &f, *pos, write)?;
    unlocked(&f, cx.a(8), at, len as u64, write)?;
    let mut n = 0;
    for v in v.chunks(libc::UIO_MAXIOV as usize) {
        let (p, count, off) = (v.as_ptr(), v.len() as i32, (at + n as u64) as i64);
        let got = match write {
            true => unsafe { libc::pwritev(fd, p, count, off) },
            false => unsafe { libc::preadv(fd, p, count, off) },
        };
        if got < 0 && n == 0 {
            return Err(host_error());
        }
        n += got.max(0) as usize;
        if got < v.iter().map(|p| p.iov_len as isize).sum() {
            break;
        }
    }
    *pos = at + n as u64;
    drop(pos);
    for (i, l) in to.iter().enumerate().take(n.div_ceil(4096)) {
        l.land((n - i * 4096).min(4096));
    }
    let result = if n == 0 && len != 0 { Err(END_OF_FILE) } else { Ok((SUCCESS, n as u64)) };
    if write {
        watch::report(watch::MODIFIED, false, &f.host);
    }
    c.end(cx, result)
}

/// Host files are read and written at once, whether the guest wants to wait or not.
fn transfer_host(cx: &Cx, c: &mut Call, f: &File, write: bool) -> Result<(Status, u64)> {
    let (iosb, buf, len) = (cx.a(4), cx.a(5), cx.d(6) as usize);
    if f.dir {
        return Err(INVALID_DEVICE_REQUEST);
    }
    let fd = f.fd.as_raw_fd();
    let mut pos = f.pos.lock();
    let at = place(cx, f, *pos, write)?;
    unlocked(f, cx.a(8), at, len as u64, write)?;
    let mut to = Landing::new(buf, if write { 0 } else { len });
    let (p, off) = (to.at() as *mut libc::c_void, at as i64);
    let mut n = match write {
        _ if f.shared => -1,
        true => unsafe { libc::pwrite(fd, p, len, off) },
        false => unsafe { libc::pread(fd, p, len, off) },
    };
    if n < 0 && (f.shared || std::io::Error::last_os_error().raw_os_error() == Some(libc::ESPIPE)) {
        // A pipe or terminal; a blocked reader must not hold up writers.
        drop(pos);
        loop {
            c.host_ready(fd, write)?;
            n = match write {
                true => unsafe { libc::write(fd, p, len) },
                false => unsafe { libc::read(fd, p, len) },
            };
            // Interrupted: the thread was suspended or is to end.
            if n >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break;
            }
        }
    } else if n > 0 {
        *pos = at + n as u64;
    }
    if n < 0 {
        return Err(host_error());
    }
    if n == 0 && len != 0 && !write {
        let file = unsafe { libc::lseek(fd, 0, libc::SEEK_CUR) } >= 0;
        let s = if file { END_OF_FILE } else { PIPE_BROKEN };
        put_status(iosb, s, 0);
        return Err(s);
    }
    if !write {
        to.land(n as usize);
    }
    Ok((SUCCESS, n as u64))
}

/// Whose a byte-range lock is: a file object and a process, as others may have inherited the handle.
type Owner = (usize, u32);
fn owner(f: &File) -> Owner {
    (f as *const File as usize, crate::kernel::me().pid)
}

#[derive(Clone, Copy)]
struct ByteLock {
    owner: Owner,
    key: u32,
    start: u64,
    end: u64,
    exclusive: bool,
}
impl ByteLock {
    fn new(owner: Owner, key: u32, start: u64, len: u64, exclusive: bool) -> ByteLock {
        ByteLock { owner, key, start, end: start.saturating_add(len), exclusive }
    }
}

/// The byte-range locks of one file, and the calls that wait for one, in their order.
#[derive(Default)]
struct Locked {
    held: Vec<ByteLock>,
    waiting: Vec<(Arc<Request>, ByteLock)>,
}
impl Locked {
    /// Whether a transfer, which is like a lock for a moment, has to fail: who holds a range alone
    /// may do anything there, but nobody writes to one that is held by several, not even they.
    fn hinders(&self, l: &ByteLock) -> bool {
        let own = |h: &ByteLock| h.owner == l.owner && h.key == l.key;
        let stops = |h: &ByteLock| if h.exclusive { !own(h) } else { l.exclusive };
        self.held.iter().any(|h| l.start < h.end && h.start < l.end && stops(h))
    }
    fn grant(&mut self, l: ByteLock) -> bool {
        // An empty range is in nobody's way.
        let free = l.start == l.end
            || !self.held.iter().any(|h| (l.exclusive || h.exclusive) && l.start < h.end && h.start < l.end);
        if free && l.start != l.end {
            self.held.push(l);
        }
        free
    }
    /// Gives those that wait what they can have now.
    fn serve(&mut self) -> Vec<Arc<Request>> {
        let mut done = vec![];
        for (r, l) in std::mem::take(&mut self.waiting) {
            if self.grant(l) {
                r.settle(SUCCESS, 0, &[]);
                done.push(r);
            } else {
                self.waiting.push((r, l));
            }
        }
        done
    }
    fn is_idle(&self) -> bool {
        self.held.is_empty() && self.waiting.is_empty()
    }
}

/// Active NT byte-range file locks keyed by host `(dev, ino)`.
#[derive(Default)]
pub struct FileLocks {
    /// The number of files in the map, for a look without the lock.
    files: AtomicU32,
    map: Mutex<HashMap<Key, Locked>>,
}

impl FileLocks {
    /// With `r`, a call that cannot have the lock yet is kept, and PENDING returned.
    fn lock(&self, file: Key, l: ByteLock, at_once: bool, r: Option<&Arc<Request>>) -> Result<()> {
        let mut map = self.map.lock();
        let all = map.entry(file).or_default();
        let result = if all.grant(l) {
            Ok(())
        } else if at_once {
            Err(LOCK_NOT_GRANTED)
        } else {
            all.waiting.extend(r.map(|r| (r.clone(), l)));
            Err(PENDING)
        };
        if all.is_idle() {
            map.remove(&file);
        }
        self.files.store(map.len() as u32, Release);
        result
    }

    /// Returns the calls that have their lock because of this, to be given to `finish`.
    fn unlock(&self, file: Key, owner: Owner, key: u32, start: u64, len: u64) -> Result<Vec<Arc<Request>>> {
        if len == 0 {
            return Ok(vec![]);
        }
        let end = start.saturating_add(len);
        let mut map = self.map.lock();
        let all = map.get_mut(&file).ok_or(RANGE_NOT_LOCKED)?;
        let same = |l: &ByteLock| l.owner == owner && l.key == key && l.start == start && l.end == end;
        let i = all.held.iter().position(same).ok_or(RANGE_NOT_LOCKED)?;
        all.held.swap_remove(i);
        let done = all.serve();
        if all.is_idle() {
            map.remove(&file);
        }
        self.files.store(map.len() as u32, Release);
        Ok(done)
    }

    /// Takes the locks from a file object without handles, or those of one process without, and ends
    /// the calls that wait for one.
    fn unlock_all(&self, file: usize, pid: Option<u32>) -> Vec<Arc<Request>> {
        let mut done = vec![];
        if self.files.load(Acquire) == 0 {
            return done;
        }
        let mut map = self.map.lock();
        map.retain(|_, all| {
            let before = all.held.len() + all.waiting.len();
            let other = |l: &ByteLock| l.owner.0 != file || pid.is_some_and(|p| p != l.owner.1);
            all.held.retain(other);
            all.waiting.retain(|(r, l)| {
                let other = other(l);
                if !other {
                    r.settle(RANGE_NOT_LOCKED, 0, &[]);
                    done.push(r.clone());
                }
                other
            });
            if before != all.held.len() + all.waiting.len() {
                done.extend(all.serve());
            }
            !all.is_idle()
        });
        self.files.store(map.len() as u32, Release);
        done
    }
}

impl Device for FileLocks {
    fn withdraw(&self, r: &Arc<Request>, status: Status) -> Vec<Arc<Request>> {
        let mut map = self.map.lock();
        let mut found = false;
        map.retain(|_, all| {
            let before = all.waiting.len();
            all.waiting.retain(|w| !Arc::ptr_eq(&w.0, r));
            found |= before != all.waiting.len();
            !all.is_idle()
        });
        self.files.store(map.len() as u32, Release);
        if !found {
            return vec![];
        }
        r.settle(status, 0, &[]);
        vec![r.clone()]
    }
}

fn lock_file(cx: &mut Cx) -> Result<Status> {
    let (start, len): (u64, u64) = (cx.at(5)?, cx.at(6)?);
    let (key, at_once, exclusive) = (cx.d(7), cx.d(8) & 0xFF != 0, cx.d(9) & 0xFF != 0);
    let c = io::begin(cx)?;
    let Object::File(f) = c.object.clone() else { return Err(INVALID_DEVICE_REQUEST) };
    needs(c.access, right::READ_DATA | right::WRITE_DATA)?;
    if f.dir {
        return Err(INVALID_PARAMETER);
    }
    let m = stat(&f)?;
    let l = ByteLock::new(owner(&f), key, start, len, exclusive);
    let locks = &kernel().file_locks;
    c.run(cx, locks.clone(), (0, 0), (None, false), |r| {
        locks.lock((m.dev(), m.ino()), l, at_once, r).map(|()| (SUCCESS, 0))
    })
}

fn unlock_file(cx: &mut Cx) -> Result<Status> {
    let f = ob::file(cx.a(0))?;
    let start: u64 = cx.at(2)?;
    let len: u64 = cx.at(3)?;
    let key = cx.d(4);
    let m = stat(&f)?;
    io::finish(kernel().file_locks.unlock((m.dev(), m.ino()), owner(&f), key, start, len)?);
    done(cx.a(1), 0)
}

/// Called with the last handle that a process has, if others have some.
pub fn left(t: &mut ob::Tables, f: &File, pid: u32) {
    let done = kernel().file_locks.unlock_all(f as *const File as usize, Some(pid));
    done.iter().for_each(|r| io::finish_in(t, r));
}
/// Whether there are any byte-range locks.
pub fn has_locks() -> bool {
    kernel().file_locks.files.load(Acquire) != 0
}

/// Called with the last handle.
pub fn closed(t: &mut ob::Tables, f: &File) {
    let done = kernel().file_locks.unlock_all(f as *const File as usize, None);
    done.iter().for_each(|r| io::finish_in(t, r));
    let share = f.share.lock().take();
    watch::closed(t, f);
    let Some(share) = share else { return };
    let how = f.doomed.load(Relaxed);
    if how & ON_CLOSE != 0 {
        share.doom(true);
    }
    if !share.goes(how & POSIX != 0) {
        return;
    }
    if let Ok(name) = remove(f) {
        let done = watch::changed(watch::REMOVED, f.dir, &name);
        done.iter().for_each(|r| io::finish_in(t, r));
    }
    // Not before: until the name is gone nobody may open it.
    share.doom(false);
}

/// How a file goes that is deleted: when this handle closes, or others have it open no longer; and
/// whether it is marked only then, as it was opened that way.
const POSIX: u8 = 2;
const ON_CLOSE: u8 = 8;

/// What the flags of a request (DELETE, POSIX and ON_CLOSE) make of this for a handle. Each of the
/// two reasons to delete a file is taken back on its own.
fn doom(was: u8, flags: u8) -> Result<u8> {
    match flags & (1 | ON_CLOSE) {
        // Only who opened it that way has this to change.
        ON_CLOSE.. if was & ON_CLOSE == 0 => Err(NOT_SUPPORTED),
        ON_CLOSE => Ok(was & !ON_CLOSE),
        0 => Ok(was & !POSIX),
        _ => Ok(was | flags & POSIX),
    }
}

/// The name that a file has now; it may have got another since it was opened, and some other
/// file its old one.
pub(super) fn current(f: &File) -> std::io::Result<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}", f.fd.as_raw_fd()))
}

fn remove(f: &File) -> std::io::Result<PathBuf> {
    let now = current(f)?;
    if f.dir { std::fs::remove_dir(&now)? } else { std::fs::remove_file(&now)? }
    Ok(now)
}

/// NtCopyFileChunk: source, destination, event, I/O status block, length, both offsets. The
/// host copies without the data coming here, or shares the blocks if its file system can.
fn copy(cx: &mut Cx) -> Result<Status> {
    let c = io::begin_with(cx.a(0), [cx.a(2), 0, 0, cx.a(3)])?;
    let Object::File(from) = c.object.clone() else { return Err(OBJECT_TYPE_MISMATCH) };
    let (Object::File(to), has) = opened(cx.a(1))? else { return Err(OBJECT_TYPE_MISMATCH) };
    needs(c.access, right::READ_DATA).and_then(|()| needs(has, right::WRITE))?;
    let len = cx.d(4) as usize;
    let (mut i, mut o) = (cx.at::<i64>(5)?, cx.at::<i64>(6)?);
    let (a, b) = (from.fd.as_raw_fd(), to.fd.as_raw_fd());
    unlocked(&from, cx.a(7), i as u64, len as u64, false)?;
    unlocked(&to, cx.a(8), o as u64, len as u64, true)?;
    let mut done = 0;
    while done < len {
        let n = unsafe { libc::copy_file_range(a, &mut i, b, &mut o, len - done, 0) };
        match n {
            1.. => done += n as usize,
            0 => break,
            _ if done == 0 => {
                // Not between these two.
                let mut buf = vec![0u8; len];
                let n = unsafe { libc::pread(a, buf.as_mut_ptr().cast(), len, i) };
                let n = if n > 0 { unsafe { libc::pwrite(b, buf.as_ptr().cast(), n as usize, o) } } else { n };
                if n < 0 {
                    return Err(host_error());
                }
                done = n as usize;
                break;
            }
            _ => break,
        }
    }
    if done == 0 && len != 0 {
        return c.end(cx, Err(END_OF_FILE));
    }
    watch::report(watch::MODIFIED, false, &to.host);
    c.end(cx, Ok((SUCCESS, done as u64)))
}

pub(super) fn from_host(e: std::io::Error) -> Status {
    from_errno(e.raw_os_error().unwrap_or(0))
}

/// The attributes of a file as programs see them.
fn shown(m: &Metadata, attributes: u32) -> u32 {
    match attributes | if m.is_dir() { ATTR_DIRECTORY } else { 0 } {
        0 => catalog::NORMAL,
        a => a,
    }
}

fn times(m: &Metadata) -> [u64; 4] {
    let t = |s: std::io::Result<_>| s.map(fs::nt_time).unwrap_or(0);
    let change = std::time::UNIX_EPOCH + std::time::Duration::new(m.ctime().max(0) as u64, m.ctime_nsec() as u32);
    let w = t(m.modified());
    [m.created().map(fs::nt_time).unwrap_or(w), t(m.accessed()), w, fs::nt_time(change)]
}

fn sizes(m: &Metadata) -> (u64, u64) {
    if m.is_dir() { (0, 0) } else { (m.blocks() * 512, m.len()) }
}

fn basic(m: &Metadata, attributes: u32) -> Blob {
    times(m).into_iter().fold(Blob::default(), Blob::q).d(attributes).d(0)
}

fn standard(f: &File, m: &Metadata) -> Blob {
    let (alloc, size) = sizes(m);
    let (marked, doomed) = f.share.lock().as_ref().map_or((0, false), |s| (s.marked(), s.is_doomed()));
    // The links of directories of the host are others.
    let links = if m.is_dir() { m.nlink().min(1) } else { m.nlink() } as u32;
    Blob::default().q(alloc).q(size).d(links.saturating_sub(marked)).b((doomed || links == 0).into()).b(m.is_dir().into()).w(0)
}

fn network(m: &Metadata, attributes: u32) -> Blob {
    let (alloc, size) = sizes(m);
    let b = times(m).into_iter().fold(Blob::default(), Blob::q);
    b.q(alloc).q(size).d(attributes).d(0)
}

/// A path by the descriptor, since the name may have gone.
pub(super) fn place_of(f: &File) -> PathBuf {
    format!("/proc/self/fd/{}", f.fd.as_raw_fd()).into()
}

pub(super) fn stat(f: &File) -> Result<Metadata> {
    // Only borrowed: the file stays open.
    let fd = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(f.fd.as_raw_fd()) });
    fd.metadata().map_err(from_host)
}

fn attributes_of(f: &File, m: &Metadata) -> u32 {
    catalog::of_open(&place_of(f), || current(f).unwrap_or_default(), m)
}

/// The path without the drive, as the file system driver sees it.
fn below_drive(path: &str) -> &str {
    let rest = path.find(':').map_or(path, |i| &path[i + 1..]);
    if rest.is_empty() { "\\" } else { rest }
}

fn query(cx: &mut Cx) -> Result<Status> {
    let (object, has) = opened(cx.a(0))?;
    let f = match object {
        Object::Pipe(e) => return pipe::query(cx, &e),
        Object::Console(e) => return condrv::query(cx, &e),
        Object::File(f) => f,
        _ => return Err(OBJECT_TYPE_MISMATCH),
    };
    let (iosb, buf, len, class) = (cx.a(1), cx.a(2), cx.d(3), cx.d(4));
    if matches!(class, 4 | 18 | 34 | 35 | STAT | STAT_LX | STAT_BASIC) {
        needs(has, right::READ_ATTRIBUTES)?;
    }
    let m = stat(&f)?;
    let pos = f.pos.lock();
    let name = Blob::default().wide(below_drive(&f.path)).0;
    let named = |mut b: Blob| {
        b = b.d(name.len() as u32);
        b.0.extend(&name);
        b
    };
    let attributes = || shown(&m, attributes_of(&f, &m));
    let b = Blob::default();
    let (b, partial) = match class {
        4 => (basic(&m, attributes()), false),
        5 => (standard(&f, &m), false),
        6 => (b.q(m.ino()), false),
        7 => (b.d(0), false),
        8 => (b.d(0x1F_01FF), false),
        9 | 48 => (named(b), true),
        14 => (b.q(*pos), false),
        16 => (b.d(if f.io.sync { 0x20 } else { 0 }), false),
        17 => (b.d(0), false),
        18 => {
            let mut b = basic(&m, attributes());
            b.0.extend(standard(&f, &m).0);
            (named(b.q(m.ino()).d(0).d(0x1F_01FF).q(*pos).d(0x20).d(0)), true)
        }
        // Not compressed.
        28 => (b.q(sizes(&m).0).q(0), false),
        21 => match current(&f).map_or("", |p| catalog::short(&p)) {
            "" => return Err(OBJECT_NAME_NOT_FOUND),
            n => (b.d(2 * n.len() as u32).wide(n), true),
        },
        34 => (network(&m, attributes()), false),
        35 => (b.d(attributes()).d(reparse::tag(&place_of(&f), attributes())), false),
        // No streams but the unnamed one.
        22 => {
            let (alloc, size) = sizes(&m);
            let n = "::$DATA";
            (b.d(0).d(14).q(size).q(alloc).wide(n), false)
        }
        // File id: volume serial number and a 128-bit id.
        59 => (b.q(m.dev()).q(m.ino()).q(0), false),
        // Remote protocol, case sensitivity.
        55 => return Err(INVALID_PARAMETER),
        71 => (b.d(0), false),
        STAT | STAT_BASIC => (all_of(&place_of(&f), &m, attributes(), class), false),
        58 => {
            let n = super::mount::DEVICE;
            (b.d(2 * n.len() as u32).wide(n), true)
        }
        // Is it on another machine?
        51 => (b.b(0), false),
        // Space that is set aside for the system: none.
        74 => (b.d(0), false),
        41 => (b.d(f.io.modes.load(Relaxed)), false),
        c => {
            gap!("NtQueryInformationFile class {c}");
            return Err(INVALID_INFO_CLASS);
        }
    };
    if partial && (len as usize) < b.0.len() {
        if len < 8 {
            return Err(INFO_LENGTH_MISMATCH);
        }
        unsafe { vm::store(buf, &b.0[..len as usize]) };
        put_status(iosb, BUFFER_OVERFLOW, len.into());
        return Ok(BUFFER_OVERFLOW);
    }
    reply(buf, len, 0, &b.0)?;
    done(iosb, b.0.len() as u64)
}

fn set(cx: &mut Cx) -> Result<Status> {
    if matches!(cx.d(4), 30 | 41 | 61) {
        return io::set_information(cx);
    }
    let (object, has) = opened(cx.a(0))?;
    let f = match object {
        Object::Pipe(e) => return pipe::set(cx, &e),
        Object::File(f) => f,
        _ => return Err(OBJECT_TYPE_MISMATCH),
    };
    let (iosb, buf, len, class) = (cx.a(1), cx.a(2), cx.d(3), cx.d(4));
    needs(has, match class {
        4 => right::WRITE_ATTRIBUTES,
        10 | 65 | 13 | 64 => rights::DELETE,
        19 | 20 | 39 => right::WRITE_DATA,
        _ => rights::NONE,
    })?;
    let host_ok = |r: i32| if r == 0 { Ok(()) } else { Err(host_error()) };
    match class {
        19 | 20 | 39 if f.dir => return Err(INVALID_PARAMETER),
        4 => {
            let t: [i64; 3] = unsafe { [vm::read(buf), vm::read(buf + 8), vm::read(buf + 16)] };
            let spec = |v: i64| match v {
                1.. => {
                    let v = v - 116_444_736_000_000_000;
                    libc::timespec {
                        tv_sec: v.div_euclid(10_000_000),
                        tv_nsec: v.rem_euclid(10_000_000) * 100,
                    }
                }
                _ => libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT },
            };
            let new: u32 = unsafe { vm::read(buf + 32) };
            let m = stat(&f)?;
            // A directory stays one, and only files are temporary.
            if !f.dir && new & ATTR_DIRECTORY != 0 || f.dir && new & 0x100 != 0 {
                return Err(INVALID_PARAMETER);
            }
            let at = place_of(&f);
            if new != 0 {
                let to = new & catalog::SETTABLE | attributes_of(&f, &m) & catalog::REPARSE_POINT;
                catalog::change(&at, || current(&f).unwrap_or_default(), &m, to).map_err(from_host)?;
                watch::report(watch::MODIFIED, f.dir, &f.host);
            }
            let path = CString::new(at.as_os_str().as_bytes()).unwrap();
            let ts = [spec(t[1]), spec(t[2])];
            host_ok(unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), ts.as_ptr(), 0) })?;
        }
        10 | 65 | 11 | 72 => {
            let link = matches!(class, 11 | 72);
            // Flags or a boolean, root, name.
            let (replace, root, n): (u32, u64, u32) =
                unsafe { (vm::read(buf), vm::read(buf + 8), vm::read(buf + 16)) };
            let ignores = matches!(class, 65 | 72) && replace & 0x40 != 0;
            // The one in its place may live on in memory then.
            let may_live = matches!(class, 65 | 72) && replace & 2 != 0;
            let w: Vec<u16> =
                (0..u64::from(n / 2)).map(|i| unsafe { vm::read(buf + 20 + 2 * i) }).collect();
            let name = String::from_utf16_lossy(&w);
            let moves = root != 0 || name.contains('\\');
            let to = if name.starts_with('\\') && root == 0 {
                name
            } else if root != 0 {
                format!("{}\\{name}", ob::file(root)?.path.trim_end_matches('\\'))
            } else {
                format!("{}\\{name}", f.path.rsplit_once('\\').map_or("", |p| p.0))
            };
            let host = from_host;
            let (from, to) = (current(&f).map_err(host)?, fs::resolve(&to)?);
            if f.share.lock().as_ref().is_some_and(Share::is_doomed) {
                return Err(ACCESS_DENIED);
            }
            kernel().shares.check(&to, to.symlink_metadata().ok().as_ref())?;
            if link && f.dir {
                return Err(FILE_IS_A_DIRECTORY);
            }
            // A mere name stays in the directory, which nobody is asked about then.
            if moves {
                file_security::admit_new(&to, f.dir, rights::DELETE, false)?;
            }
            if to != from && to.symlink_metadata().is_ok() {
                if replace & 1 == 0 {
                    return Err(OBJECT_NAME_COLLISION);
                }
                if let Ok(m) = to.metadata() {
                    file_security::admit(&to, &m, rights::DELETE, Default::default())?;
                }
                let read_only = |m: Metadata| catalog::of(&to, &m) & catalog::READ_ONLY != 0;
                if !ignores && to.metadata().is_ok_and(read_only) {
                    return Err(ACCESS_DENIED);
                }
                if !may_live && to.metadata().is_ok_and(|m| super::section::is_mapped(&m)) {
                    return Err(ACCESS_DENIED);
                }
                if link {
                    std::fs::remove_file(&to).map_err(host)?;
                }
            }
            if link {
                if to != from {
                    std::fs::hard_link(&from, &to).map_err(host)?;
                    watch::report(watch::ADDED, false, &to);
                }
            } else {
                if !f.dir {
                    let m = stat(&f)?;
                    catalog::change(&from, || from.clone(), &m, catalog::of(&from, &m) | catalog::ARCHIVE).map_err(host)?;
                }
                catalog::moves(&from, &to).map_err(host)?;
                std::fs::rename(&from, &to).map_err(host)?;
                if let Some(s) = f.share.lock().as_ref() {
                    s.rename(&to);
                }
                if from.parent() == to.parent() {
                    watch::report(watch::OLD_NAME, f.dir, &from);
                    watch::report(watch::NEW_NAME, f.dir, &to);
                } else {
                    watch::report(watch::REMOVED, f.dir, &from);
                    watch::report(watch::ADDED, f.dir, &to);
                }
            }
        }
        13 | 64 => {
            // A boolean, or the low byte of the flags.
            let flags: u8 = unsafe { vm::read(buf) };
            let flags = if class == 13 { u8::from(flags != 0) } else { flags };
            const IGNORE_READ_ONLY: u8 = 0x10;
            if flags & 1 != 0 && flags & IGNORE_READ_ONLY == 0 && attributes_of(&f, &stat(&f)?) & catalog::READ_ONLY != 0 {
                return Err(CANNOT_DELETE);
            }
            let how = doom(f.doomed.load(Relaxed), flags)?;
            let marks = flags & (1 | ON_CLOSE) == 1;
            // One that goes from its directory at once may live on in memory, if that is fine.
            const CHECK_IMAGES: u8 = 4;
            let may_live = flags & POSIX != 0 && flags & CHECK_IMAGES == 0;
            if marks && !f.dir && !may_live && super::section::is_mapped(&stat(&f)?) {
                return Err(CANNOT_DELETE);
            }
            if marks && f.dir {
                if current(&f).and_then(std::fs::read_dir).map_err(from_host)?.next().is_some() {
                    return Err(DIRECTORY_NOT_EMPTY);
                }
            }
            f.doomed.store(how, Relaxed);
            if flags & ON_CLOSE == 0 {
                // Another thread may have closed the handle by now.
                f.share.lock().as_ref().ok_or(INVALID_DEVICE_REQUEST)?.doom(marks);
            }
        }
        14 => *f.pos.lock() = unsafe { vm::read(buf) },
        // The identity of a file goes over to another, for shortcuts. That is an object ID, and
        // no file has one.
        36 => {
            const WRITE_ATTRIBUTES: u32 = 0x100;
            if len < 16 {
                return Err(INFO_LENGTH_MISMATCH);
            }
            needs(has, WRITE_ATTRIBUTES)?;
            return Err(match unsafe { vm::read::<u64>(buf) } {
                0 => INVALID_PARAMETER,
                to => match ob::get_for(to, WRITE_ATTRIBUTES)? {
                    Object::File(_) => OBJECTID_NOT_FOUND,
                    _ => OBJECT_TYPE_MISMATCH,
                },
            });
        }
        // The blocks are the host's affair, but what has none ends there.
        19 => {
            let size: u64 = unsafe { vm::read(buf) };
            if size < super::section::fstat(&f.fd)?.len() {
                super::section::resize(&f.fd, size)?;
            }
        }
        20 => super::section::resize(&f.fd, unsafe { vm::read(buf) })?,
        // Priority hint, valid data length, the storage reserve to charge.
        43 | 39 | 74 => {}
        c => {
            gap!("NtSetInformationFile class {c} length {len}");
            return Err(INVALID_INFO_CLASS);
        }
    }
    done(iosb, 0)
}

fn volume(cx: &mut Cx) -> Result<Status> {
    let (object, has) = opened(cx.a(0))?;
    let f = match object {
        Object::Pipe(_) => return pipe::volume(cx),
        Object::Console(_) => return condrv::volume(cx),
        Object::File(f) => f,
        _ => return Err(OBJECT_TYPE_MISMATCH),
    };
    let (iosb, buf, len, class) = (cx.a(1), cx.a(2), cx.d(3), cx.d(4));
    if class == 6 {
        needs(has, right::READ_DATA)?;
    }
    let m = stat(&f)?;
    let mut v: libc::statvfs = unsafe { std::mem::zeroed() };
    unsafe { libc::fstatvfs(f.fd.as_raw_fd(), &mut v) };
    let unit = (v.f_frsize as u32 / 512).max(1);
    let b = Blob::default();
    let b = match class {
        1 => b.q(0).d(0x1D00_C0DE).d(0).w(0),
        3 => b.q(v.f_blocks as u64).q(v.f_bavail as u64).d(unit).d(512),
        4 => {
            let kind = match m.mode() & libc::S_IFMT {
                libc::S_IFREG | libc::S_IFDIR => 7,
                libc::S_IFCHR if f.host.as_os_str() == "/dev/null" => 0x15,
                _ => 0x11,
            };
            b.d(kind).d(if kind == 7 { 0x2_0020 } else { 0 })
        }
        // Case preserving, Unicode, persistent ACLs, reparse points.
        5 => b.d(0x8E).d(255).d(8).wide("NTFS"),
        7 => b.q(v.f_blocks as u64).q(v.f_bavail as u64).q(v.f_bfree as u64).d(unit).d(512),
        // Sizes of sectors: logical, physical for atomicity, for performance and as the file
        // system sees it; both aligned; offsets of sector and partition.
        11 => b.d(512).d(4096).d(4096).d(4096).d(3).d(0).d(0),
        c => {
            gap!("NtQueryVolumeInformationFile class {c}");
            return Err(INVALID_INFO_CLASS);
        }
    };
    if class == 5 && len >= 12 && (len as usize) < b.0.len() {
        unsafe { vm::store(buf, &b.0[..len as usize]) };
        put_status(iosb, BUFFER_OVERFLOW, len.into());
        return Ok(BUFFER_OVERFLOW);
    }
    reply(buf, len, 0, &b.0)?;
    done(iosb, b.0.len() as u64)
}

/// Whether a name fits a search expression, with the DOS wildcards `<`, `>` and `"`.
pub fn fits(pattern: &[char], name: &[char]) -> bool {
    match (pattern.split_first(), name.split_first()) {
        (None, n) => n.is_none(),
        (Some(('*' | '<', rest)), n) => {
            fits(rest, name) || n.is_some_and(|(_, tail)| fits(pattern, tail))
        }
        (Some(('?', rest)), Some((_, tail))) => fits(rest, tail),
        (Some(('>', rest)), n) => {
            n.is_some_and(|(c, tail)| *c != '.' && fits(rest, tail)) || fits(rest, name)
        }
        (Some(('"', rest)), n) => match n {
            Some(('.', tail)) => fits(rest, tail),
            None => fits(rest, name),
            _ => false,
        },
        (Some((p, rest)), Some((c, tail))) => {
            p.to_lowercase().eq(c.to_lowercase()) && fits(rest, tail)
        }
        (Some(_), None) => false,
    }
}

fn list(cx: &mut Cx, flags: u32) -> Result<Status> {
    let (Object::File(f), has) = opened(cx.a(0))? else { return Err(OBJECT_TYPE_MISMATCH) };
    needs(has, right::READ_DATA)?;
    if !f.dir {
        return Err(INVALID_PARAMETER);
    }
    let (iosb, buf, len, class) = (cx.a(4), cx.a(5), cx.a(6) & 0xFFFF_FFFF, cx.d(7));
    // FileReparsePointInformation, which only the index has.
    if f.path.ends_with(REPARSE_INDEX) {
        return Err(if class == 33 { NO_MORE_FILES } else { INVALID_INFO_CLASS });
    }
    let (restart, single) = (flags & 1 != 0, flags & 2 != 0);
    let mut g = f.listing.lock();
    let first = g.is_none();
    if first || restart {
        let pattern = ustr(cx.a(9));
        note!("pattern {pattern}");
        let pattern: Vec<char> = if pattern.is_empty() { vec!['*'] } else { pattern.chars().collect() };
        let ok = |n: &String| fits(&pattern, &n.chars().collect::<Vec<_>>());
        let names: Vec<String> = if pattern.iter().any(|c| "*?<>\"/".contains(*c)) {
            let all = std::fs::read_dir(&f.host).map_err(|_| ACCESS_DENIED)?;
            let mut names: Vec<_> = all.filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(ok).collect();
            names.sort_by_key(|n| n.to_uppercase());
            names
        } else {
            // One name does not need the others.
            let name: String = pattern.iter().collect();
            let found = fs::lookup(&f.host, &name).map_err(|_| ACCESS_DENIED)?;
            found.into_iter().filter(|n| !matches!(n.as_str(), "." | "..")).collect()
        };
        let dots = [".", ".."].map(String::from).into_iter().filter(ok);
        *g = Some((dots.chain(names).collect(), 0));
    }
    let (names, at) = g.as_mut().unwrap();
    if *at >= names.len() {
        return Err(if first { NO_SUCH_FILE } else { NO_MORE_FILES });
    }
    let (mut used, mut last) = (0u64, None);
    let dir = current(&f).unwrap_or_else(|_| f.host.clone());
    while let Some(name) = names.get(*at) {
        // A name that has gone meanwhile is left out.
        let host = match name.as_str() {
            "." => dir.clone(),
            ".." => dir.parent().unwrap_or(&dir).into(),
            n => dir.join(n),
        };
        let Ok(m) = host.symlink_metadata() else {
            *at += 1;
            continue;
        };
        let m = if m.is_symlink() { host.metadata().unwrap_or(m) } else { m };
        let n = name.encode_utf16().count() as u32 * 2;
        let (alloc, size) = sizes(&m);
        let b = Blob::default().d(0).d(0);
        let b = if class == 12 {
            b.d(n)
        } else {
            let b = times(&m).into_iter().fold(b, Blob::q);
            let attributes = catalog::of(&host, &m);
            let b = b.q(size).q(alloc).d(shown(&m, attributes)).d(n);
            // In place of the size of extended attributes, of which there are none.
            let tag = reparse::tag(&host, attributes);
            let short = |b: Blob| {
                let s = if matches!(name.as_str(), "." | "..") { "" } else { catalog::short(&host) };
                b.b(2 * s.len() as u8).b(0).wide(s).zero(24 - 2 * s.len())
            };
            match class {
                1 => b,
                2 => b.d(tag),
                3 => short(b.d(tag)),
                37 => short(b.d(tag)).w(0).q(m.ino()),
                38 => b.d(tag).d(0).q(m.ino()),
                60 => b.d(0).d(tag).q(m.ino()).q(0),
                63 => short(b.d(0).d(tag).q(m.ino()).q(0)),
                c => {
                    gap!("NtQueryDirectoryFile class {c}");
                    return Err(INVALID_INFO_CLASS);
                }
            }
        };
        let b = b.wide(name).0;
        let start = vm::align_up(used, 8);
        if start + b.len() as u64 > len {
            if last.is_none() {
                return Err(BUFFER_OVERFLOW);
            }
            break;
        }
        unsafe {
            vm::store(buf + start, &b);
            if let Some(l) = last {
                vm::write(buf + l, (start - l) as u32);
            }
        }
        last = Some(start);
        used = start + b.len() as u64;
        *at += 1;
        if single {
            break;
        }
    }
    if last.is_none() {
        return Err(NO_MORE_FILES);
    }
    done(iosb, used)
}

fn control(cx: &mut Cx) -> Result<Status> {
    let Object::File(f) = ob::get(cx.a(0))? else { return Err(INVALID_DEVICE_REQUEST) };
    let code = cx.d(5);
    if f.host.as_os_str() == "/dev/urandom" {
        let (status, n) = super::cng::control(cx)?;
        put(cx.a(4), [u64::from(status), n]);
        return Ok(status);
    }
    if f.path.to_ascii_lowercase().starts_with(r"\device\deviceapi\") {
        let (status, n) = super::pnp::control(cx, &f.path)?;
        put(cx.a(4), [u64::from(status), n]);
        return Ok(status);
    }
    if f.path.to_ascii_lowercase().ends_with(r"\nsi") {
        let (status, n) = super::nsi::control(cx)?;
        put(cx.a(4), [u64::from(status), n]);
        return Ok(status);
    }
    if f.path.to_ascii_lowercase().ends_with(r"\wmidatadevice") && f.host.starts_with("/dev") {
        let (status, n) = super::wmi::control(cx)?;
        put(cx.a(4), [u64::from(status), n]);
        return Ok(status);
    }
    if f.path.eq_ignore_ascii_case(r"\Device\PcwDrv") {
        let (status, n) = super::pcw::control(cx)?;
        put(cx.a(4), [u64::from(status), n]);
        return Ok(status);
    }
    if f.path.to_ascii_lowercase().ends_with(r"\mountpointmanager") && f.host.starts_with("/dev") {
        let (status, n) = super::mount::control(cx)?;
        put(cx.a(4), [u64::from(status), n]);
        return Ok(status);
    }
    if let Some(r) = super::disk::control(cx, &f, code) {
        // A file or directory does not pass these on; that tells a mount point from a folder.
        if fs::on_drive(&f.path).is_some() && !is_volume(&f.path) {
            return Err(INVALID_PARAMETER);
        }
        let (b, least, cut) = r?;
        let (buf, room) = (cx.a(8), cx.d(9) as usize);
        if room < least {
            return Err(BUFFER_TOO_SMALL);
        }
        let n = b.0.len().min(room);
        unsafe { vm::store(buf, &b.0[..n]) };
        let s = if n < b.0.len() { cut } else { SUCCESS };
        put(cx.a(4), [u64::from(s), n as u64]);
        return Ok(s);
    }
    gap!("NtDeviceIoControlFile {code:#x} on {}", f.path);
    Err(INVALID_DEVICE_REQUEST)
}

#[cfg(test)]
mod tests {
    use super::{
        ByteLock, DELETE_ON_CLOSE, FileLocks, Locked, ON_CLOSE, POSIX, Share, ShareMask, Shares, allowed, doom, fits, is_volume, pages,
    };
    use crate::{
        catalog::{HIDDEN, READ_ONLY},
        status::*,
    };
    #[test]
    fn attributes_have_a_say_in_opening() {
        assert_eq!(allowed(READ_ONLY, 0, false, false, 0), Ok(()));
        assert_eq!(allowed(READ_ONLY, READ_ONLY, true, false, 0), Err(ACCESS_DENIED));
        assert_eq!(allowed(READ_ONLY, 0, false, false, DELETE_ON_CLOSE), Err(CANNOT_DELETE));
        assert_eq!(allowed(HIDDEN, 0, true, false, DELETE_ON_CLOSE), Ok(()));
        assert_eq!(allowed(HIDDEN, 0, false, true, 0), Err(ACCESS_DENIED));
        assert_eq!(allowed(HIDDEN, HIDDEN, false, true, 0), Ok(()));
    }

    #[test]
    fn a_deletion_is_taken_back_by_the_way_it_was_asked_for() {
        assert_eq!((doom(0, 1), doom(ON_CLOSE, 0)), (Ok(0), Ok(ON_CLOSE)));
        // With POSIX semantics and no regard to the read-only attribute.
        assert_eq!((doom(0, 0x13), doom(POSIX, 0)), (Ok(POSIX), Ok(0)));
        assert_eq!(doom(ON_CLOSE | POSIX, ON_CLOSE), Ok(POSIX));
        assert_eq!(doom(0, ON_CLOSE | 1), Err(NOT_SUPPORTED));
    }

    #[test]
    fn byte_range_locks() {
        let locks = FileLocks::default();
        let fk = (1u64, 42u64);
        let lock = |owner, key, start, len, at_once, exclusive| {
            locks.lock(fk, ByteLock::new((owner, 4), key, start, len, exclusive), at_once, None)
        };

        // Overlapping shared locks succeed across distinct handles.
        lock(1, 0, 128, 1, true, false).unwrap();
        lock(2, 0, 128, 1, true, false).unwrap();

        // Exclusive lock fails immediately while another handle holds a shared lock (SQLite WIN_SHM_DMS).
        assert_eq!(lock(2, 0, 128, 1, true, true).err(), Some(LOCK_NOT_GRANTED));

        // Disjoint ranges do not conflict.
        lock(2, 0, 129, 1, true, true).unwrap();

        // Unlocking non-existent lock returns RANGE_NOT_LOCKED.
        assert_eq!(locks.unlock(fk, (1, 4), 0, 200, 1).err(), Some(RANGE_NOT_LOCKED));

        // Unlocking owner 1's shared lock and owner 2's shared lock allows owner 2 to acquire exclusive.
        locks.unlock(fk, (1, 4), 0, 128, 1).unwrap();
        assert_eq!(lock(2, 0, 128, 1, true, true).err(), Some(LOCK_NOT_GRANTED));
        locks.unlock(fk, (2, 4), 0, 128, 1).unwrap();
        lock(2, 0, 128, 1, true, true).unwrap();

        // Who does not want an answer at once waits.
        assert_eq!(lock(1, 0, 128, 1, false, false).err(), Some(PENDING));

        // A process with the same file object is another owner, and leaves the locks of this one.
        assert_eq!(locks.unlock(fk, (2, 8), 0, 128, 1).err(), Some(RANGE_NOT_LOCKED));
        locks.unlock_all(2, Some(8));
        assert_eq!(locks.map.lock()[&fk].held.len(), 2);

        // unlock_all releases all locks held by that owner.
        locks.unlock_all(2, None);
        lock(1, 0, 128, 2, true, true).unwrap();
        locks.unlock_all(1, Some(4));
        assert!(locks.map.lock().is_empty());
    }
    #[test]
    fn transfers_keep_out_of_locked_ranges() {
        let all = Locked { held: vec![ByteLock::new((1, 4), 0, 10, 10, true), ByteLock::new((1, 4), 0, 30, 10, false)], waiting: vec![] };
        let fails = |owner, key, start, len, write| all.hinders(&ByteLock::new((owner, 4), key, start, len, write));
        // Held by one alone.
        assert!(fails(2, 0, 19, 5, false) && fails(2, 0, 5, 6, true) && fails(1, 7, 12, 1, false));
        assert!(!fails(1, 0, 0, 25, true) && !fails(2, 0, 20, 10, true) && !fails(2, 0, 0, 10, false));
        assert!(all.hinders(&ByteLock::new((1, 8), 0, 12, 1, false)));
        // Shared: everybody reads and nobody writes.
        assert!(fails(1, 0, 35, 1, true) && fails(2, 0, 35, 1, true) && !fails(2, 0, 35, 1, false));
    }
    #[test]
    fn share_access_rules() {
        let shares: &'static Shares = Box::leak(Box::default());
        let path = std::env::temp_dir().join(format!("wkernel-share-test-{}", std::process::id()));
        let f = std::fs::File::create(&path).unwrap();
        let m = f.metadata().unwrap();
        let open = |mask| Share::acquire(shares, &m, &path, Some(mask));
        let rw_excl = ShareMask::from(0xC000_0000, 0).unwrap();
        let del_all = ShareMask::from(0x1_0000, 7).unwrap();
        let r_only = ShareMask::from(0x8000_0000, 1).unwrap();
        let w_sr = ShareMask::from(0x4000_0000, 1).unwrap();
        let r_sd = ShareMask::from(0x8000_0000, 4).unwrap();
        let r_srd = ShareMask::from(0x8000_0000, 5).unwrap();

        // Metadata/attribute-only opens neither check nor record share access.
        assert!(ShareMask::from(0x80, 0).is_none());

        // Exclusive RW (share=0) blocks DELETE (share=7) and concurrent read/write.
        let s = open(rw_excl).unwrap();
        assert_eq!(open(del_all).err(), Some(SHARING_VIOLATION));
        assert_eq!(open(r_only).err(), Some(SHARING_VIOLATION));
        assert_eq!(open(w_sr).err(), Some(SHARING_VIOLATION));
        drop(s);
        assert!(shares.files.lock().is_empty());

        // Dropping Share allows subsequent exclusive/delete opens and cleans up the entry.
        let d = open(del_all).unwrap();
        drop(d);
        assert!(shares.files.lock().is_empty());

        // FILE_SHARE_READ allows concurrent readers and blocks writers/deleters.
        let r1 = open(r_only).unwrap();
        let r2 = open(r_only).unwrap();
        assert_eq!(open(w_sr).err(), Some(SHARING_VIOLATION));
        assert_eq!(open(del_all).err(), Some(SHARING_VIOLATION));
        drop((r1, r2));
        assert!(shares.files.lock().is_empty());

        // FILE_SHARE_DELETE allows deleter when existing handles share delete and deleter shares read.
        let r = open(r_srd).unwrap();
        assert_eq!(open(r_sd).err(), Some(SHARING_VIOLATION));
        let d = open(del_all).unwrap();
        drop((r, d));
        assert!(shares.files.lock().is_empty());

        let _ = std::fs::remove_file(&path);
    }
    #[test]
    fn a_name_goes_with_the_last_who_has_it_open() {
        let shares: &'static Shares = Box::leak(Box::default());
        let (one, two) = (std::env::temp_dir(), std::path::Path::new("/two"));
        let m = one.metadata().unwrap();
        let open = |name| Share::acquire(shares, &m, name, None);
        let (a, b, other) = (open(&one).unwrap(), open(&one).unwrap(), open(two).unwrap());
        a.doom(true);
        assert!(b.is_doomed() && !other.is_doomed() && b.marked() == 1);
        assert_eq!((open(&one).err(), shares.check(&one, Some(&m)), shares.check(two, Some(&m))), (Some(DELETE_PENDING), Err(DELETE_PENDING), Ok(())));
        // What is not there yet, in a directory that goes.
        assert_eq!(shares.check(&one.join("new"), None), Err(DELETE_PENDING));
        assert!(!a.goes(false));
        drop(a);
        assert!(b.goes(false));
        b.doom(false);
        assert!(!b.goes(false));
        assert_eq!(shares.check(&one, Some(&m)), Ok(()));
        // At once if it is asked for, whoever has it open.
        let c = open(&one).unwrap();
        b.doom(true);
        assert!(b.goes(true) && !c.goes(false));
        b.doom(false);
        // Opened by the new name while it was renamed: one name, for whoever looks.
        let late = open(two).unwrap();
        c.rename(two);
        late.doom(true);
        assert!(c.is_doomed() && c.marked() == 1 && !c.goes(false));
        late.doom(false);
        drop(late);
        other.doom(true);
        drop((b, c, other));
        assert!(shares.files.lock().is_empty() && shares.check(&one, Some(&m)).is_ok());
    }
    #[test]
    fn page_lists() {
        let sizes = |n| pages(n, |i| i).iter().map(|p| (p.iov_base as u64, p.iov_len)).collect::<Vec<_>>();
        assert_eq!(sizes(0), []);
        assert_eq!(sizes(8192), [(0, 4096), (1, 4096)]);
        assert_eq!(sizes(4097), [(0, 4096), (1, 1)]);
    }
    #[test]
    fn volumes() {
        assert!(is_volume(r"\??\C:") && is_volume(r"\Device\HarddiskVolume1"));
        assert!(!is_volume(r"\??\C:\") && !is_volume(r"\??\C:\Windows") && !is_volume(r"\Device\Null"));
    }
    #[test]
    fn wildcards() {
        let t = |p: &str, n: &str| {
            fits(&p.chars().collect::<Vec<_>>(), &n.chars().collect::<Vec<_>>())
        };
        assert!(t("*", "a.b"));
        assert!(t("*.DLL", "ntdll.dll"));
        assert!(!t("*.dll", "ntdll.exe"));
        assert!(t("a?c", "abc") && !t("a?c", "ac"));
        assert!(t("a>>\"txt", "a.txt"));
        assert!(t("cmd\"*", "cmd") && t("cmd\"*", "cmd.exe"));
    }
}

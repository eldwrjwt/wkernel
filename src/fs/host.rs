//! A file or directory of the host that the guest can reach. What is done to one by its name is done
//! here and nowhere else, as is everything with the extended attributes of one.
use super::{LAYER, Layer, root};
use super::layer;
use std::{
    borrow::Cow,
    ffi::{CStr, CString, OsString},
    fs::{File, Permissions},
    io::{self, Read},
    mem::ManuallyDrop,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering::*},
};

/// Its name: below the root of drive C:, or anywhere on the host for what is not on the drive.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Host(PathBuf);

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self.0.display())
    }
}

/// What the host says of a file, which goes by another number if it is the copy of one.
#[derive(Clone)]
pub struct Metadata {
    host: std::fs::Metadata,
    id: (u64, u64),
}

impl From<std::fs::Metadata> for Metadata {
    fn from(host: std::fs::Metadata) -> Metadata {
        let id = LAYER.get().map_or_else(|| (host.dev(), host.ino()), |l| l.id(&host));
        Metadata { host, id }
    }
}
impl std::ops::Deref for Metadata {
    type Target = std::fs::Metadata;
    fn deref(&self) -> &std::fs::Metadata {
        &self.host
    }
}
impl Metadata {
    /// Of an open file.
    pub fn of(fd: &impl AsRawFd) -> io::Result<Metadata> {
        // Only borrowed: the file stays open.
        let file = ManuallyDrop::new(unsafe { File::from_raw_fd(fd.as_raw_fd()) });
        Ok(file.metadata()?.into())
    }
    pub fn dev(&self) -> u64 {
        self.id.0
    }
    pub fn ino(&self) -> u64 {
        self.id.1
    }
    /// How many names it has now.
    pub fn nlink(&self) -> u64 {
        LAYER.get().map_or_else(|| self.host.nlink(), |l| l.links(&self.host))
    }
}

/// A file that is open. If it is the image's and somebody writes to it, the copy takes its place under
/// the same number.
pub struct Opened {
    fd: OwnedFd,
    /// Whether the changes to the drive know of it.
    noted: bool,
    /// Whether what is open is known to be no file of the image.
    ours: AtomicBool,
}

impl From<OwnedFd> for Opened {
    fn from(fd: OwnedFd) -> Opened {
        Opened::new(fd, false)
    }
}
impl AsRawFd for Opened {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}
impl Opened {
    fn new(fd: OwnedFd, noted: bool) -> Opened {
        Opened { fd, noted, ours: (!noted).into() }
    }
    /// A descriptor of its own for the same file.
    pub fn another(&self) -> io::Result<OwnedFd> {
        self.fd.try_clone()
    }
    /// Has the disk have all that was written to it.
    pub fn flush(&self) -> io::Result<()> {
        if let Some(l) = LAYER.get() {
            l.settle();
        }
        checked(unsafe { libc::fsync(self.as_raw_fd()) })
    }
    /// To be called before anything is written to it.
    pub fn to_write(&self) -> io::Result<()> {
        if let Some(l) = LAYER.get().filter(|_| !self.ours.load(Acquire)) {
            l.raise_open(self.as_raw_fd())?;
            self.ours.store(true, Release);
        }
        Ok(())
    }
}
impl Drop for Opened {
    fn drop(&mut self) {
        // Before the number can be that of another file.
        if let Some(l) = LAYER.get().filter(|_| self.noted) {
            l.closes(self.as_raw_fd());
        }
    }
}

fn checked(r: i32) -> io::Result<()> {
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

fn c(path: &Path) -> io::Result<CString> {
    Ok(CString::new(path.as_os_str().as_bytes())?)
}

impl Host {
    /// The root directory of the drive.
    pub fn drive() -> Host {
        Host(root().into())
    }
    /// By a name of the host's: a device, or a program that wkernel was told to start.
    pub fn named(path: impl Into<PathBuf>) -> Host {
        Host(path.into())
    }
    /// One that is open, also if its name has gone. This is good in the calling process only.
    pub fn open_as(fd: RawFd) -> Host {
        Host(format!("/proc/self/fd/{fd}").into())
    }
    /// What `open_as` stands for, by the name that it has now.
    pub fn of_open(fd: RawFd) -> io::Result<Host> {
        if let Some(name) = LAYER.get().and_then(|l| l.name_of_open(fd)) {
            return Ok(Host(root().join(name?)));
        }
        let name = Host::open_as(fd).0.read_link()?;
        Ok(LAYER.get().and_then(|l| l.seen(&name)).map_or(Host(name), |p| Host(root().join(p))))
    }
    pub fn join(&self, name: &str) -> Host {
        Host(self.0.join(name))
    }
    /// The same name with more at its end.
    pub fn with(&self, end: &str) -> Host {
        let mut p = self.0.clone().into_os_string();
        p.push(end);
        Host(p.into())
    }
    /// Its directory. That of the drive has none.
    pub fn parent(&self) -> Option<Host> {
        self.0.parent().filter(|_| super::ROOT.get().is_none_or(|r| self.0 != *r)).map(|p| Host(p.into()))
    }
    /// Its name as it is below `dir`.
    pub fn below(&self, dir: &Host) -> Option<&Path> {
        self.0.strip_prefix(&dir.0).ok()
    }
    /// Its name below the root, if it is on the drive.
    pub fn on_drive(&self) -> Option<&Path> {
        self.0.strip_prefix(root()).ok()
    }
    pub fn is(&self, name: &str) -> bool {
        self.0.as_os_str() == name
    }
    /// Whether it is a device of the host's.
    pub fn is_device(&self) -> bool {
        self.0.starts_with("/dev")
    }

    #[cfg(test)]
    pub fn temporary(name: &str) -> Host {
        Host(std::env::temp_dir().join(name))
    }

    /// What has it if changes to the drive are kept apart, and its name there.
    fn layered(&self) -> Option<(&'static Layer, &Path)> {
        LAYER.get().and_then(|l| Some((&**l, self.on_drive()?)))
    }
    /// Where the host has it, if it is only to be looked at.
    fn there(&self) -> io::Result<Cow<'_, Path>> {
        self.layered().map_or(Ok(Cow::Borrowed(&*self.0)), |(l, p)| l.find(p).map(Cow::Owned))
    }
    /// Where the host has it, if it is to be changed.
    fn to_change(&self) -> io::Result<Cow<'_, Path>> {
        if let Some((l, p)) = self.layered() {
            return l.raise(p).map(Cow::Owned);
        }
        if let (Some(l), Ok(fd)) = (LAYER.get(), self.0.strip_prefix("/proc/self/fd")) {
            l.raise_open(fd.to_str().and_then(|n| n.parse().ok()).ok_or(io::ErrorKind::NotFound)?)?;
        }
        Ok(Cow::Borrowed(&*self.0))
    }
    /// Whether it is a file or directory of the image, without any changes.
    pub fn is_of_image(&self) -> bool {
        self.layered().is_some_and(|(l, p)| l.origin(p).0)
    }
    /// Its name below the root of the image, which another file there may have had before.
    pub fn in_image(&self) -> Option<PathBuf> {
        let path = self.on_drive()?;
        Some(self.layered().and_then(|(l, p)| l.origin(p).1).unwrap_or_else(|| path.into()))
    }

    pub fn metadata(&self) -> io::Result<Metadata> {
        if self.layered().is_none() {
            return Ok(self.0.metadata()?.into());
        }
        let m = self.own_metadata()?;
        if m.is_symlink() { self.clone().follow()?.own_metadata() } else { Ok(m) }
    }
    /// That of a link itself.
    pub fn own_metadata(&self) -> io::Result<Metadata> {
        Ok(self.there()?.symlink_metadata()?.into())
    }
    pub fn exists(&self) -> bool {
        self.metadata().is_ok()
    }
    /// The name of what it is, if it is a link.
    pub fn follow(self) -> io::Result<Host> {
        let Some((l, p)) = self.layered() else {
            return if self.0.is_symlink() { self.0.canonicalize().map(Host) } else { Ok(self) };
        };
        let path = l.find(p)?;
        if !path.is_symlink() {
            return Ok(self);
        }
        let to = path.canonicalize()?;
        Ok(l.seen(&to).map_or(Host(to), |p| Host(root().join(p))))
    }

    /// With the host's flags.
    pub fn open_with(&self, flags: i32) -> io::Result<OwnedFd> {
        self.opened(flags, |l, p| l.open(p, flags), |fd| fd)
    }
    /// The same for who calls `to_write` before he writes, and so has no copy made if he does not.
    pub fn open_to_keep(&self, flags: i32) -> io::Result<Opened> {
        self.opened(flags, |l, p| l.open_noted(p, flags).map(|(fd, noted)| Opened::new(fd, noted)), Opened::from)
    }
    fn opened<R>(&self, flags: i32, kept: impl Fn(&Layer, &Path) -> io::Result<R>, plain: impl Fn(OwnedFd) -> R) -> io::Result<R> {
        let mut host = self.clone();
        loop {
            let Some((l, p)) = host.layered() else { return layer::host_open(&host.0, flags).map(plain) };
            let r = kept(l, p);
            if !r.as_ref().is_err_and(|e| e.raw_os_error() == Some(libc::ELOOP)) {
                return r;
            }
            // The image has a link to somewhere else.
            let to = host.clone().follow()?;
            if to == host {
                return r;
            }
            host = to;
        }
    }
    /// For reading.
    pub fn open(&self) -> io::Result<File> {
        self.open_with(libc::O_RDONLY).map(File::from)
    }
    pub fn read(&self) -> io::Result<Vec<u8>> {
        let mut b = vec![];
        self.open()?.read_to_end(&mut b)?;
        Ok(b)
    }
    /// Puts a file with these contents in its place, and a crash leaves one or the other.
    pub fn store(&self, data: &[u8]) -> io::Result<()> {
        match self.layered() {
            Some((l, p)) => l.store(p, data),
            None => wk_registry::write_file_atomic(&self.0, data),
        }
    }
    /// The names in a directory that are Unicode, in any order.
    pub fn names(&self) -> io::Result<impl Iterator<Item = String> + use<>> {
        Ok(self.all_names()?.into_iter().filter_map(|n| n.into_string().ok()))
    }
    pub fn is_empty(&self) -> io::Result<bool> {
        Ok(self.all_names()?.is_empty())
    }
    fn all_names(&self) -> io::Result<Vec<OsString>> {
        match self.layered() {
            Some((l, p)) => l.names(p),
            None => self.0.read_dir()?.map(|e| Ok(e?.file_name())).collect(),
        }
    }

    pub fn make_dir(&self) -> io::Result<()> {
        self.layered().map_or_else(|| std::fs::create_dir(&self.0), |(l, p)| l.make_dir(p))
    }
    pub fn remove(&self) -> io::Result<()> {
        self.layered().map_or_else(|| std::fs::remove_file(&self.0), |(l, p)| l.remove(p))
    }
    pub fn remove_dir(&self) -> io::Result<()> {
        self.layered().map_or_else(|| std::fs::remove_dir(&self.0), |(l, p)| l.remove_dir(p))
    }
    pub fn rename(&self, to: &Host) -> io::Result<()> {
        match (self.layered(), to.layered()) {
            (Some((l, from)), Some((_, to))) => l.rename(from, to),
            (None, None) => std::fs::rename(&self.0, &to.0),
            _ => Err(io::ErrorKind::CrossesDevices.into()),
        }
    }
    /// Gives it `to` as another name.
    pub fn link(&self, to: &Host) -> io::Result<()> {
        match (self.layered(), to.layered()) {
            (Some((l, from)), Some((_, to))) => l.link(from, to),
            (None, None) => std::fs::hard_link(&self.0, &to.0),
            _ => Err(io::ErrorKind::CrossesDevices.into()),
        }
    }

    pub fn set_mode(&self, mode: u32) -> io::Result<()> {
        std::fs::set_permissions(self.to_change()?, Permissions::from_mode(mode))
    }
    /// The times of the last access and the last change.
    pub fn set_times(&self, times: [libc::timespec; 2]) -> io::Result<()> {
        if times.iter().all(|t| t.tv_nsec == libc::UTIME_OMIT) {
            return Ok(());
        }
        checked(unsafe { libc::utimensat(libc::AT_FDCWD, c(&self.to_change()?)?.as_ptr(), times.as_ptr(), 0) })
    }

    /// An extended attribute of at most `most` bytes.
    pub fn attribute(&self, name: &CStr, most: usize) -> io::Result<Vec<u8>> {
        let (path, mut b) = (c(&self.there()?)?, vec![0u8; most]);
        let n = unsafe { libc::getxattr(path.as_ptr(), name.as_ptr(), b.as_mut_ptr().cast(), most) };
        b.truncate(usize::try_from(n).map_err(|_| io::Error::last_os_error())?);
        Ok(b)
    }
    pub fn set_attribute(&self, name: &CStr, data: &[u8]) -> io::Result<()> {
        checked(unsafe { libc::setxattr(c(&self.to_change()?)?.as_ptr(), name.as_ptr(), data.as_ptr().cast(), data.len(), 0) })
    }
    pub fn take_attribute(&self, name: &CStr) -> io::Result<()> {
        if let Err(e) = self.attribute(name, 65536) {
            return Err(e);
        }
        checked(unsafe { libc::removexattr(c(&self.to_change()?)?.as_ptr(), name.as_ptr()) })
    }
}

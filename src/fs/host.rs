//! A file or directory of the host that the guest can reach. What is done to one by its name is done
//! here and nowhere else, as is everything with the extended attributes of one.
use super::root;
use std::{
    ffi::{CStr, CString},
    fs::{File, Metadata, Permissions},
    io,
    os::{
        fd::{FromRawFd, OwnedFd, RawFd},
        unix::{ffi::OsStrExt, fs::PermissionsExt},
    },
    path::{Path, PathBuf},
};

/// Its name: below the root of drive C:, or anywhere on the host for what is not on the drive.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Host(PathBuf);

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self.0.display())
    }
}

fn checked(r: i32) -> io::Result<()> {
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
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
        Host::open_as(fd).0.read_link().map(Host)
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

    fn c(&self) -> io::Result<CString> {
        Ok(CString::new(self.0.as_os_str().as_bytes())?)
    }

    pub fn metadata(&self) -> io::Result<Metadata> {
        self.0.metadata()
    }
    /// That of a link itself.
    pub fn own_metadata(&self) -> io::Result<Metadata> {
        self.0.symlink_metadata()
    }
    pub fn exists(&self) -> bool {
        self.0.exists()
    }
    /// The name of what it is, if it is a link.
    pub fn follow(self) -> io::Result<Host> {
        if self.0.is_symlink() { self.0.canonicalize().map(Host) } else { Ok(self) }
    }

    /// With the host's flags.
    pub fn open_with(&self, flags: i32) -> io::Result<OwnedFd> {
        match unsafe { libc::open(self.c()?.as_ptr(), flags | libc::O_CLOEXEC, 0o644) } {
            fd @ 0.. => Ok(unsafe { OwnedFd::from_raw_fd(fd) }),
            _ => Err(io::Error::last_os_error()),
        }
    }
    /// For reading.
    pub fn open(&self) -> io::Result<File> {
        File::open(&self.0)
    }
    pub fn read(&self) -> io::Result<Vec<u8>> {
        std::fs::read(&self.0)
    }
    /// Puts a file with these contents in its place, and a crash leaves one or the other.
    pub fn store(&self, data: &[u8]) -> io::Result<()> {
        wk_registry::write_file_atomic(&self.0, data)
    }
    /// The names in a directory that are Unicode, in any order.
    pub fn names(&self) -> io::Result<impl Iterator<Item = String> + use<>> {
        Ok(self.0.read_dir()?.filter_map(|e| e.ok()?.file_name().into_string().ok()))
    }
    pub fn is_empty(&self) -> io::Result<bool> {
        Ok(self.0.read_dir()?.next().is_none())
    }

    pub fn make_dir(&self) -> io::Result<()> {
        std::fs::create_dir(&self.0)
    }
    pub fn remove(&self) -> io::Result<()> {
        std::fs::remove_file(&self.0)
    }
    pub fn remove_dir(&self) -> io::Result<()> {
        std::fs::remove_dir(&self.0)
    }
    pub fn rename(&self, to: &Host) -> io::Result<()> {
        std::fs::rename(&self.0, &to.0)
    }
    /// Gives it `to` as another name.
    pub fn link(&self, to: &Host) -> io::Result<()> {
        std::fs::hard_link(&self.0, &to.0)
    }

    pub fn set_mode(&self, mode: u32) -> io::Result<()> {
        std::fs::set_permissions(&self.0, Permissions::from_mode(mode))
    }
    /// The times of the last access and the last change.
    pub fn set_times(&self, times: [libc::timespec; 2]) -> io::Result<()> {
        checked(unsafe { libc::utimensat(libc::AT_FDCWD, self.c()?.as_ptr(), times.as_ptr(), 0) })
    }

    /// An extended attribute of at most `most` bytes.
    pub fn attribute(&self, name: &CStr, most: usize) -> io::Result<Vec<u8>> {
        let (path, mut b) = (self.c()?, vec![0u8; most]);
        let n = unsafe { libc::getxattr(path.as_ptr(), name.as_ptr(), b.as_mut_ptr().cast(), most) };
        b.truncate(usize::try_from(n).map_err(|_| io::Error::last_os_error())?);
        Ok(b)
    }
    pub fn set_attribute(&self, name: &CStr, data: &[u8]) -> io::Result<()> {
        checked(unsafe { libc::setxattr(self.c()?.as_ptr(), name.as_ptr(), data.as_ptr().cast(), data.len(), 0) })
    }
    pub fn take_attribute(&self, name: &CStr) -> io::Result<()> {
        checked(unsafe { libc::removexattr(self.c()?.as_ptr(), name.as_ptr()) })
    }
}

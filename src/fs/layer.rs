//! Changes to drive C: that are kept apart from its image, which stays as it is. A directory `up`
//! has what is new or changed, under the names that the guest sees. Besides that it has symbolic links
//! with a backslash, which no name of the guest's can have. They say what of the image is seen:
//!
//! - `\NAME` in a directory: not the image's NAME, which is in the directory that shows through here.
//!   It stays when there is a new NAME, and so a new directory does not show what the old one had. For
//!   a name that is too long with the backslash it is `\\` with a number, and the target is the name.
//! - `\` in a directory: the one that its target names shows through here, and not the one in the
//!   same place.
//! - NAME, with a target that starts with a backslash: a file of the image, which has moved.
//!
//! Each step is one call of the host's, and the order of them is such that the end of wkernel between two
//! leaves what there was before, or what should be. A whole directory moves in one step, with
//! all that is said about what is in it. The host never follows these links: they are read at the
//! start, and lead to nothing but files of the image.
//!
//! All processes share the tree, which is what `up` says. Who changes `up` has its lock for himself until
//! both agree again. Who looks for a name has the lock only until he knows where the file is, and
//! goes to the host without it. That is as if he had come before the change: the image's files do not
//! change, and what is in `up` is found or not by its name as with any other directory. Only
//! who opens a file of the image looks again after that, as it may have been copied meanwhile.
//! Contents are copied without the lock, to another place; the first copy that is ready counts.
//! Who has a lock of this file takes no other than one of this file, first the tree's.
use crate::{catalog, fs::Host, lock::{Mutex, Reading, Shared, Writing}};
use std::{
    collections::{HashMap, HashSet},
    ffi::{CStr, CString, OsStr, OsString},
    fs::{self, File, Metadata, Permissions},
    hash::{Hash, Hasher},
    io::{self, ErrorKind},
    ops::{Deref, DerefMut},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
        },
    },
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::*},
    },
};

/// A file by the host's device and number.
pub type Id = (u64, u64);

/// All paths are relative: to the drive as the guest sees it, or to the image.
pub struct Layer {
    /// Keeps other systems off, until the last process of this one has ended.
    _lock: File,
    image: PathBuf,
    up: PathBuf,
    /// On the same file system as `up`, for what is not complete yet.
    work: PathBuf,
    /// The devices of the image and of `up`.
    devices: (u64, u64),
    tree: Shared<Tree>,
    /// Copies of what is in the image go by the number that the guest knows. One that has gone is
    /// forgotten when a new file gets its number of the host's: until then somebody may have it open.
    ids: Mutex<HashMap<Id, Id>>,
    /// The names in directories of the image, as far as they were put together with others.
    listed: Mutex<HashMap<PathBuf, Arc<Vec<OsString>>>>,
    spares: AtomicU64,
    #[cfg(test)]
    steps: std::sync::atomic::AtomicI32,
}

/// What `up` says.
#[derive(Default)]
struct Tree {
    /// The directories in it.
    dirs: HashMap<PathBuf, Dir>,
    /// Where files and directories of the image are that are not seen in their own place.
    moved: Vec<(PathBuf, PathBuf)>,
    /// Somebody is at it, or ended while he was.
    busy: bool,
}

#[derive(Default)]
struct Dir {
    /// The directory of the image that shows through.
    image: Option<PathBuf>,
    own: HashMap<OsString, Own>,
    /// The names in the image that are not seen.
    gone: HashSet<OsString>,
}

#[derive(PartialEq)]
enum Own {
    New,
    /// Of the file that the image has in the same place.
    Copy,
    Dir,
    Image(PathBuf),
}

#[derive(PartialEq)]
enum At {
    Up,
    /// There, if the image has it.
    Image(PathBuf),
    Nowhere,
}

fn error(e: i32) -> io::Error {
    io::Error::from_raw_os_error(e)
}

/// `dir` itself, if nothing is to follow.
fn join(dir: &Path, rest: &Path) -> PathBuf {
    if rest.as_os_str().is_empty() { dir.into() } else { dir.join(rest) }
}

/// A path in the image, if it cannot lead out of it.
fn inside(image: &Path, path: &OsStr) -> Option<PathBuf> {
    let (path, image) = (Path::new(path), image.canonicalize().ok()?);
    let plain = path.components().all(|c| matches!(c, Component::Normal(_)));
    (plain && image.join(path).canonicalize().ok()? == image.join(path)).then(|| path.into())
}

fn with_mark(name: &OsStr) -> OsString {
    let mut s = OsString::from("\\");
    s.push(name);
    s
}

/// What follows the backslash.
fn marked(name: &OsStr) -> Option<&OsStr> {
    name.as_bytes().strip_prefix(b"\\").map(OsStr::from_bytes)
}

fn split(path: &Path) -> io::Result<(&Path, &OsStr)> {
    // The root can be neither made nor moved.
    path.parent().zip(path.file_name()).ok_or_else(|| error(libc::EBUSY))
}

impl Tree {
    fn at(&self, path: &Path) -> At {
        if self.dirs.contains_key(path) {
            return At::Up;
        }
        for above in path.ancestors().skip(1) {
            let Some(d) = self.dirs.get(above) else { continue };
            let mut rest = path.strip_prefix(above).expect("it is above").components();
            let name = rest.next().expect("it is not the same").as_os_str();
            return match (d.own.get(name), &d.image) {
                (Some(Own::Image(p)), _) => At::Image(join(p, rest.as_path())),
                (Some(_), _) => At::Up,
                (None, Some(i)) if !d.gone.contains(name) => At::Image(join(&i.join(name), rest.as_path())),
                _ => At::Nowhere,
            };
        }
        At::Nowhere
    }

    /// The directory that `path` is in, which is in `up`, and its name there.
    fn place<'a>(&mut self, path: &'a Path) -> io::Result<(&mut Dir, &'a OsStr)> {
        let (dir, name) = split(path)?;
        Ok((self.dirs.get_mut(dir).ok_or_else(|| error(libc::ENOENT))?, name))
    }

    fn set_moved(&mut self, image: PathBuf, to: &Path) {
        self.moved.retain(|m| m.0 != image);
        self.moved.push((image, to.into()));
    }

    /// Where the guest sees a file of the image.
    fn seen(&self, image: &Path) -> PathBuf {
        let all = self.moved.iter().filter_map(|(from, to)| Some((from, join(to, image.strip_prefix(from).ok()?))));
        all.max_by_key(|(from, _)| from.components().count()).map_or_else(|| image.into(), |m| m.1)
    }

    /// Forgets a file, or a directory with all in it.
    fn forget(&mut self, path: &Path) {
        self.dirs.retain(|p, _| !p.starts_with(path));
        self.moved.retain(|m| !m.1.starts_with(path));
    }

    fn rename(&mut self, from: &Path, to: &Path) {
        let new = |p: &Path| p.strip_prefix(from).ok().map(|rest| join(to, rest));
        let dirs: Vec<_> = self.dirs.keys().filter_map(|p| Some((p.clone(), new(p)?))).collect();
        for (old, new) in dirs {
            let d = self.dirs.remove(&old).expect("it was there");
            self.dirs.insert(new, d);
        }
        for m in &mut self.moved {
            if let Some(p) = new(&m.1) {
                m.1 = p;
            }
        }
    }
}

/// Held while `up` changes.
struct Change<'a>(Writing<'a, Tree>);
impl Deref for Change<'_> {
    type Target = Tree;
    fn deref(&self) -> &Tree {
        &self.0
    }
}
impl DerefMut for Change<'_> {
    fn deref_mut(&mut self) -> &mut Tree {
        &mut self.0
    }
}
impl Drop for Change<'_> {
    fn drop(&mut self) {
        self.0.busy = false;
    }
}

/// Gives `to` what the host keeps of `from` besides the contents.
fn dress(from: &Path, m: &Metadata, to: &Path) -> io::Result<()> {
    let (from, c) = (CString::new(from.as_os_str().as_bytes())?, CString::new(to.as_os_str().as_bytes())?);
    let mut names = vec![0u8; 65536];
    let n = unsafe { libc::listxattr(from.as_ptr(), names.as_mut_ptr().cast(), names.len()) };
    names.truncate(n.max(0) as usize);
    for name in names.split_inclusive(|b| *b == 0).filter(|n| n.starts_with(b"user.") && !n.starts_with(b"user.overlay.")) {
        let mut b = vec![0u8; 65536];
        let n = unsafe { libc::getxattr(from.as_ptr(), name.as_ptr().cast(), b.as_mut_ptr().cast(), b.len()) };
        let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        if unsafe { libc::setxattr(c.as_ptr(), name.as_ptr().cast(), b.as_ptr().cast(), n, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // Files are made in a directory also if it is read-only.
    let mode = m.mode() & 0o777 | if m.is_dir() { 0o700 } else { 0 };
    fs::set_permissions(to, Permissions::from_mode(mode))?;
    let time = |tv_sec, tv_nsec| libc::timespec { tv_sec, tv_nsec };
    let times = [time(m.atime(), m.atime_nsec()), time(m.mtime(), m.mtime_nsec())];
    match unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

pub fn host_open(path: &Path, flags: i32) -> io::Result<OwnedFd> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    match unsafe { libc::open(path.as_ptr(), flags | libc::O_CLOEXEC, 0o644) } {
        fd @ 0.. => Ok(unsafe { OwnedFd::from_raw_fd(fd) }),
        _ => Err(io::Error::last_os_error()),
    }
}

impl Layer {
    /// `changes` is a directory that may be new, or one that an overlay of Linux had before.
    pub fn new(image: &Path, changes: &Path) -> io::Result<Layer> {
        let [up, work] = ["up", "work"].map(|d| changes.join(d));
        fs::create_dir_all(&up)?;
        fs::create_dir_all(&work)?;
        let lock = File::open(changes)?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let layer = Layer {
            devices: (fs::metadata(image)?.dev(), fs::metadata(&up)?.dev()),
            _lock: lock,
            image: image.into(),
            up,
            work,
            tree: Shared::new(Tree::default()),
            ids: Default::default(),
            listed: Default::default(),
            spares: Default::default(),
            #[cfg(test)]
            steps: i32::MAX.into(),
        };
        // The directory that Linux makes there. Nobody may read it.
        let theirs = layer.work.join("work");
        *layer.tree.write() = layer.load()?;
        if theirs.exists() {
            fs::set_permissions(&theirs, Permissions::from_mode(0o700))?;
        }
        fs::remove_dir_all(&layer.work)?;
        fs::create_dir(&layer.work)?;
        Ok(layer)
    }

    /// Does one step. A test can have the system end before any of them.
    fn step(&self, f: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        #[cfg(test)]
        if self.steps.fetch_sub(1, Relaxed) <= 0 {
            return Err(error(libc::EIO));
        }
        f()
    }

    fn spare(&self) -> PathBuf {
        self.work.join(self.spares.fetch_add(1, Relaxed).to_string())
    }

    fn load(&self) -> io::Result<Tree> {
        let mut t = Tree::default();
        self.load_dir(&mut t, Path::new(""), Some(PathBuf::new()))?;
        Ok(t)
    }

    /// `image` is what shows through if `up` says nothing else.
    fn load_dir(&self, t: &mut Tree, path: &Path, image: Option<PathBuf>) -> io::Result<()> {
        let (here, mut d, mut rest) = (join(&self.up, path), Dir { image, ..Default::default() }, vec![]);
        for e in fs::read_dir(&here)? {
            let (e, name) = e.map(|e| (e.file_type(), e.file_name()))?;
            let (kind, file) = (e?, here.join(&name));
            if kind.is_symlink() {
                let target = fs::read_link(&file)?;
                let image = || marked(target.as_os_str()).and_then(|p| inside(&self.image, p));
                match marked(&name) {
                    Some(n) if n.is_empty() => {
                        d.image = image();
                        match &d.image {
                            Some(i) => t.set_moved(i.clone(), path),
                            None => gap!("{file:?} leads to no directory of the image"),
                        }
                    }
                    Some(n) if marked(n).is_some() => _ = d.gone.insert(target.into()),
                    Some(n) => _ = d.gone.insert(n.into()),
                    None => match image() {
                        Some(i) => {
                            t.set_moved(i.clone(), &path.join(&name));
                            d.own.insert(name, Own::Image(i));
                        }
                        None => gap!("{file:?} leads to no file of the image"),
                    },
                }
            } else if kind.is_char_device() && fs::symlink_metadata(&file)?.rdev() == 0 {
                // This and the attribute are how an overlay of Linux says it.
                mark(&here, &name)?;
                fs::remove_file(&file)?;
                d.gone.insert(name);
            } else {
                rest.push((name, file, kind.is_dir()));
            }
        }
        if let Some(i) = &d.image {
            self.is_copy(&fs::metadata(&here)?, &fs::metadata(join(&self.image, i))?);
        }
        for (name, file, is_dir) in rest {
            const OPAQUE: &CStr = c"user.overlay.opaque";
            let host = Host::named(&file);
            if is_dir && host.attribute(OPAQUE, 8).is_ok_and(|b| b == b"y") {
                mark(&here, &name)?;
                host.take_attribute(OPAQUE)?;
                d.gone.insert(name.clone());
            }
            let image = d.image.as_ref().filter(|_| !d.gone.contains(&name)).map(|i| i.join(&name));
            let same = image.and_then(|i| Some((fs::symlink_metadata(self.image.join(&i)).ok()?, i)));
            let same = same.filter(|(m, _)| m.is_dir() == is_dir);
            if let Some((m, _)) = same.as_ref().filter(|_| !is_dir) {
                self.is_copy(&fs::symlink_metadata(&file)?, m);
            }
            let own = match &same {
                _ if is_dir => Own::Dir,
                Some(_) => Own::Copy,
                None => Own::New,
            };
            if is_dir {
                self.load_dir(t, &path.join(&name), same.map(|s| s.1))?;
            }
            d.own.insert(name, own);
        }
        t.dirs.insert(path.into(), d);
        Ok(())
    }

    fn tree(&self) -> Reading<'_, Tree> {
        loop {
            let t = self.tree.read();
            if !t.busy {
                return t;
            }
            drop(t);
            drop(self.change());
        }
    }

    fn change(&self) -> Change<'_> {
        let mut t = self.tree.write();
        if t.busy {
            // Somebody ended in the middle of it. What he left in memory is not even to be freed.
            match self.load() {
                Ok(new) => std::mem::forget(std::mem::replace(&mut *t, new)),
                Err(e) => gap!("the changes of the drive cannot be read again: {e}"),
            }
        }
        t.busy = true;
        Change(t)
    }

    fn is_copy(&self, copy: &Metadata, of: &Metadata) {
        self.ids.lock().insert((copy.dev(), copy.ino()), (of.dev(), of.ino()));
    }

    fn is_new(&self, m: &Metadata) {
        self.ids.lock().remove(&(m.dev(), m.ino()));
    }

    /// The number of a file that the guest knows.
    pub fn id(&self, m: &Metadata) -> Id {
        let own = (m.dev(), m.ino());
        match self.ids.lock().get(&own) {
            Some(id) => *id,
            // The drive is one device.
            _ if own.0 == self.devices.1 && own.0 != self.devices.0 => (self.devices.0, own.1 | 1 << 63),
            _ => own,
        }
    }

    /// The directory of the host's that gets the changes.
    pub fn up(&self) -> &Path {
        &self.up
    }

    fn in_tree(&self, t: &Tree, path: &Path) -> io::Result<PathBuf> {
        match t.at(path) {
            At::Up => Ok(join(&self.up, path)),
            At::Image(p) => Ok(join(&self.image, &p)),
            At::Nowhere => Err(error(libc::ENOENT)),
        }
    }

    /// Where the host has it, to be read only. It need not be there.
    pub fn find(&self, path: &Path) -> io::Result<PathBuf> {
        self.in_tree(&self.tree(), path)
    }

    fn stat(&self, t: &Tree, path: &Path) -> io::Result<Metadata> {
        fs::symlink_metadata(self.in_tree(t, path)?)
    }

    /// The name that the guest sees for a file of the host's, if that is one of the drive.
    pub fn seen(&self, host: &Path) -> Option<PathBuf> {
        if let Ok(p) = host.strip_prefix(&self.up) {
            return Some(p.into());
        }
        Some(self.tree().seen(host.strip_prefix(&self.image).ok()?))
    }

    /// Whether a file of the image has not been copied, and its path there, which is also given for a
    /// directory that one of the image shows through.
    pub fn origin(&self, path: &Path) -> (bool, Option<PathBuf>) {
        let t = self.tree();
        match t.at(path) {
            At::Image(p) => (true, Some(p)),
            _ => (false, t.dirs.get(path).and_then(|d| d.image.clone())),
        }
    }

    pub fn names(&self, path: &Path) -> io::Result<Vec<OsString>> {
        self.names_in(&self.tree(), path)
    }

    fn names_in(&self, t: &Tree, path: &Path) -> io::Result<Vec<OsString>> {
        let read = |dir: PathBuf| fs::read_dir(dir)?.map(|e| Ok(e?.file_name())).collect::<io::Result<Vec<_>>>();
        let Some(d) = t.dirs.get(path) else { return read(self.in_tree(t, path)?) };
        let mut all: Vec<_> = d.own.keys().cloned().collect();
        if let Some(image) = &d.image {
            let known = self.listed.lock().get(image).cloned();
            let below = match known {
                Some(b) => b,
                None => {
                    let b = Arc::new(read(join(&self.image, image))?);
                    self.listed.lock().insert(image.clone(), b.clone());
                    b
                }
            };
            all.extend(below.iter().filter(|n| !d.gone.contains(*n) && !d.own.contains_key(*n)).cloned());
        }
        Ok(all)
    }

    /// Has a directory in `up`, with those above it.
    fn raise_dir(&self, t: &mut Tree, path: &Path) -> io::Result<()> {
        if t.dirs.contains_key(path) {
            return Ok(());
        }
        self.raise_dir(t, split(path)?.0)?;
        let image = match t.at(path) {
            At::Image(p) => p,
            At::Up => return Err(error(libc::ENOTDIR)),
            At::Nowhere => return Err(error(libc::ENOENT)),
        };
        let (from, new) = (self.image.join(&image), self.spare());
        let m = fs::symlink_metadata(&from)?;
        if !m.is_dir() {
            return Err(error(libc::ENOTDIR));
        }
        fs::create_dir(&new)?;
        dress(&from, &m, &new)?;
        self.is_copy(&fs::symlink_metadata(&new)?, &m);
        self.step(|| fs::rename(&new, self.up.join(path)))?;
        let (dir, name) = t.place(path)?;
        dir.own.insert(name.into(), Own::Dir);
        t.dirs.insert(path.into(), Dir { image: Some(image), ..Default::default() });
        Ok(())
    }

    /// Has the image's file with this name not seen, if there is one. The directory is in `up`.
    fn hide(&self, t: &mut Tree, path: &Path) -> io::Result<()> {
        let (d, name) = t.place(path)?;
        let Some(image) = d.image.as_ref().filter(|_| !d.gone.contains(name)) else { return Ok(()) };
        if fs::symlink_metadata(self.image.join(image).join(name)).is_ok() {
            self.step(|| mark(self.up.join(path).parent().expect("it is below"), name))?;
            d.gone.insert(name.into());
            if let Some(own @ Own::Copy) = d.own.get_mut(name) {
                *own = Own::New;
            }
        }
        Ok(())
    }

    /// Has a file or directory in `up`, where it can be changed, and gives its name there.
    pub fn raise(&self, path: &Path) -> io::Result<PathBuf> {
        self.copy(path, true)
    }

    /// Without `whole` the contents are left out.
    fn copy(&self, path: &Path, whole: bool) -> io::Result<PathBuf> {
        let up = join(&self.up, path);
        let at = self.tree().at(path);
        let image = match &at {
            At::Up => return Ok(up),
            At::Image(p) => p,
            At::Nowhere => return Err(error(libc::ENOENT)),
        };
        let from = join(&self.image, image);
        let m = fs::symlink_metadata(&from)?;
        if m.is_dir() {
            return self.raise_dir(&mut self.change(), path).map(|()| up);
        }
        if !m.is_file() {
            return Err(error(libc::ELOOP));
        }
        let new = self.spare();
        let done = self.copy_to(&from, &m, &new, whole).and_then(|()| {
            let mut t = self.change();
            if t.at(path) != at {
                // It went away meanwhile, or somebody else was faster.
                fs::remove_file(&new)?;
                return if t.at(path) == At::Up { Ok(()) } else { Err(error(libc::ENOENT)) };
            }
            self.raise_dir(&mut t, split(path)?.0)?;
            let (d, name) = t.place(path)?;
            let same = !matches!(d.own.get(name), Some(Own::Image(_)));
            if !same {
                catalog::carry(image, &Host::named(&new))?;
            }
            self.step(|| fs::rename(&new, &up))?;
            d.own.insert(name.into(), if same { Own::Copy } else { Own::New });
            Ok(())
        });
        if done.is_err() {
            _ = fs::remove_file(&new);
        }
        done.map(|()| up)
    }

    fn copy_to(&self, from: &Path, m: &Metadata, to: &Path, whole: bool) -> io::Result<()> {
        let mut file = File::options().write(true).create_new(true).mode(0o600).open(to)?;
        if whole {
            // This shares the blocks if the host's file system can.
            io::copy(&mut File::open(from)?, &mut file)?;
        }
        dress(from, m, to)?;
        self.is_copy(&file.metadata()?, m);
        Ok(())
    }

    /// With the host's flags.
    pub fn open(&self, path: &Path, flags: i32) -> io::Result<OwnedFd> {
        let flags = flags | libc::O_NOFOLLOW;
        let reads = flags & libc::O_ACCMODE == libc::O_RDONLY && flags & (libc::O_CREAT | libc::O_TRUNC) == 0;
        if reads || flags & libc::O_PATH != 0 {
            loop {
                let p = self.find(path)?;
                let fd = host_open(&p, flags)?;
                if p.starts_with(&self.up) || self.find(path).is_ok_and(|now| now == p) {
                    return Ok(fd);
                }
            }
        }
        let up = self.up.join(path);
        loop {
            let at = self.find(path);
            match at {
                Ok(p) if p == up => return host_open(&up, if flags & libc::O_EXCL == 0 { flags & !libc::O_CREAT } else { flags }),
                Ok(p) if fs::symlink_metadata(&p).is_ok() => {
                    if flags & libc::O_EXCL != 0 {
                        return Err(error(libc::EEXIST));
                    }
                    self.copy(path, flags & libc::O_TRUNC == 0)?;
                }
                _ if flags & libc::O_CREAT == 0 => return Err(error(libc::ENOENT)),
                _ => {
                    let mut t = self.change();
                    if self.stat(&t, path).is_ok() {
                        continue;
                    }
                    self.raise_dir(&mut t, split(path)?.0)?;
                    let mut file = Err(error(libc::ENOENT));
                    self.step(|| {
                        file = host_open(&up, flags);
                        Ok(())
                    })?;
                    let file = File::from(file?);
                    self.is_new(&file.metadata()?);
                    let (d, name) = t.place(path)?;
                    d.own.insert(name.into(), Own::New);
                    return Ok(file.into());
                }
            }
        }
    }

    /// Puts a new file with these contents in its place.
    pub fn store(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        let (new, up) = (self.spare(), self.up.join(path));
        wk_registry::write_file_atomic(&new, data)?;
        self.is_new(&fs::symlink_metadata(&new)?);
        let mut t = self.change();
        self.raise_dir(&mut t, split(path)?.0)?;
        if self.stat(&t, path).is_ok_and(|m| m.is_dir()) {
            return Err(error(libc::EISDIR));
        }
        self.step(|| fs::rename(&new, &up))?;
        let (d, name) = t.place(path)?;
        d.own.insert(name.into(), Own::New);
        self.hide(&mut t, path)?;
        drop(t);
        File::open(up.parent().expect("it is below"))?.sync_all()
    }

    pub fn make_dir(&self, path: &Path) -> io::Result<()> {
        let mut t = self.change();
        if self.stat(&t, path).is_ok() {
            return Err(error(libc::EEXIST));
        }
        self.raise_dir(&mut t, split(path)?.0)?;
        let up = self.up.join(path);
        self.step(|| fs::create_dir(&up))?;
        self.is_new(&fs::symlink_metadata(&up)?);
        let (d, name) = t.place(path)?;
        d.own.insert(name.into(), Own::Dir);
        t.dirs.insert(path.into(), Dir::default());
        Ok(())
    }

    pub fn remove(&self, path: &Path) -> io::Result<()> {
        let mut t = self.change();
        if self.stat(&t, path)?.is_dir() {
            return Err(error(libc::EISDIR));
        }
        self.raise_dir(&mut t, split(path)?.0)?;
        self.hide(&mut t, path)?;
        let (d, name) = t.place(path)?;
        if d.own.contains_key(name) {
            self.step(|| fs::remove_file(self.up.join(path)))?;
            d.own.remove(name);
        }
        t.forget(path);
        Ok(())
    }

    pub fn remove_dir(&self, path: &Path) -> io::Result<()> {
        self.remove_dir_in(&mut self.change(), path)
    }

    fn remove_dir_in(&self, t: &mut Tree, path: &Path) -> io::Result<()> {
        if !self.names_in(t, path)?.is_empty() {
            return Err(error(libc::ENOTEMPTY));
        }
        self.raise_dir(t, split(path)?.0)?;
        self.hide(t, path)?;
        let (d, name) = t.place(path)?;
        if d.own.contains_key(name) {
            // There may still be links in it that say what is not seen.
            let old = self.spare();
            self.step(|| fs::rename(self.up.join(path), &old))?;
            d.own.remove(name);
            fs::remove_dir_all(old)?;
        }
        t.forget(path);
        Ok(())
    }

    pub fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        if from == to {
            return Ok(());
        }
        if to.starts_with(from) {
            return Err(error(libc::EINVAL));
        }
        let mut t = self.change();
        let t = &mut *t;
        let is_dir = self.stat(t, from)?.is_dir();
        self.raise_dir(t, split(from)?.0)?;
        self.raise_dir(t, split(to)?.0)?;
        match self.stat(t, to) {
            Ok(m) if is_dir && !m.is_dir() => return Err(error(libc::ENOTDIR)),
            Ok(m) if !is_dir && m.is_dir() => return Err(error(libc::EISDIR)),
            Ok(_) if is_dir => self.remove_dir_in(t, to)?,
            _ => {}
        }
        let (old, new) = (self.up.join(from), self.up.join(to));
        // First it is in `up` and says by itself what of the image it is. Then that can go from its place.
        let image = if is_dir {
            self.raise_dir(t, from)?;
            let image = t.dirs[from].image.clone();
            if let Some(i) = &image {
                self.step(|| link_to(i, &old.join("\\")))?;
            }
            image
        } else {
            let at = t.at(from);
            let (d, name) = t.place(from)?;
            match at {
                At::Image(p) => {
                    if !d.own.contains_key(name) {
                        self.step(|| link_to(&p, &old))?;
                        d.own.insert(name.into(), Own::Image(p.clone()));
                    }
                    Some(p)
                }
                // Who has the image's file open has to find the copy.
                _ => d.image.as_ref().filter(|_| d.own.get(name) == Some(&Own::Copy)).map(|i| i.join(name)),
            }
        };
        self.hide(t, from)?;
        if is_dir {
            // What the image has there would show through.
            self.hide(t, to)?;
        }
        self.step(|| fs::rename(&old, &new))?;
        let (d, name) = t.place(from)?;
        let own = d.own.remove(name).expect("it is in `up`");
        let (d, name) = t.place(to)?;
        d.own.insert(name.into(), if own == Own::Copy { Own::New } else { own });
        t.forget(to);
        t.rename(from, to);
        if let Some(i) = image {
            t.set_moved(i, to);
        }
        self.hide(t, to)
    }

    /// Gives a file `to` as another name.
    pub fn link(&self, from: &Path, to: &Path) -> io::Result<()> {
        let file = self.raise(from)?;
        let mut t = self.change();
        if self.stat(&t, to).is_ok() {
            return Err(error(libc::EEXIST));
        }
        self.raise_dir(&mut t, split(to)?.0)?;
        self.step(|| fs::hard_link(file, self.up.join(to)))?;
        let (d, name) = t.place(to)?;
        d.own.insert(name.into(), Own::New);
        Ok(())
    }

    /// Has a descriptor that is open on a file of the image lead to what can be changed in its place.
    pub fn raise_open(&self, fd: i32) -> io::Result<()> {
        let now = fs::read_link(format!("/proc/self/fd/{fd}"))?;
        let Ok(image) = now.strip_prefix(&self.image) else { return Ok(()) };
        let path = self.tree().seen(image);
        // Another file may have its name now.
        let (host, id) = (File::open(format!("/proc/self/fd/{fd}"))?.metadata()?, |p| fs::symlink_metadata(p));
        if self.find(&path).and_then(id).map(|m| self.id(&m))? != self.id(&host) {
            return Err(error(libc::ENOENT));
        }
        let up = self.raise(&path)?;
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        let new = host_open(&up, flags & (libc::O_ACCMODE | libc::O_PATH | libc::O_DIRECTORY) | libc::O_NOFOLLOW)?;
        if unsafe { libc::dup3(new.as_raw_fd(), fd, libc::O_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Has a name of the image not seen in a directory of `up`.
fn mark(dir: &Path, name: &OsStr) -> io::Result<()> {
    let mark = with_mark(name);
    if mark.len() <= 255 {
        return point("gone".as_ref(), &dir.join(mark));
    }
    let mut h = std::hash::DefaultHasher::new();
    name.hash(&mut h);
    let mut n = h.finish();
    // Another name may have the same number.
    while let Err(e) = point(name, &dir.join(format!("\\\\{n:016x}"))) {
        if e.kind() != ErrorKind::AlreadyExists {
            return Err(e);
        }
        n = n.wrapping_add(1);
    }
    Ok(())
}

fn link_to(image: &Path, link: &Path) -> io::Result<()> {
    point(&with_mark(image.as_os_str()), link)
}

/// Makes a link, if there is not one with the same target already.
fn point(target: &OsStr, link: &Path) -> io::Result<()> {
    symlink(target, link).or_else(|e| match fs::read_link(link) {
        Ok(t) if t == target => Ok(()),
        _ => Err(e),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct Place(PathBuf);
    impl Drop for Place {
        fn drop(&mut self) {
            _ = fs::remove_dir_all(&self.0);
        }
    }
    impl Place {
        fn new(name: &str) -> Place {
            Place::new_in(&std::env::temp_dir(), name)
        }
        fn new_in(dir: &Path, name: &str) -> Place {
            let p = Place(dir.canonicalize().unwrap().join(format!("wk-layer-{name}-{}", std::process::id())));
            _ = fs::remove_dir_all(&p.0);
            for d in ["image/dir/below", "image/other", "image/empty"] {
                fs::create_dir_all(p.0.join(d)).unwrap();
            }
            for f in ["a", "b", "dir/x", "dir/y", "dir/below/z", "other/w"] {
                fs::write(p.0.join("image").join(f), f).unwrap();
            }
            p
        }
        fn layer(&self) -> Layer {
            self.with("changes")
        }
        fn with(&self, changes: &str) -> Layer {
            // A child of another test may still have the one before.
            let all = (0..200).map(|_| Layer::new(&self.0.join("image"), &self.0.join(changes)));
            let wait = |r: &io::Result<_>| if r.is_err() { std::thread::sleep(std::time::Duration::from_millis(10)) };
            all.inspect(wait).find_map(Result::ok).unwrap()
        }
    }

    type View = BTreeMap<PathBuf, Option<String>>;
    fn add(l: &Layer, dir: &Path, all: &mut View) {
        for name in l.names(dir).unwrap() {
            let p = dir.join(name);
            if fs::symlink_metadata(l.find(&p).unwrap()).unwrap().is_dir() {
                assert!(all.insert(p.clone(), None).is_none());
                add(l, &p, all);
            } else {
                let text = io::read_to_string(File::from(l.open(&p, libc::O_RDONLY).unwrap())).unwrap();
                assert!(all.insert(p, Some(text)).is_none());
            }
        }
    }
    fn view(l: &Layer) -> View {
        let mut all = View::new();
        add(l, Path::new(""), &mut all);
        all
    }
    fn p(s: &str) -> &Path {
        Path::new(s)
    }
    fn write(l: &Layer, path: &str, text: &str) -> io::Result<()> {
        let fd = l.open(p(path), libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC)?;
        io::Write::write_all(&mut File::from(fd), text.as_bytes())
    }
    fn names(l: &Layer, dir: &str) -> Vec<String> {
        let mut all: Vec<_> = l.names(p(dir)).unwrap().into_iter().map(|n| n.into_string().unwrap()).collect();
        all.sort();
        all
    }

    /// One thing that can be done to the drive.
    type Act = fn(&Layer) -> io::Result<()>;
    /// What is done before, and what the end of the system may come in the middle of.
    const ACTS: [(Act, Act); 17] = [
        (|_| Ok(()), |l| l.remove(p("a"))),
        (|l| l.raise(p("a")).map(drop), |l| l.remove(p("a"))),
        (|_| Ok(()), |l| l.raise(p("dir/below/z")).map(drop)),
        (|_| Ok(()), |l| l.open(p("dir/below/new"), libc::O_RDWR | libc::O_CREAT).map(drop)),
        (|l| l.remove(p("dir/x")), |l| l.open(p("dir/x"), libc::O_RDWR | libc::O_CREAT).map(drop)),
        (|_| Ok(()), |l| l.rename(p("a"), p("dir/new"))),
        (|_| Ok(()), |l| l.rename(p("a"), p("b"))),
        (|l| write(l, "a", "changed"), |l| l.rename(p("a"), p("dir/x"))),
        (|l| l.rename(p("a"), p("c")), |l| l.rename(p("c"), p("b"))),
        (|_| Ok(()), |l| l.rename(p("dir"), p("other/dir"))),
        (|l| write(l, "dir/below/new", "new").and_then(|()| l.remove(p("dir/x"))), |l| l.rename(p("dir"), p("moved"))),
        (|l| l.rename(p("dir"), p("moved")), |l| l.rename(p("moved"), p("dir"))),
        (|_| Ok(()), |l| l.remove_dir(p("empty"))),
        (|l| l.remove_dir(p("empty")), |l| l.make_dir(p("empty"))),
        (|l| l.remove(p("other/w")), |l| l.remove_dir(p("other"))),
        (|_| Ok(()), |l| l.store(p("dir/x"), b"stored")),
        (|_| Ok(()), |l| l.link(p("a"), p("dir/second"))),
    ];

    #[test]
    fn an_end_at_any_step_leaves_old_or_new() {
        for (i, (first, act)) in ACTS.iter().enumerate() {
            let mut old = None;
            for steps in 0.. {
                let place = Place::new("step");
                let image = view(&place.with("none"));
                let l = place.layer();
                first(&l).unwrap();
                let before = view(&l);
                l.steps.store(steps, Relaxed);
                let r = act(&l);
                l.steps.store(i32::MAX, Relaxed);
                let now = view(&l);
                // The next who comes finds what the host has, and so does the next start.
                l.tree.write().busy = true;
                assert_eq!(view(&l), now, "{i} after {steps}");
                drop(l);
                assert_eq!(view(&place.layer()), now, "{i} after {steps}");
                assert_eq!(view(&place.with("none")), image, "{i}: the image has changed");
                if r.is_ok() {
                    assert!(steps > 0 && old.is_none_or(|o: View| o == before));
                    break;
                }
                // None of them is seen half done; what it is when all is done, the last round shows.
                let whole = Place::new("whole");
                let l = whole.layer();
                first(&l).and_then(|()| act(&l)).unwrap();
                assert!(now == before || now == view(&l), "{i} after {steps}: {now:?}");
                old = Some(before);
            }
        }
    }

    #[test]
    fn what_was_deleted_does_not_come_back() {
        let place = Place::new("back");
        let l = place.layer();
        l.remove(p("dir/x")).unwrap();
        l.remove(p("dir/y")).unwrap();
        l.remove(p("dir/below/z")).unwrap();
        l.remove_dir(p("dir/below")).unwrap();
        assert_eq!(l.remove_dir(p("other")).unwrap_err().raw_os_error(), Some(libc::ENOTEMPTY));
        l.remove_dir(p("dir")).unwrap();
        assert!(l.find(p("dir")).is_err() && l.find(p("dir/x")).is_err());
        l.make_dir(p("dir")).unwrap();
        write(&l, "dir/x", "new").unwrap();
        // One in the same place as the image's, which has moved, and that then comes back.
        l.rename(p("other"), p("dir/other")).unwrap();
        l.make_dir(p("other")).unwrap();
        let mut l = Some(l);
        for again in [false, true] {
            let l = if again { place.layer() } else { l.take().unwrap() };
            assert_eq!((names(&l, "dir"), names(&l, "other")), (vec!["other".into(), "x".into()], vec![]));
            assert_eq!(names(&l, "dir/other"), ["w"]);
        }
    }

    #[test]
    fn a_file_keeps_its_number() {
        let place = Place::new("number");
        let l = place.layer();
        let id = |l: &Layer, f: &str| l.id(&fs::symlink_metadata(l.find(p(f)).unwrap()).unwrap());
        let of = ["a", "b", "dir", "dir/below"].map(|f| id(&l, f));
        let all = |l: &Layer| ["a", "b", "dir", "dir/below"].map(|f| id(l, f));
        l.raise(p("a")).unwrap();
        l.raise(p("dir/below/z")).unwrap();
        assert_eq!(all(&l), of);
        l.link(p("b"), p("dir/second")).unwrap();
        assert_eq!((id(&l, "b"), id(&l, "dir/second")), (of[1], of[1]));
        write(&l, "dir/second", "both").unwrap();
        assert_eq!(view(&l)[p("b")].as_deref(), Some("both"));
        l.rename(p("dir"), p("moved")).unwrap();
        l.rename(p("moved/below"), p("below")).unwrap();
        assert_eq!((id(&l, "moved"), id(&l, "below")), (of[2], of[3]));
        drop(l);
        let l = place.layer();
        assert_eq!((id(&l, "a"), id(&l, "b"), id(&l, "moved/second"), id(&l, "moved"), id(&l, "below")), (of[0], of[1], of[1], of[2], of[3]));
        // A new file is another one.
        l.remove(p("a")).unwrap();
        write(&l, "a", "").unwrap();
        l.store(p("b"), b"").unwrap();
        assert!(id(&l, "a") != of[0] && id(&l, "b") != of[1]);
    }

    #[test]
    fn who_has_it_open_finds_its_name_and_its_copy() {
        let place = Place::new("open");
        let l = place.layer();
        let (a, x) = (l.open(p("a"), libc::O_PATH).unwrap(), l.open(p("dir/x"), libc::O_RDONLY).unwrap());
        let name = |fd: &OwnedFd| l.seen(&fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap()).unwrap();
        l.rename(p("a"), p("c")).unwrap();
        l.rename(p("dir/x"), p("dir/v")).unwrap();
        l.rename(p("dir"), p("moved")).unwrap();
        assert_eq!((name(&a), name(&x)), (p("c").into(), p("moved/v").into()));
        l.raise_open(x.as_raw_fd()).unwrap();
        assert_eq!(fs::read_link(format!("/proc/self/fd/{}", x.as_raw_fd())).unwrap(), l.find(p("moved/v")).unwrap());
        // Copied before it moves.
        write(&l, "c", "copy").unwrap();
        l.rename(p("c"), p("d")).unwrap();
        assert_eq!(name(&a), p("d"));
        l.remove(p("d")).unwrap();
        write(&l, "d", "another").unwrap();
        write(&l, "a", "another").unwrap();
        assert!(l.raise_open(a.as_raw_fd()).is_err());
    }

    #[test]
    fn a_name_can_be_as_long_as_the_hosts() {
        let place = Place::new("long");
        let long = ["n".repeat(255), "n".repeat(254), "\u{e9}".repeat(127) + "n"];
        long.iter().for_each(|n| fs::write(place.0.join("image/dir").join(n), "").unwrap());
        let l = place.layer();
        long.iter().for_each(|n| l.remove(&p("dir").join(n)).unwrap());
        drop(l);
        assert_eq!(names(&place.layer(), "dir"), ["below", "x", "y"]);
    }

    #[test]
    fn links_lead_to_the_image_only() {
        let place = Place::new("forged");
        drop(place.layer());
        symlink("..", place.0.join("image/out")).unwrap();
        let up = place.0.join("changes/up");
        fs::create_dir(up.join("sub")).unwrap();
        fs::write(place.0.join("secret"), "").unwrap();
        for (i, target) in ["\\../secret", "\\/etc/passwd", "\\out/secret", "/etc/passwd", "..", "\\none"].iter().enumerate() {
            symlink(target, up.join(format!("f{i}"))).unwrap();
        }
        symlink("\\..", up.join("sub/\\")).unwrap();
        let l = place.layer();
        assert_eq!(names(&l, ""), ["a", "b", "dir", "empty", "other", "out", "sub"]);
        assert!(names(&l, "sub").is_empty());
        for i in 0..6 {
            let f = format!("f{i}");
            assert!(l.open(p(&f), libc::O_RDONLY).is_err() && write(&l, &f, "x").is_err());
        }
        assert_eq!(fs::read(place.0.join("secret")).unwrap(), b"");
    }

    #[test]
    fn what_an_overlay_left_is_read() {
        // In a directory that is on an overlay itself such a device cannot be made.
        let place = Place::new_in(concat!(env!("CARGO_MANIFEST_DIR"), "/target").as_ref(), "overlay");
        let (up, work) = (place.0.join("changes/up"), place.0.join("changes/work/work"));
        fs::create_dir_all(up.join("dir")).unwrap();
        fs::create_dir_all(&work).unwrap();
        fs::set_permissions(&work, Permissions::from_mode(0)).unwrap();
        fs::write(up.join("dir/new"), "").unwrap();
        fs::write(up.join("b"), "changed").unwrap();
        Host::named(up.join("dir")).set_attribute(c"user.overlay.opaque", b"y").unwrap();
        let gone = CString::new(up.join("a").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mknod(gone.as_ptr(), libc::S_IFCHR, 0) }, 0);
        for _ in 0..2 {
            let l = place.layer();
            assert_eq!((names(&l, ""), names(&l, "dir")), (["b", "dir", "empty", "other"].map(String::from).into(), vec!["new".into()]));
        }
        assert!(!work.exists());
    }

    #[test]
    fn one_system_at_a_time() {
        let place = Place::new("twice");
        let _first = place.layer();
        assert!(Layer::new(&place.0.join("image"), &place.0.join("changes")).is_err());
        assert!(Layer::new(&place.0.join("image"), &place.0.join("others")).is_ok());
    }
}

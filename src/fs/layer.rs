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
//!
//! A file is copied before something writes to it, under all the names that it has: they are names of one
//! file of the host's then. That takes a step for each name, and an end between two leaves some names
//! with the copy and some with the image's file. Both have the same contents, as who copies writes only
//! after that, and the copy is still in `work` too. Who has the lock next, or starts next, finds it there
//! and gives it the other names before anybody can change it.
//!
//! Who opens a file of the image notes its descriptor, with the flags it was opened with. All processes
//! have one table of descriptors, so whoever copies the file puts the copy in the place of each
//! of them, opened with the same flags. A read that is under way ends with what it had begun, as if it had
//! come before; where a handle stands in the file is not the host's business. Who opens a file notes that
//! before he looks a second time, and who copies one looks at the notes after the name has changed, so one
//! of them sees the other. Contents are copied without the lock, to another place; the first copy that is
//! ready counts.
//!
//! A view of the image's file is made one of the copy, in all processes, before whoever had it copied goes
//! on to write. What is still to be done of that is in a list, which the next writer goes through if
//! somebody ended in the middle. It is done without the lock of the tree, as other processes do it themselves, and
//! nobody may have them open files for writing in the meantime.
//! Who has a lock of this file takes no other than one of this file, first the tree's.
use crate::{
    libc,
    catalog,
    fs::Host,
    lock::{Bell, Mutex, Reading, Shared, Writing},
};
use std::{
    collections::{HashMap, HashSet},
    ffi::{CStr, CString, OsStr, OsString},
    fs::{self, File, Metadata, Permissions},
    hash::{Hash, Hasher},
    io::{self, ErrorKind},
    ops::{Deref, DerefMut},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{DirEntryExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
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
    /// What is open that is still the image's.
    opens: Mutex<HashMap<RawFd, Open>>,
    /// Copies that the host may not have written to the disk yet.
    fresh: Mutex<Vec<File>>,
    /// Rung for each of them.
    pub copied: Bell,
    /// Says that a system runs, or ended without being asked.
    running: PathBuf,
    /// Copies that views of the image's files have to follow, and how that is done.
    placed: Mutex<Vec<(Id, OwnedFd)>>,
    follow: Follow,
    /// Held by who does it. Who writes waits for him.
    following: Mutex<()>,
    /// The names in directories of the image, as far as they were put together with others.
    listed: Mutex<HashMap<PathBuf, Arc<Vec<OsString>>>>,
    /// The files of the image with several names, once one of them has changed.
    linked: Mutex<Option<Arc<Linked>>>,
    /// Where they are kept for the next start, as to find them takes seconds if the host has not read the
    /// image's directories lately.
    links: PathBuf,
    spares: AtomicU64,
    #[cfg(test)]
    steps: std::sync::atomic::AtomicI32,
}

/// Has the views of a file of the image be views of the copy, which a descriptor is open for.
pub type Follow = fn(Id, RawFd);

struct Linked {
    dirs: Vec<PathBuf>,
    /// The number of a file, the place of its directory, and the name there; by number.
    names: Vec<(u64, u32, Box<OsStr>)>,
}

impl Linked {
    fn of(&self, number: u64) -> Vec<PathBuf> {
        let first = self.names.partition_point(|n| n.0 < number);
        let all = self.names[first..].iter().take_while(|n| n.0 == number);
        all.map(|n| self.dirs[n.1 as usize].join(Path::new(&n.2))).collect()
    }
    /// A directory on a line of its own before the files in it, and zeros between the lines.
    fn write(&self, to: &Path) -> io::Result<()> {
        let mut by_dir: Vec<_> = self.names.iter().collect();
        by_dir.sort_unstable_by_key(|n| n.1);
        let (mut text, mut last) = (vec![], None);
        for (number, dir, name) in by_dir {
            if last.replace(dir) != Some(dir) {
                text.extend([b"/", self.dirs[*dir as usize].as_os_str().as_bytes(), b"\0"].concat());
            }
            text.extend([number.to_string().as_bytes(), b"/", name.as_bytes(), b"\0"].concat());
        }
        wk_registry::write_file_atomic(to, &text)
    }
    fn read(from: &Path) -> Option<Linked> {
        let (mut dirs, mut names) = (vec![], vec![]);
        for line in fs::read(from).ok()?.split(|b| *b == 0).filter(|l| !l.is_empty()) {
            let (number, name) = line.split_at(line.iter().position(|b| *b == b'/')?);
            let name = OsStr::from_bytes(&name[1..]);
            if number.is_empty() {
                dirs.push(name.into());
            } else {
                names.push((std::str::from_utf8(number).ok()?.parse().ok()?, u32::try_from(dirs.len()).ok()?.checked_sub(1)?, name.into()));
            }
        }
        names.sort_unstable();
        Some(Linked { dirs, names })
    }
}

/// A file or directory of the image that is open.
struct Open {
    image: Id,
    /// How it was asked for.
    flags: i32,
    /// Its name now, unless it is deleted.
    path: Option<PathBuf>,
}

/// What `up` says.
#[derive(Default)]
struct Tree {
    /// The directories in it.
    dirs: HashMap<PathBuf, Dir>,
    /// Where files and directories of the image are, besides their own place.
    moved: Vec<(PathBuf, PathBuf)>,
    /// How many names more than in the image a file has that is not copied.
    names: HashMap<Id, i64>,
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

/// What to make of copies that the disk may not have, at the start.
#[derive(Clone, Copy, PartialEq)]
enum Fresh {
    /// There are none.
    None,
    Keep,
    Drop,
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
        let new = (image, to.into());
        if !self.moved.contains(&new) {
            self.moved.push(new);
        }
    }

    /// All names that the guest sees for a file or directory of the image.
    fn seen(&self, image: &Path) -> Vec<PathBuf> {
        let other = self.moved.iter().filter_map(|(from, to)| Some(join(to, image.strip_prefix(from).ok()?)));
        let shows = |p: &PathBuf| match self.at(p) {
            At::Image(i) => i == image,
            At::Up => self.dirs.get(p).is_some_and(|d| d.image.as_deref() == Some(image)),
            At::Nowhere => false,
        };
        let mut all: Vec<_> = std::iter::once(image.into()).chain(other).filter(shows).collect();
        all.sort();
        all.dedup();
        all
    }

    fn count(&mut self, file: &Metadata, more: i64) {
        *self.names.entry((file.dev(), file.ino())).or_default() += more;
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
struct Change<'a> {
    tree: Writing<'a, Tree>,
    /// Who comes next has to read it again.
    half: bool,
}
impl Deref for Change<'_> {
    type Target = Tree;
    fn deref(&self) -> &Tree {
        &self.tree
    }
}
impl DerefMut for Change<'_> {
    fn deref_mut(&mut self) -> &mut Tree {
        &mut self.tree
    }
}
impl Drop for Change<'_> {
    fn drop(&mut self) {
        self.tree.busy = self.half;
    }
}

/// Which file of the image a copy is of, if that is not in the same place.
const ORIGIN: &CStr = c"user.wkernel.origin";
/// A copy that the disk may not have yet.
const FRESH: &CStr = c"user.wkernel.fresh";

/// Attributes that say something of the layers and not of the file.
const OURS: [&[u8]; 3] = [b"user.overlay.", b"user.wkernel.origin\0", b"user.wkernel.fresh\0"];

/// Changes what the host keeps with a file, which it lets nobody do with one that is read-only.
fn with_write<R>(path: &Path, f: impl FnOnce(&Host) -> io::Result<R>) -> io::Result<R> {
    let m = fs::metadata(path)?;
    let locked = m.mode() & 0o200 == 0;
    if locked {
        fs::set_permissions(path, Permissions::from_mode(m.mode() | 0o200))?;
    }
    let done = f(&Host::named(path));
    if locked {
        fs::set_permissions(path, m.permissions())?;
    }
    done
}

fn set_origin(path: &Path, image: &Path) -> io::Result<()> {
    with_write(path, |h| h.set_attribute(ORIGIN, image.as_os_str().as_bytes()))
}

/// Gives `to` what the host keeps of `from` besides the contents.
fn dress(from: &Path, m: &Metadata, to: &Path) -> io::Result<()> {
    let (from, c) = (CString::new(from.as_os_str().as_bytes())?, CString::new(to.as_os_str().as_bytes())?);
    let mut names = vec![0u8; 65536];
    let n = unsafe { libc::listxattr(from.as_ptr(), names.as_mut_ptr().cast(), names.len()) };
    names.truncate(n.max(0) as usize);
    for name in names.split_inclusive(|b| *b == 0).filter(|n| n.starts_with(b"user.") && !OURS.iter().any(|o| n.starts_with(o))) {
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
    pub fn new(image: &Path, changes: &Path, follow: Follow) -> io::Result<Layer> {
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
            opens: Default::default(),
            fresh: Default::default(),
            copied: Default::default(),
            placed: Default::default(),
            follow,
            following: Default::default(),
            linked: Default::default(),
            links: changes.join("links"),
            running: changes.join("running"),
            spares: Default::default(),
            #[cfg(test)]
            steps: i32::MAX.into(),
        };
        // After a loss of power a copy may have only a part of the contents. What the image has counts then.
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
        let before = fs::read_to_string(&layer.running).ok();
        let mut t = layer.load(match &before {
            None => Fresh::None,
            Some(b) if *b == boot => Fresh::Keep,
            _ => Fresh::Drop,
        })?;
        // What was left has such names.
        let number = |e: io::Result<fs::DirEntry>| e.ok()?.file_name().to_str()?.parse::<u64>().ok();
        layer.spares.store(fs::read_dir(&layer.work)?.filter_map(number).max().map_or(0, |n| n + 1), Relaxed);
        layer.join_names(&mut t)?;
        *layer.tree.write() = t;
        unlock_dirs(&layer.work)?;
        fs::remove_dir_all(&layer.work)?;
        fs::create_dir(&layer.work)?;
        wk_registry::write_file_atomic(&layer.running, boot.as_bytes())?;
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

    fn load(&self, fresh: Fresh) -> io::Result<Tree> {
        let mut t = Tree::default();
        self.load_dir(&mut t, Path::new(""), Some(PathBuf::new()), fresh)?;
        Ok(t)
    }

    /// `image` is what shows through if `up` says nothing else.
    fn load_dir(&self, t: &mut Tree, path: &Path, image: Option<PathBuf>, fresh: Fresh) -> io::Result<()> {
        let (here, mut d, mut rest) = (join(&self.up, path), Dir { image, ..Default::default() }, vec![]);
        for e in fs::read_dir(&here)? {
            let (e, name, number) = e.map(|e| (e.file_type(), e.file_name(), e.ino()))?;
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
                            t.count(&fs::symlink_metadata(self.image.join(&i))?, 1);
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
                rest.push((name, file, kind.is_dir(), number));
            }
        }
        if let Some(i) = &d.image {
            let below = join(&self.image, i);
            self.is_copy(&fs::metadata(&here)?, &fs::metadata(&below)?);
            for m in d.gone.iter().filter_map(|name| fs::symlink_metadata(below.join(name)).ok()) {
                t.count(&m, -1);
            }
        }
        for (name, file, is_dir, number) in rest {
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
            if !is_dir {
                let of = same.as_ref().map(|s| (s.0.clone(), s.1.clone())).or_else(|| {
                    let i = inside(&self.image, OsStr::from_bytes(&host.attribute(ORIGIN, 4096).ok()?))?;
                    Some((fs::symlink_metadata(self.image.join(&i)).ok()?, i))
                });
                if let Some((of, image)) = of {
                    self.ids.lock().insert((self.devices.1, number), (of.dev(), of.ino()));
                    if fresh != Fresh::None && host.attribute(FRESH, 1).is_ok() {
                        if fresh == Fresh::Keep {
                            self.fresh.lock().push(File::open(&file)?);
                        } else {
                            gap!("{file:?} may not have been copied to the end when the power went: what it was before counts");
                            fs::remove_file(&file)?;
                            if same.is_none() {
                                link_to(&image, &file)?;
                                t.count(&of, 1);
                                t.set_moved(image.clone(), &path.join(&name));
                                d.own.insert(name, Own::Image(image));
                            }
                            continue;
                        }
                    }
                }
            }
            let own = match &same {
                _ if is_dir => Own::Dir,
                Some(_) => Own::Copy,
                None => Own::New,
            };
            if is_dir {
                self.load_dir(t, &path.join(&name), same.map(|s| s.1), fresh)?;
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
            match self.load(Fresh::None).and_then(|mut new| self.join_names(&mut new).map(|()| new)) {
                Ok(new) => std::mem::forget(std::mem::replace(&mut *t, new)),
                Err(e) => gap!("the changes of the drive cannot be read again: {e}"),
            }
        }
        t.busy = true;
        Change { tree: t, half: false }
    }

    fn is_copy(&self, copy: &Metadata, of: &Metadata) {
        self.ids.lock().insert((copy.dev(), copy.ino()), (of.dev(), of.ino()));
    }

    /// Ends what somebody had begun: a copy has all names of the file, or none has it.
    fn join_names(&self, t: &mut Tree) -> io::Result<()> {
        for file in fs::read_dir(&self.work)? {
            let file = file?.path();
            // Another may be done with it, and take it away.
            let Ok(m) = fs::symlink_metadata(&file) else { continue };
            let of = self.ids.lock().get(&(m.dev(), m.ino())).copied();
            if let Some(of) = of.filter(|_| m.is_file() && m.nlink() > 1) {
                self.take_place(t, &file, of, &self.names_of(of)?)?;
                self.placed.lock().push((of, File::open(&file)?.into()));
                fs::remove_file(&file)?;
            }
        }
        Ok(())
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

    /// How many names a file has.
    pub fn links(&self, m: &Metadata) -> u64 {
        if m.dev() != self.devices.0 {
            return m.nlink();
        }
        let more = self.tree().names.get(&(m.dev(), m.ino())).copied().unwrap_or(0);
        m.nlink().saturating_add_signed(more)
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
        let image = host.strip_prefix(&self.image).ok()?;
        Some(self.tree().seen(image).into_iter().next().unwrap_or_else(|| image.into()))
    }

    /// The same for what is open, as None if it is not noted here.
    pub fn name_of_open(&self, fd: RawFd) -> Option<io::Result<PathBuf>> {
        // Not in the middle of a move.
        let _tree = self.tree();
        self.opens.lock().get(&fd).map(|o| o.path.clone().ok_or_else(|| error(libc::ENOENT)))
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
        self.switch((m.dev(), m.ino()), &self.up.join(path));
        Ok(())
    }

    /// Has the image's file with this name not seen, if there is one. The directory is in `up`.
    fn hide(&self, t: &mut Tree, path: &Path) -> io::Result<()> {
        let (d, name) = t.place(path)?;
        let Some(image) = d.image.as_ref().filter(|_| !d.gone.contains(name)) else { return Ok(()) };
        let (image, up) = (image.join(name), self.up.join(path));
        if let Ok(m) = fs::symlink_metadata(self.image.join(&image)) {
            if let Some(own @ Own::Copy) = d.own.get_mut(name) {
                // It is still known as that.
                set_origin(&up, &image)?;
                *own = Own::New;
            }
            self.step(|| mark(up.parent().expect("it is below"), name))?;
            d.gone.insert(name.into());
            t.count(&m, -1);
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
        self.copy_image(image, &m, whole).map(|()| up)
    }

    /// Puts a copy in the place of a file of the image, under all names of it.
    fn copy_image(&self, image: &Path, m: &Metadata, whole: bool) -> io::Result<()> {
        let (new, id) = (self.spare(), (m.dev(), m.ino()));
        let names = if m.nlink() > 1 { self.names_of(id)? } else { vec![image.into()] };
        // With several names there is a time when not all are the copy's.
        let done = self.copy_to(image, m, &new, whole || names.len() > 1).and_then(|()| {
            let mut t = self.change();
            t.half = true;
            self.take_place(&mut t, &new, id, &names)?;
            t.half = false;
            if whole {
                self.placed.lock().push((id, File::open(&new)?.into()));
            }
            self.step(|| fs::remove_file(&new))
        });
        // Nobody has a view of a file that is emptied.
        if whole && done.is_ok() {
            self.follow_copies();
        }
        note!("a copy of {image:?} with {} names: {done:?}", names.len());
        // If it has a name already, the next start goes on with it.
        if done.is_err() && fs::symlink_metadata(&new).is_ok_and(|m| m.nlink() == 1) {
            _ = self.step(|| fs::remove_file(&new));
        }
        done
    }

    /// The names of a file in the image.
    fn names_of(&self, id: Id) -> io::Result<Vec<PathBuf>> {
        let known = self.linked.lock().clone().or_else(|| Linked::read(&self.links).map(Arc::new));
        if let Some(l) = known {
            // What was kept could be that of an image as it was before.
            let all = l.of(id.1);
            let found = all.iter().filter_map(|p| fs::symlink_metadata(self.image.join(p)).ok()).filter(|m| m.ino() == id.1);
            let links = found.map(|m| m.nlink()).collect::<Vec<_>>();
            if links.len() == all.len() && links.first() == Some(&(all.len() as u64)) {
                *self.linked.lock() = Some(l);
                return Ok(all);
            }
        }
        Ok(self.look_for_linked()?.of(id.1))
    }

    fn look_for_linked(&self) -> io::Result<Arc<Linked>> {
        let l = Arc::new(self.find_linked()?);
        if let Err(e) = l.write(&self.links) {
            gap!("the names of the image's files are not kept: {e}");
        }
        *self.linked.lock() = Some(l.clone());
        Ok(l)
    }

    /// Looks for files with several names before somebody needs to know them. Who cannot wait for the end of it
    /// looks himself, and finds in the host's memory what was read until then.
    pub fn look_ahead(&self) {
        if self.linked.lock().is_none() && !self.links.exists() && let Err(e) = self.look_for_linked() {
            gap!("the names of the image's files: {e}");
        }
    }

    /// Takes a look at all files of the image. Their numbers are in the directories, so the host need not
    /// look at each one.
    fn find_linked(&self) -> io::Result<Linked> {
        let (mut dirs, mut names, mut next) = (vec![PathBuf::new()], vec![], 0);
        while next < dirs.len() {
            for e in fs::read_dir(join(&self.image, &dirs[next]))? {
                let e = e?;
                if e.file_type()?.is_dir() {
                    dirs.push(dirs[next].join(e.file_name()));
                } else {
                    names.push((e.ino(), next as u32, e.file_name().into_boxed_os_str()));
                }
            }
            next += 1;
        }
        names.sort_unstable();
        let names = names.chunk_by(|a, b| a.0 == b.0).filter(|n| n.len() > 1).flatten().cloned().collect();
        Ok(Linked { dirs, names })
    }

    /// `new` is a copy of a file with these names in the image. Somebody may have been faster: then none
    /// of them is left.
    fn take_place(&self, t: &mut Tree, new: &Path, id: Id, names: &[PathBuf]) -> io::Result<()> {
        let of = names.iter().flat_map(|i| t.seen(i).into_iter().map(move |p| (i, p)));
        let all: Vec<_> = of.map(|(i, p)| (i.clone(), p)).collect();
        for (_, p) in &all {
            self.raise_dir(t, split(p)?.0)?;
        }
        let in_place = |t: &Tree, p: &Path| split(p).is_ok_and(|(dir, name)| t.dirs.get(dir).is_some_and(|d| !d.own.contains_key(name)));
        if let Some((image, _)) = all.iter().find(|(_, p)| !in_place(t, p)) {
            with_write(new, |h| catalog::carry(image, h))?;
            set_origin(new, image)?;
        }
        // What can fail comes before the first of them has its place.
        let links: Vec<_> = all.iter().map(|_| self.spare()).collect();
        let made = links.iter().try_for_each(|l| self.step(|| fs::hard_link(new, l)));
        if made.is_err() {
            links.iter().for_each(|l| _ = self.step(|| fs::remove_file(l)));
        }
        made?;
        for ((_, p), link) in all.iter().zip(&links) {
            self.step(|| fs::rename(link, self.up.join(p)))?;
            let same = in_place(t, p);
            let (d, name) = t.place(p)?;
            d.own.insert(name.into(), if same { Own::Copy } else { Own::New });
            t.moved.retain(|m| m.1 != *p);
        }
        self.switch(id, new);
        Ok(())
    }

    /// Gives who has a file or directory of the image open the one that is in its place now, by its name if it
    /// has one.
    fn switch(&self, id: Id, now: &Path) {
        self.opens.lock().retain(|fd, o| {
            if o.image != id {
                return true;
            }
            let path = o.path.as_ref().map_or_else(|| now.into(), |p| self.up.join(p));
            // Whether it is read-only was asked when it was opened.
            let new = host_open(&path, o.flags).or_else(|_| with_write(&path, |_| host_open(&path, o.flags)));
            // The number is still his: who closes it has the note taken away first.
            match new {
                Ok(new) if unsafe { libc::dup3(new.as_raw_fd(), *fd, libc::O_CLOEXEC) } >= 0 => {}
                r => gap!("who has {path:?} open goes on seeing the image's: {:?}", r.err()),
            }
            false
        });
    }

    fn copy_to(&self, image: &Path, m: &Metadata, to: &Path, whole: bool) -> io::Result<()> {
        let from = self.image.join(image);
        let mut file = File::options().read(true).write(true).create_new(true).mode(0o600).open(to)?;
        if whole {
            // This shares the blocks if the host's file system can.
            io::copy(&mut File::open(&from)?, &mut file)?;
        }
        Host::named(to).set_attribute(FRESH, b"1")?;
        dress(&from, m, to)?;
        self.is_copy(&file.metadata()?, m);
        self.fresh.lock().push(file);
        self.copied.ring();
        Ok(())
    }

    /// Has the disk have all copies that were made until now.
    pub fn settle(&self) {
        let all = std::mem::take(&mut *self.fresh.lock());
        for file in all {
            if let Err(e) = self.settle_one(&file) {
                gap!("a copy is not on the disk: {e}");
            }
        }
    }

    fn settle_one(&self, file: &File) -> io::Result<()> {
        file.sync_data()?;
        // It may have no name.
        let path = format!("/proc/self/fd/{}", file.as_raw_fd());
        with_write(path.as_ref(), |h| h.take_attribute(FRESH)).or_else(|e| if e.raw_os_error() == Some(libc::ENODATA) { Ok(()) } else { Err(e) })
    }

    /// The system has ended as it should.
    pub fn end(&self) {
        self.settle();
        _ = fs::remove_file(&self.running);
    }

    fn follow_copies(&self) {
        let _one = self.following.lock();
        loop {
            let first = self.placed.lock().first().map(|(id, fd)| (*id, fd.as_raw_fd()));
            let Some((id, fd)) = first else { return };
            (self.follow)(id, fd);
            self.placed.lock().remove(0);
        }
    }

    /// Opens a file for who can wait for the copy until he writes, by calling `raise_open` before.
    /// True if it is noted that it is open; then `closes` has to be called before it is closed.
    pub fn open_noted(&self, path: &Path, flags: i32) -> io::Result<(OwnedFd, bool)> {
        while flags & (libc::O_TRUNC | libc::O_EXCL) == 0 {
            let at = self.tree().at(path);
            let At::Image(p) = &at else { break };
            let flags = flags & !libc::O_CREAT | libc::O_NOFOLLOW;
            let reads = if flags & libc::O_PATH != 0 { flags } else { flags & !libc::O_ACCMODE };
            let fd = match host_open(&join(&self.image, p), reads) {
                Ok(fd) => fd,
                Err(e) if e.kind() == ErrorKind::NotFound => break,
                Err(e) => return Err(e),
            };
            let file = File::from(fd);
            let (m, fd) = (file.metadata()?, OwnedFd::from(file));
            if m.is_symlink() {
                return Err(error(libc::ELOOP));
            }
            let open = Open { image: (m.dev(), m.ino()), flags, path: Some(path.into()) };
            self.opens.lock().insert(fd.as_raw_fd(), open);
            if self.tree().at(path) == at {
                return Ok((fd, true));
            }
            self.closes(fd.as_raw_fd());
        }
        self.open(path, flags).map(|fd| (fd, false))
    }

    pub fn closes(&self, fd: RawFd) {
        self.opens.lock().remove(&fd);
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
        if flags & libc::O_TRUNC == 0 {
            self.follow_copies();
        }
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
        let t = &mut *self.change();
        if self.stat(t, path)?.is_dir() {
            return Err(error(libc::EISDIR));
        }
        self.raise_dir(t, split(path)?.0)?;
        self.hide(t, path)?;
        let (d, name) = t.place(path)?;
        if d.own.contains_key(name) {
            self.step(|| fs::remove_file(self.up.join(path)))?;
            if let Some(Own::Image(i)) = d.own.remove(name) {
                t.count(&fs::symlink_metadata(self.image.join(i))?, -1);
            }
        }
        self.forget(t, path);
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
        self.forget(t, path);
        Ok(())
    }

    fn forget(&self, t: &mut Tree, path: &Path) {
        t.forget(path);
        for o in self.opens.lock().values_mut().filter(|o| o.path.as_ref().is_some_and(|p| p.starts_with(path))) {
            o.path = None;
        }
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
        } else if let At::Image(p) = t.at(from) {
            if !t.place(from)?.0.own.contains_key(split(from)?.1) {
                self.make_link(t, &p, from)?;
            }
            Some(p)
        } else {
            None
        };
        self.hide(t, from)?;
        if is_dir {
            // What the image has there would show through.
            self.hide(t, to)?;
        }
        let of = |p| fs::symlink_metadata(p).ok().map(|m: Metadata| (m.dev(), m.ino()));
        let same = of(&old) == of(&new);
        self.step(|| fs::rename(&old, &new))?;
        if same {
            // The host leaves two names of one file as they are.
            self.step(|| fs::remove_file(&old))?;
        }
        let (d, name) = t.place(from)?;
        let own = d.own.remove(name).expect("it is in `up`");
        let (d, name) = t.place(to)?;
        let before = d.own.insert(name.into(), own);
        if let Some(Own::Image(i)) = before {
            t.count(&fs::symlink_metadata(self.image.join(i))?, -1);
        }
        self.forget(t, to);
        t.rename(from, to);
        for o in self.opens.lock().values_mut() {
            if let Some(rest) = o.path.as_ref().and_then(|p| p.strip_prefix(from).ok()) {
                o.path = Some(join(to, rest));
            }
        }
        if let Some(i) = image {
            t.set_moved(i, to);
        }
        self.hide(t, to)
    }

    /// Has a file of the image seen under a name that is free.
    fn make_link(&self, t: &mut Tree, image: &Path, path: &Path) -> io::Result<()> {
        let m = fs::symlink_metadata(self.image.join(image))?;
        self.step(|| link_to(image, &self.up.join(path)))?;
        let (d, name) = t.place(path)?;
        d.own.insert(name.into(), Own::Image(image.into()));
        t.count(&m, 1);
        t.set_moved(image.into(), path);
        Ok(())
    }

    /// Gives a file `to` as another name.
    pub fn link(&self, from: &Path, to: &Path) -> io::Result<()> {
        let t = &mut *self.change();
        if self.stat(t, from)?.is_dir() {
            return Err(error(libc::EPERM));
        }
        if self.stat(t, to).is_ok() {
            return Err(error(libc::EEXIST));
        }
        self.raise_dir(t, split(to)?.0)?;
        if let At::Image(p) = t.at(from) {
            return self.make_link(t, &p, to);
        }
        let (d, name) = t.place(from)?;
        if let (Some(Own::Copy), Some(i)) = (d.own.get(name), &d.image) {
            // The new name has to know it too.
            set_origin(&self.up.join(from), &i.join(name))?;
        }
        self.step(|| fs::hard_link(self.up.join(from), self.up.join(to)))?;
        let (d, name) = t.place(to)?;
        d.own.insert(name.into(), Own::New);
        Ok(())
    }

    /// To be called before something is written to what `open_noted` has opened, or what is kept of it changes.
    pub fn raise_open(&self, fd: RawFd) -> io::Result<()> {
        let now = fs::read_link(format!("/proc/self/fd/{fd}"))?;
        // If it is not the image's any more, somebody was faster.
        let Ok(image) = now.strip_prefix(&self.image) else { return Ok(self.follow_copies()) };
        if !self.opens.lock().contains_key(&fd) {
            return if fs::read_link(format!("/proc/self/fd/{fd}"))? == now { Err(error(libc::EROFS)) } else { Ok(self.follow_copies()) };
        }
        let m = fs::symlink_metadata(&now)?;
        if m.is_dir() {
            let path = self.tree().seen(image).into_iter().next().ok_or_else(|| error(libc::ENOENT))?;
            return self.raise(&path).map(drop);
        }
        self.copy_image(image, &m, true)
    }
}

/// An overlay of Linux leaves directories that nobody may read.
fn unlock_dirs(dir: &Path) -> io::Result<()> {
    for e in fs::read_dir(dir)? {
        let e = e?;
        if e.file_type()?.is_dir() {
            fs::set_permissions(e.path(), Permissions::from_mode(0o700))?;
            unlock_dirs(&e.path())?;
        }
    }
    Ok(())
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
    use std::{collections::BTreeMap, os::unix::fs::FileExt};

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
            let all = (0..3000).map(|_| Layer::new(&self.0.join("image"), &self.0.join(changes), |_, _| {}));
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
    /// Names of one file for the guest are that for the host too.
    fn same_files(l: &Layer) -> bool {
        let all: Vec<_> = view(l).keys().map(|p| fs::symlink_metadata(l.find(p).unwrap()).unwrap()).collect();
        let all: HashSet<_> = all.iter().map(|m| (l.id(m), m.dev(), m.ino())).collect();
        all.iter().map(|f| f.0).collect::<HashSet<_>>().len() == all.len()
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
    const ACTS: [(Act, Act); 20] = [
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
        (|_| Ok(()), |l| l.raise(p("dir/b")).map(drop)),
        (|l| l.link(p("b"), p("other/b")).and_then(|()| l.rename(p("dir"), p("moved"))), |l| write(l, "moved/b", "changed")),
        (|l| l.remove(p("b")), |l| l.store(p("dir/b"), b"stored")),
    ];

    #[test]
    fn an_end_at_any_step_leaves_old_or_new() {
        for (i, (first, act)) in ACTS.iter().enumerate() {
            let mut old = None;
            let new = |name| {
                let p = Place::new(name);
                fs::hard_link(p.0.join("image/b"), p.0.join("image/dir/b")).unwrap();
                p
            };
            for (steps, restart) in (0..).flat_map(|n| [(n, false), (n, true)]) {
                let place = new("step");
                let image = view(&place.with("none"));
                let mut l = place.layer();
                first(&l).unwrap();
                let before = view(&l);
                l.steps.store(steps, Relaxed);
                let r = act(&l);
                l.steps.store(i32::MAX, Relaxed);
                if restart {
                    drop(l);
                    l = place.layer();
                }
                let now = view(&l);
                // The next who comes finds what the host has, and so does the next start.
                l.tree.write().busy = true;
                assert!(view(&l) == now && same_files(&l), "{i} after {steps}: {now:?}");
                drop(l);
                assert_eq!(view(&place.layer()), now, "{i} after {steps}");
                assert_eq!(view(&place.with("none")), image, "{i}: the image has changed");
                if r.is_ok() && restart {
                    assert!(steps > 0 && old.is_none_or(|o: View| o == before));
                    break;
                }
                // None of them is seen half done; what it is when all is done, the last round shows.
                let whole = new("whole");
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
        let open = |f, flags| match l.open_noted(p(f), flags).unwrap() {
            (fd, true) => File::from(fd),
            _ => panic!("it is the image's"),
        };
        let (a, x) = (open("a", libc::O_PATH), open("dir/x", libc::O_RDWR));
        let link = |fd: &File| fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap();
        let name = |fd: &File| l.name_of_open(fd.as_raw_fd()).map_or_else(|| Ok(l.seen(&link(fd)).unwrap()), |r| r).unwrap();
        l.rename(p("a"), p("c")).unwrap();
        l.rename(p("dir/x"), p("dir/v")).unwrap();
        l.rename(p("dir"), p("moved")).unwrap();
        assert_eq!((name(&a), name(&x)), (p("c").into(), p("moved/v").into()));
        l.raise_open(x.as_raw_fd()).unwrap();
        x.write_all_at(b"X", 0).unwrap();
        assert_eq!((link(&x), view(&l)[p("moved/v")].as_deref()), (l.find(p("moved/v")).unwrap(), Some("Xir/x")));
        // Copied before it moves.
        write(&l, "c", "copy").unwrap();
        l.rename(p("c"), p("d")).unwrap();
        assert_eq!(name(&a), p("d"));
        // Deleted, and then written to by who has it open still.
        let b = [open("b", libc::O_RDWR), open("b", libc::O_RDONLY)];
        l.remove(p("b")).unwrap();
        write(&l, "b", "another").unwrap();
        assert!(l.name_of_open(b[0].as_raw_fd()).unwrap().is_err());
        l.raise_open(b[0].as_raw_fd()).unwrap();
        b[0].write_all_at(b"B", 0).unwrap();
        let mut text = [0; 2];
        assert_eq!((b[1].read_at(&mut text, 0).unwrap(), text[0]), (1, b'B'));
        assert_eq!(view(&l)[p("b")].as_deref(), Some("another"));
        b.iter().for_each(|f| l.closes(f.as_raw_fd()));
        assert!(l.opens.lock().is_empty());
    }

    #[test]
    fn all_names_of_a_file_lead_to_its_copy() {
        for again in [false, true] {
            let place = Place::new("names");
            let image = place.0.join("image");
            fs::hard_link(image.join("dir/x"), image.join("other/x")).unwrap();
            fs::hard_link(image.join("dir/x"), image.join("gone")).unwrap();
            let mut l = place.layer();
            let links = |l: &Layer, f: &str| l.links(&fs::symlink_metadata(l.find(p(f)).unwrap()).unwrap());
            l.link(p("dir/x"), p("third")).unwrap();
            l.link(p("third"), p("fourth")).unwrap();
            l.rename(p("fourth"), p("other/fourth")).unwrap();
            l.remove(p("gone")).unwrap();
            l.rename(p("other"), p("moved")).unwrap();
            if again {
                // As of another image.
                assert_eq!(l.names_of((0, fs::metadata(image.join("gone")).unwrap().ino())).unwrap().len(), 3);
                fs::write(place.0.join("changes/links"), "/dir\x001/x\x00").unwrap();
                drop(l);
                l = place.layer();
            }
            let names = ["dir/x", "moved/x", "third", "moved/fourth"];
            assert_eq!(names.map(|f| links(&l, f)), [4; 4]);
            write(&l, "third", "all").unwrap();
            assert_eq!(names.map(|f| (links(&l, f), view(&l)[p(f)].clone().unwrap())), [(); 4].map(|()| (4, "all".into())));
            l.remove(p("dir/x")).unwrap();
            assert_eq!(links(&l, "third"), 3);
            let mut all = Linked::read(&l.links).unwrap().of(fs::metadata(image.join("gone")).unwrap().ino());
            all.sort();
            assert_eq!(all, ["dir/x", "gone", "other/x"].map(PathBuf::from));
        }
    }

    #[test]
    fn what_the_disk_may_not_have_gives_way_to_the_image() {
        for (boot, kept) in [(None, true), (Some("another"), false)] {
            let place = Place::new("power");
            let l = place.layer();
            let id = |l: &Layer, f: &str| l.id(&fs::symlink_metadata(l.find(p(f)).unwrap()).unwrap());
            let numbers = [id(&l, "a"), id(&l, "b"), id(&l, "dir/x")];
            write(&l, "b", "safe").unwrap();
            l.settle();
            l.rename(p("a"), p("c")).unwrap();
            fs::set_permissions(l.raise(p("c")).unwrap(), Permissions::from_mode(0o444)).unwrap();
            write(&l, "dir/x", "changed").unwrap();
            drop(l);
            if let Some(boot) = boot {
                fs::write(place.0.join("changes/running"), boot).unwrap();
            }
            let l = place.layer();
            let now = view(&l);
            let text = |f| now[p(f)].as_deref().unwrap();
            assert_eq!((text("b"), text("c"), text("dir/x")), ("safe", "a", if kept { "changed" } else { "dir/x" }));
            assert_eq!([id(&l, "c"), id(&l, "b"), id(&l, "dir/x")], numbers);
            l.end();
            drop(l);
            assert!(!place.0.join("changes/running").exists());
            fs::write(place.0.join("changes/running"), "another").unwrap();
            assert_eq!(view(&place.layer()), now);
        }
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
        // In a directory that is on an overlay itself such a device cannot be made. This one is where cargo builds.
        let place = Place::new_in(std::env::current_exe().unwrap().parent().unwrap(), "overlay");
        let (up, work) = (place.0.join("changes/up"), place.0.join("changes/work/work/incompat/volatile"));
        fs::create_dir_all(up.join("dir")).unwrap();
        fs::create_dir_all(&work).unwrap();
        for dir in work.ancestors().take(3) {
            fs::set_permissions(dir, Permissions::from_mode(0)).unwrap();
        }
        fs::write(up.join("dir/new"), "").unwrap();
        fs::write(up.join("b"), "changed").unwrap();
        Host::named(up.join("dir")).set_attribute(c"user.overlay.opaque", b"y").unwrap();
        let gone = CString::new(up.join("a").as_os_str().as_bytes()).unwrap();
        if unsafe { libc::mknod(gone.as_ptr(), libc::S_IFCHR, 0) } != 0 {
            return eprintln!("skipped: no such device can be made in {:?}: {}", place.0, io::Error::last_os_error());
        }
        for _ in 0..2 {
            let l = place.layer();
            assert_eq!((names(&l, ""), names(&l, "dir")), (["b", "dir", "empty", "other"].map(String::from).into(), vec!["new".into()]));
        }
        assert_eq!(fs::read_dir(place.0.join("changes/work")).unwrap().count(), 0);
    }

    #[test]
    fn one_system_at_a_time() {
        let place = Place::new("twice");
        let _first = place.layer();
        assert!(Layer::new(&place.0.join("image"), &place.0.join("changes"), |_, _| {}).is_err());
        assert!(Layer::new(&place.0.join("image"), &place.0.join("others"), |_, _| {}).is_ok());
    }
}

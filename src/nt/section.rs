//! Sections: data files, anonymous memory, and images laid out the way the loader expects.
use super::{
    Blob, Cx, Handler, policy, put, reply,
    rights::{self, section as right},
};
use crate::{
    fs::{Host, Metadata},
    arch,
    kernel::{self, kernel},
    libc,
    lock::{Guard, Mutex},
    ob::{self, Object, Section},
    pe::Pe,
    status::*,
    vm::{self, *},
};
use std::{
    collections::{HashMap, hash_map::Entry},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    sync::{
        Arc,
        atomic::{
            AtomicU8,
            Ordering::{AcqRel, Acquire, Release},
        },
    },
};

const SEC_IMAGE: u32 = 0x100_0000;
const SEC_IMAGE_NO_EXECUTE: u32 = 0x1100_0000;
/// With SEC_IMAGE: below 4 GB, whatever base the file has. This is how wow64cpu.dll is loaded.
const BELOW: u32 = 0x10_0000;

pub const TABLE: &[(&str, Handler)] = &[
    ("NtCreateSection", create),
    ("NtCreateSectionEx", create),
    ("NtOpenSection", |cx| super::sync::open(cx, "Section")),
    ("NtMapViewOfSection", |cx| {
        let limit = match cx.a(3) {
            0 => u64::MAX,
            n @ 1..=63 => u64::MAX >> (n + 32).min(63),
            mask => mask,
        };
        map(cx.a(1), cx.a(0), cx.a(2), cx.a(5), cx.a(6), (cx.d(8), cx.d(9)), limit)
    }),
    ("NtMapViewOfSectionEx", |cx| {
        let (limit, _, machine) = super::memory::requirements(cx.a(7), cx.d(8));
        if let Some(machine @ 1..) = machine {
            let s = section(cx.a(0), 0)?;
            let image = s.image.as_ref().ok_or(INVALID_PARAMETER)?;
            // One for ARM64 may be for x64 as well.
            if machine != image.pe.machine.into() {
                let other = image.translated()?.ok_or(NOT_SUPPORTED)?;
                if machine != other.pe.machine.into() {
                    return Err(NOT_SUPPORTED);
                }
            }
        }
        map(cx.a(1), cx.a(0), cx.a(2), cx.a(3), cx.a(4), (cx.d(5), cx.d(6)), limit)
    }),
    ("NtUnmapViewOfSection", |cx| unmap(cx, 0)),
    ("NtUnmapViewOfSectionEx", |cx| unmap(cx, cx.d(2))),
    ("NtQuerySection", |cx| {
        let s = section(cx.a(0), right::QUERY)?;
        let b = match cx.d(1) {
            0 => Blob::default().q(0).d(s.attributes).d(0).q(s.size),
            1 => information(&s.image.as_ref().ok_or(0xC000_0049u32)?.pe),
            c => {
                gap!("NtQuerySection class {c}");
                return Err(INVALID_INFO_CLASS);
            }
        };
        let ret = cx.a(4);
        put(ret, b.0.len() as u64);
        reply(cx.a(2), cx.d(3), 0, &b.0)
    }),
];

fn section(h: u64, need: u32) -> Result<Arc<Section>> {
    match ob::get_for(h, need)? {
        Object::Section(s) => Ok(s),
        _ => Err(OBJECT_TYPE_MISMATCH),
    }
}

/// SECTION_IMAGE_INFORMATION; the entry point is for the preferred base.
pub fn information(p: &Pe) -> Blob {
    let b = Blob::default().q(p.base + u64::from(p.entry)).d(0).d(0);
    b.q(p.stack_reserve)
        .q(p.stack_commit)
        .d(p.subsystem.into())
        .w(p.subsystem_version.1)
        .w(p.subsystem_version.0)
        .w(p.os_version.0)
        .w(p.os_version.1)
        .w(p.characteristics)
        .w(p.dll_characteristics)
        .w(p.machine)
        .b(u8::from(p.code_size != 0))
        // ComPlusNativeReady, ComPlusILOnly
        .b(u8::from(p.any_cpu()) | p.managed.map_or(0, |f| f as u8 & 1) << 1)
        .d(p.loader_flags)
        .d(p.image_size)
        .d(p.checksum)
}

pub fn memfd(size: u64) -> Result<OwnedFd> {
    unsafe {
        // As for every descriptor, the flag is not optional: see gpu::owned.
        let fd = libc::memfd_create(c"section".as_ptr(), libc::MFD_CLOEXEC);
        if fd < 0 || libc::ftruncate(fd, size as i64) != 0 {
            return Err(NO_MEMORY);
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// The file is a memory partition; there is only one.
pub const SEC_PARTITION_OWNER_HANDLE: u32 = 0x4_0000;

fn create(cx: &mut Cx) -> Result<Status> {
    let max: u64 = if cx.a(3) == 0 { 0 } else { cx.at(3)? };
    let file = if cx.a(6) == 0 || cx.d(5) & SEC_PARTITION_OWNER_HANDLE != 0 { None } else { Some(file(cx.a(6), cx.d(4))?) };
    let s = make(file, max, cx.d(4), cx.d(5))?;
    super::sync::create(cx, Object::Section(s.into()))
}

/// The file of a handle that is good for a section with this protection.
fn file(handle: u64, protect: u32) -> Result<Arc<ob::File>> {
    match ob::get_for(handle, rights::file::to_section(protect))? {
        Object::File(f) => Ok(f),
        _ => Err(OBJECT_TYPE_MISMATCH),
    }
}

/// A section of a file, or of memory if there is none.
pub fn make(file: Option<Arc<ob::File>>, max: u64, protect: u32, attributes: u32) -> Result<Section> {
    let mut s = Section { file: None, memfd: None, size: max, protect, attributes, image: None, data: None };
    let Some(f) = file else {
        if max == 0 {
            return Err(INVALID_PARAMETER);
        }
        s.size = align_up(max, PAGE);
        s.memfd = Some(memfd(s.size)?);
        return Ok(s);
    };
    if f.dir {
        return Err(0xC000_0020);
    }
    if attributes & (SEC_IMAGE | SEC_IMAGE_NO_EXECUTE) != 0 {
        let i = image_of(&kernel().images, &f.host, attributes & BELOW != 0)?;
        s.size = i.pe.image_size.into();
        s.image = Some(i);
    } else {
        let writes = protect & 0x44 != 0;
        if writes && max > fstat(&f.fd)?.len() {
            f.fd.to_write().map_err(super::file::from_host)?;
        }
        let (data, size) = Data::new(&kernel().images, &f.fd, max, writes)?;
        (s.data, s.size) = (Some(data.into()), size);
    }
    note!("{}", f.path);
    s.file = Some(f);
    Ok(s)
}

fn map(process: u64, h: u64, pbase: u64, poff: u64, psize: u64, (kind, prot): (u32, u32), limit: u64) -> Result<Status> {
    let s = section(h, right::to_map(prot))?;
    let p = super::process::target(process, rights::process::VM_OPERATION)?;
    let want: u64 = unsafe { vm::read(pbase) };
    if let (Some(i), Some(f)) = (s.image.clone(), &s.file) {
        const CODE_AND_WRITE: u32 = 0xA000_0000;
        if i.pe.sections.iter().any(|s| s.flags & CODE_AND_WRITE == CODE_AND_WRITE) {
            policy::admit_code(&p, PAGE_EXECUTE_READWRITE)?;
        }
        let (path, size) = (f.path.clone(), u64::from(i.pe.image_size));
        let limit = if s.attributes & BELOW != 0 { limit.min(u32::MAX.into()) } else { limit };
        let (base, status) = p.run(move || map_image(&i, &path, want, limit))??;
        put(pbase, base);
        put(psize, size);
        return Ok(status);
    }
    policy::admit_code(&p, prot)?;
    let off: u64 = if poff == 0 { 0 } else { unsafe { vm::read(poff) } };
    let fills = kind & MEM_REPLACE_PLACEHOLDER != 0;
    let off_down = off & !(if fills { PAGE } else { GRAIN } - 1);
    let size: u64 = unsafe { vm::read(psize) };
    if off >= s.size {
        return Err(INVALID_VIEW_SIZE);
    }
    let size = if size == 0 { s.size - off_down } else { size + off - off_down };
    if size > align_up(s.size, PAGE) - off_down {
        return Err(INVALID_VIEW_SIZE);
    }
    let size = align_up(size, PAGE);
    to_write(&s, prot)?;
    let base = p.run(move || view(&s, want, off_down, size, prot, fills, limit))??;
    note!("{base:#x}+{size:#x} protect {prot:#x}");
    put(pbase, base);
    put(poff, off_down);
    put(psize, size);
    Ok(SUCCESS)
}
impl Section {
    /// What to map for a data section, or for an image that nobody runs. Descriptors are the same in all processes.
    pub fn descriptor(&self) -> Option<i32> {
        if let Some(i) = &self.image {
            return i.whole().ok();
        }
        let file = self.file.as_ref().map(|f| f.fd.as_raw_fd());
        file.or_else(|| self.memfd.as_ref().map(|m| m.as_raw_fd()))
    }
}

/// Memory that is no file.
pub fn anonymous(size: u64) -> Result<Section> {
    let size = align_up(size, PAGE);
    let memfd = Some(memfd(size)?);
    Ok(Section { file: None, memfd, size, protect: PAGE_READWRITE, attributes: 0x800_0000, image: None, data: None })
}

/// To be called before a view with this protection is made, which may be written to. Not in the thread
/// that runs the calls of others for a process, as that has to do its part for a copy of theirs.
pub fn to_write(s: &Section, prot: u32) -> Result<()> {
    match s.file.as_ref().filter(|_| s.image.is_none() && vm::writes_through(prot)) {
        Some(f) => f.fd.to_write().map_err(super::file::from_host),
        None => Ok(()),
    }
}

/// What a view of a file keeps: who writes to it, and the section's data.
type Kept = (Option<Arc<Writer>>, Option<Arc<Data>>);

/// Has the views of a file be views of its copy.
pub fn follow(file: Key, copy: i32) {
    if !kernel().images.lock().data.contains_key(&file) {
        return;
    }
    let all: Vec<_> = ob::tables().processes.values().cloned().collect();
    for p in all {
        let is = move |k: &Kept| k.1.as_ref().is_some_and(|d| d.1 == file);
        match p.run(move || kernel::vm().follow(copy, is)) {
            Ok(Err(e)) => gap!("process {} goes on seeing a file as it was: {e:#x}", p.pid),
            // It has ended.
            Err(_) | Ok(Ok(())) => {}
        }
    }
}

/// Maps a part of a data section into the calling process.
pub fn map_view(s: &Section, want: u64, offset: u64, size: u64, prot: u32) -> Result<u64> {
    view(s, want, offset, size, prot, false, u64::MAX)
}
/// The same, and with `fills` in the place of a placeholder, or if there is no wish up to `limit`.
fn view(s: &Section, want: u64, offset: u64, size: u64, prot: u32, fills: bool, limit: u64) -> Result<u64> {
    let size = align_up(size, PAGE);
    let fd = s.descriptor().ok_or(INVALID_PARAMETER)?;
    let mut vm = kernel::vm();
    let base = if fills { vm.replace(want, size, prot, MEM_MAPPED).map(|()| want) } else { vm.reserve(want, size, prot, MEM_MAPPED, limit, 0) }?;
    if let Err(e) = vm.map_file(base, size, fd, offset, prot) {
        let _ = if fills { vm.empty(base, size) } else { vm.release(base, 0) };
        return Err(e);
    }
    if let Some(f) = &s.file {
        vm.set_file(base, f.path.clone());
        let kept: Kept = (f.writer.clone().filter(|_| vm::writes_through(prot)), s.data.clone());
        vm.hold(base, Arc::new(kept));
    }
    Ok(base)
}
const INVALID_VIEW_SIZE: Status = 0xC000_001F;

/// An image file, laid out and relocated once. All processes map the same pages at the same
/// address; only what a process writes to is copied for it.
pub struct Image {
    pub pe: Arc<Pe>,
    base: u64,
    file: std::fs::File,
    /// Sections that are in the file as they are in memory: where, how long, and where in the
    /// file. The rest is in `own`, which has nothing in their place.
    same: Vec<(u64, u64, u64)>,
    /// Made while somebody had the file open for writing.
    copy: bool,
    own: OwnedFd,
    /// Pages with system call stubs that lead into the kernel, if there are any.
    stubs: Option<Stubs>,
    /// All of it in one file, for the few that want that.
    whole: Mutex<Option<OwnedFd>>,
    host: Host,
    /// The signing level of its file, once somebody asked for it.
    level: AtomicU8,
    /// The same file as it is in the processes of translated programs, once there was one.
    other: Mutex<Option<Other>>,
}

/// The image for translated programs, or that it is no other.
type Other = Option<Arc<Image>>;

impl Image {
    const NOT_ASKED: u8 = u8::MAX;
    fn is_used(self: &Arc<Self>) -> bool {
        Arc::strong_count(self) > 1 || self.other.lock().iter().flatten().any(|o| Arc::strong_count(o) > 1)
    }
    /// What the image is in the process of a translated program, if it is not the same there.
    pub fn translated(&self) -> Result<Other> {
        let mut other = self.other.lock();
        if let Some(o) = &*other {
            return Ok(o.clone());
        }
        let data = contents(&self.file)?;
        let Some(pe) = self.pe.for_x64(&data)? else { return Ok(other.insert(None).clone()) };
        // The two are never in the same process, so the place is good for both.
        let (own, same, stubs) = share(&pe, (!self.copy).then_some(&self.file), &data, self.base)?;
        let file = self.file.try_clone().map_err(|_| NO_MEMORY)?;
        let level = AtomicU8::new(self.level.load(Acquire));
        let o = Image { pe: pe.into(), base: self.base, file, same, copy: self.copy, own, stubs, whole: Mutex::new(None), host: self.host.clone(), level, other: Mutex::new(None) };
        Ok(other.insert(Some(o.into())).clone())
    }
    /// What it is in the calling process.
    fn for_here(self: &Arc<Self>) -> Result<Arc<Image>> {
        let other = if super::hybrid::here() { self.translated()? } else { None };
        Ok(other.unwrap_or_else(|| self.clone()))
    }
    /// Which file it is.
    pub fn key(&self) -> Option<Key> {
        Metadata::of(&self.file).ok().map(|m| key(&m))
    }
    /// What the signature in the file is good for, which is verified at the first question. Nobody
    /// writes to the file while it is in use as an image, and who does later makes a new image of it,
    /// so this stays true.
    ///
    /// What is not verified counts as unsigned, also if that is only because the signature is in a
    /// catalogue. The level is that of the file and promises no more: a process can change the image in
    /// its own memory, can have images of any level, and can make other memory executable. Who asks for
    /// one of these has to be told no.
    pub fn level(&self) -> u8 {
        let known = self.level.load(Acquire);
        if known != Self::NOT_ASKED {
            return known;
        }
        // Somebody was writing to it: what is in the file now may not be what is in memory.
        let level = if self.copy { None } else { self.verify() }.unwrap_or(wk_signature::level::UNSIGNED);
        self.level.store(level, Release);
        level
    }
    fn verify(&self) -> Option<u8> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        let view = View::of(&self.file, self.file.metadata().ok()?.len() as usize).ok()?;
        let r = wk_signature::image(view.bytes(), wk_signature::roots::MICROSOFT, now);
        note!("signature of {:?}: {r:?}", self.host);
        r.ok().map(|v| v.level)
    }
}

/// A file, by what the host calls it: device and number.
pub type Key = (u64, u64);
pub fn key(m: &Metadata) -> Key {
    (m.dev(), m.ino())
}

/// The images there are, and who keeps files from being used as they are.
#[derive(Default)]
pub struct Images {
    /// Each with the time of the last change to its file.
    all: HashMap<Key, ((i64, i64), Arc<Image>)>,
    /// Files of which an image is being laid out, each with the host's id of the process.
    making: Vec<(Key, u32)>,
    /// How many have a file open for writing.
    writers: HashMap<Key, usize>,
    /// How long the sections of a file's data are, in whole pages.
    data: HashMap<Key, Vec<u64>>,
}

impl Images {
    /// Whether the file may get this length. The host lets it be cut short under a view, whose
    /// pages past the end are gone then; NT does not.
    fn may_end(&self, key: &Key, at: u64) -> Result<()> {
        let end = at.div_ceil(PAGE).saturating_mul(PAGE);
        if self.data.get(key).is_some_and(|all| all.iter().any(|n| *n > end)) { Err(USER_MAPPED_FILE) } else { Ok(()) }
    }
    fn is_image(&self, key: &Key) -> bool {
        self.making.iter().any(|m| m.0 == *key) || self.all.get(key).is_some_and(|(_, i)| i.is_used())
    }
    fn gone(&mut self, host: u32) {
        self.making.retain(|m| m.1 != host);
    }
    /// The image of a file that was last changed at this time. One made while somebody wrote to
    /// the file is only good for as long as it is in use: times are too coarse to tell more.
    fn find(&self, key: &Key, time: (i64, i64)) -> Option<Arc<Image>> {
        let (t, i) = self.all.get(key)?;
        (*t == time && (!i.copy || i.is_used())).then(|| i.clone())
    }
}

/// Exists while an image of a file is being laid out.
struct Making(&'static Mutex<Images>, Key);
impl Drop for Making {
    fn drop(&mut self) {
        let (mut all, me) = (self.0.lock(), (self.1, std::process::id()));
        if let Some(i) = all.making.iter().position(|m| *m == me) {
            all.making.swap_remove(i);
        }
    }
}
/// To be called for a process that is gone from the host: it may have been killed at it.
pub fn process_gone(host: u32) {
    kernel().images.lock().gone(host);
}

/// Exists while a file is open for writing or has a view that can be written to.
pub struct Writer(&'static Mutex<Images>, Key);
impl Writer {
    pub fn is_for(&self, m: &Metadata) -> bool {
        self.1 == key(m)
    }
    /// Not possible while the file is in use as an image.
    fn new(images: &'static Mutex<Images>, m: &Metadata) -> Result<Writer> {
        let (mut all, key) = (images.lock(), key(m));
        if all.is_image(&key) {
            return Err(SHARING_VIOLATION);
        }
        all.all.remove(&key);
        *all.writers.entry(key).or_default() += 1;
        Ok(Writer(images, key))
    }
}
impl Drop for Writer {
    fn drop(&mut self) {
        if let Entry::Occupied(mut n) = self.0.lock().writers.entry(self.1) {
            *n.get_mut() -= 1;
            if *n.get() == 0 {
                n.remove();
            }
        }
    }
}
/// To be had before a file is opened for writing.
pub fn writer(m: &Metadata) -> Result<Writer> {
    Writer::new(&kernel().images, m)
}

/// Exists while there is a section of a file's data, or a view of one.
pub struct Data(&'static Mutex<Images>, Key, u64);
impl Data {
    /// Of the file as it is, or of as much as `max` if that is not 0. One that may be written to
    /// gets longer if it has to.
    fn new(images: &'static Mutex<Images>, fd: &impl AsRawFd, max: u64, writes: bool) -> Result<(Data, u64)> {
        let mut all = images.lock();
        let m = fstat(fd)?;
        let size = if max == 0 { m.len() } else { max };
        if size == 0 {
            return Err(MAPPED_FILE_SIZE_ZERO);
        }
        if size > m.len() {
            if !writes {
                return Err(SECTION_TOO_BIG);
            }
            set_length(fd, size)?;
        }
        let pages = align_up(size, PAGE);
        all.data.entry(key(&m)).or_default().push(pages);
        Ok((Data(images, key(&m), pages), size))
    }
}
impl Drop for Data {
    fn drop(&mut self) {
        if let Entry::Occupied(mut all) = self.0.lock().data.entry(self.1) {
            if let Some(i) = all.get().iter().position(|n| *n == self.2) {
                all.get_mut().swap_remove(i);
            }
            if all.get().is_empty() {
                all.remove();
            }
        }
    }
}
pub fn fstat(fd: &impl AsRawFd) -> Result<Metadata> {
    Metadata::of(fd).map_err(|e| from_errno(e.raw_os_error().unwrap_or(0)))
}
fn set_length(fd: &impl AsRawFd, size: u64) -> Result<()> {
    if unsafe { libc::ftruncate(fd.as_raw_fd(), size as i64) } == 0 { Ok(()) } else { Err(host_error()) }
}
/// Gives an open file another length. Nobody can make a section of it in between.
pub fn resize(fd: &impl AsRawFd, size: u64) -> Result<()> {
    let all = kernel().images.lock();
    all.may_end(&key(&fstat(fd)?), size)?;
    set_length(fd, size)
}
/// To be held while a file is opened that loses all it has.
pub fn emptying(m: &Metadata) -> Result<Guard<'static, Images>> {
    let all = kernel().images.lock();
    all.may_end(&key(m), 0)?;
    Ok(all)
}
/// Whether the file is there in the memory of a process, as an image or not.
pub fn is_mapped(m: &Metadata) -> bool {
    let (key, all) = (key(m), kernel().images.lock());
    all.is_image(&key) || all.data.contains_key(&key)
}

/// Images are not put below this, where programs have what wants to be at a certain address.
const FIRST_IMAGE: u64 = 0x1000_0000;

/// Whether an image has to be where 32 bits reach it: also those for 64 bits that want to, such as
/// wow64cpu.dll, which both sides of a process call.
fn is_low(pe: &Pe) -> bool {
    pe.narrow || pe.base <= u32::MAX.into()
}

/// The shared copy of an image file, which is made if this is its first use.
pub fn image(host: &Host) -> Result<Arc<Image>> {
    image_of(&kernel().images, host, false)
}
fn image_of(images: &'static Mutex<Images>, host: &Host, low: bool) -> Result<Arc<Image>> {
    let file = host.open().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => OBJECT_NAME_NOT_FOUND,
        _ => ACCESS_DENIED,
    })?;
    let m = Metadata::of(&file).map_err(|_| ACCESS_DENIED)?;
    let (key, time) = (key(&m), (m.mtime(), m.mtime_nsec()));
    // From here on nobody can begin to write to it. Somebody may be at it already; then this is
    // a copy of how it is now.
    let (_making, written) = {
        let mut all = images.lock();
        if let Some(i) = all.find(&key, time) {
            return Ok(i);
        }
        let written = all.writers.contains_key(&key);
        all.making.push((key, std::process::id()));
        (Making(images, key), written)
    };
    let (view, copy);
    let data = if written {
        copy = contents(&file)?;
        &copy
    } else {
        view = View::of(&file, m.len() as usize)?;
        view.bytes()
    };
    let pe = Pe::parse(data)?.for_here(data);
    let size = align_up(pe.image_size.into(), GRAIN);
    let movable = pe.dirs.get(5).is_some_and(|d| d.1 != 0) && pe.dll_characteristics & 0x40 != 0;
    let place = || {
        let next = if low || is_low(&pe) { &kernel().next_narrow } else { &kernel().next_image };
        let below = |n: u64| n.checked_sub(size).filter(|n| *n >= FIRST_IMAGE);
        next.try_update(AcqRel, Acquire, below).ok().map(|n| n - size)
    };
    let base = movable.then(place).flatten().unwrap_or(pe.base);
    let (own, same, stubs) = share(&pe, (!written).then_some(&file), data, base)?;
    let i = Arc::new(Image { pe: pe.into(), base, file, same, copy: written, own, stubs, whole: Mutex::new(None), host: host.clone(), level: Image::NOT_ASKED.into(), other: Mutex::new(None) });
    let mut all = images.lock();
    // Another process may have been faster; then its copy is the one.
    if let Some(i) = all.find(&key, time) {
        return Ok(i);
    }
    all.all.insert(key, (time, i.clone()));
    Ok(i)
}

fn contents(file: &std::fs::File) -> Result<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let len = file.metadata().map_err(|_| ACCESS_DENIED)?.len();
    let mut data = vec![0; len as usize];
    // It may have become shorter meanwhile, which leaves zeros.
    let mut at = 0;
    while at < data.len() {
        match file.read_at(&mut data[at..], at as u64) {
            Ok(0) => break,
            Ok(n) => at += n,
            Err(_) => return Err(ACCESS_DENIED),
        }
    }
    Ok(data)
}

/// Memory of the host's that is mapped for a while.
struct View(*mut libc::c_void, usize);
impl View {
    fn map(len: usize, prot: i32, flags: i32, fd: i32) -> Result<View> {
        let at = unsafe { libc::mmap(std::ptr::null_mut(), len, prot, libc::MAP_PRIVATE | flags, fd, 0) };
        if at == libc::MAP_FAILED { Err(host_error()) } else { Ok(View(at, len)) }
    }
    fn of(file: &std::fs::File, len: usize) -> Result<View> {
        if len == 0 {
            return Err(INVALID_IMAGE_NOT_MZ);
        }
        View::map(len, libc::PROT_READ, 0, file.as_raw_fd())
    }
    fn bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.0.cast(), self.1) }
    }
}
impl Drop for View {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.0, self.1) };
    }
}

/// Where pages with stubs are in an image, and a file that has them as they were, at the same
/// offsets.
struct Stubs {
    pages: Vec<u64>,
    original: OwnedFd,
}

/// Lays an image out. Sections that need no change stay in its file, if there is one to map
/// from, and are not even read; the others go into memory of their own.
fn share(pe: &Pe, file: Option<&std::fs::File>, data: &[u8], base: u64) -> Result<(OwnedFd, Vec<(u64, u64, u64)>, Option<Stubs>)> {
    const P: usize = PAGE as usize;
    let size = align_up(pe.image_size.into(), PAGE) as usize;
    let rw = libc::PROT_READ | libc::PROT_WRITE;
    let v = View::map(size, rw, libc::MAP_ANONYMOUS | libc::MAP_NORESERVE, -1)?;
    let image = unsafe { std::slice::from_raw_parts_mut(v.0.cast::<u8>(), pe.image_size as usize) };
    // Nothing in a file system that is mounted noexec can be mapped as code.
    let code = libc::PROT_READ | libc::PROT_EXEC;
    let file = file.filter(|f| View::map(P, code, 0, f.as_raw_fd()).is_ok());
    let parts = pe.parts(data.len());
    let mut same = vec![];
    for (i, &(rva, raw, len)) in parts.iter().enumerate() {
        let end = (raw + len).next_multiple_of(P).min(data.len());
        // IMAGE_SCN_MEM_SHARED: these are written to for all.
        let shared = i != 0 && pe.sections[i - 1].flags & 0x1000_0000 != 0;
        let fits = i != 0 && len != 0 && rva % P == 0 && raw % P == 0 && data[raw + len..end].iter().all(|b| *b == 0);
        if let Some(file) = file.filter(|_| fits && !shared) {
            let flags = libc::MAP_PRIVATE | libc::MAP_FIXED;
            let at = unsafe { libc::mmap(v.0.byte_add(rva), len, rw, flags, file.as_raw_fd(), raw as i64) };
            if at == libc::MAP_FAILED {
                return Err(host_error());
            }
            same.push((i - 1, rva, raw, len));
        } else {
            image[rva..rva + len].copy_from_slice(&data[raw..raw + len]);
        }
    }
    let pages = pe.relocate(image, base)?;
    let code = crate::trap::rewrite(pe, image);
    same.retain(|&(i, rva, _, len)| !code.contains(&i) && !pages.iter().any(|p| (rva..rva + len).contains(&(p * P))));
    let own = memfd(size as u64)?;
    for &(rva, _, len) in parts.iter().filter(|p| !same.iter().any(|s| s.1 == p.0)) {
        write_all(&own, &image[rva..(rva + len).next_multiple_of(P).min(image.len())], rva)?;
    }
    let stubs = if code.is_empty() { None } else { Some(originals(pe, &pe.layout(data, base)?, image, &code)?) };
    Ok((own, same.iter().map(|s| (s.1 as u64, align_up(s.3 as u64, PAGE), s.2 as u64)).collect(), stubs))
}

/// Pages of a section, as offsets in the image.
fn pages_of(s: &crate::pe::Section) -> impl Iterator<Item = u64> + use<> {
    let len = if s.vsize == 0 { s.raw_size } else { s.vsize };
    (s.rva.into()..u64::from(s.rva) + u64::from(len)).step_by(PAGE as usize)
}

/// The pages of these sections that differ between an image as it is in its file and as it runs.
fn originals(pe: &Pe, file: &[u8], runs: &[u8], sections: &[usize]) -> Result<Stubs> {
    let (mut pages, original) = (vec![], memfd(align_up(file.len() as u64, PAGE))?);
    for p in sections.iter().flat_map(|i| pages_of(&pe.sections[*i])).filter(|p| *p < file.len() as u64) {
        let page = p as usize..(p + PAGE).min(file.len() as u64) as usize;
        if file[page.clone()] != runs[page.clone()] {
            write_all(&original, &file[page], p as usize)?;
            pages.push(p);
        }
    }
    Ok(Stubs { pages, original })
}

/// Pages that follow one another, as ranges.
fn ranges(pages: &[u64]) -> Vec<std::ops::Range<u64>> {
    let mut all: Vec<std::ops::Range<u64>> = vec![];
    for &p in pages {
        match all.last_mut() {
            Some(r) if r.end == p => r.end += PAGE,
            _ => all.push(p..p + PAGE),
        }
    }
    all
}

impl Stubs {
    /// Maps the pages from one of the two files that have them.
    fn map(&self, vm: &mut Vm, base: u64, from: &OwnedFd) -> Result<()> {
        ranges(&self.pages)
            .iter()
            .try_for_each(|r| vm.map_file(base + r.start, r.end - r.start, from.as_raw_fd(), r.start, PAGE_EXECUTE_READ))
    }
    /// Whether all of them are as they were, and nobody can write to them.
    fn untouched(&self, vm: &Vm, base: u64) -> bool {
        let mut old = [0u8; PAGE as usize];
        self.pages.iter().all(|p| {
            let n = unsafe { libc::pread(self.original.as_raw_fd(), old.as_mut_ptr().cast(), old.len(), *p as i64) };
            let plain = vm.query(base + p).is_ok_and(|i| i.state == MEM_COMMIT && i.protect == PAGE_EXECUTE_READ);
            n as usize == old.len() && plain && unsafe { vm::slice(base + p, old.len()) } == old
        })
    }
}

/// Maps an image into a process that does not run yet. Until it does, its system call stubs are as
/// in the file: who makes the process may read them and put others in their place.
pub fn map_fresh(i: &Arc<Image>, nt: &str) -> Result<(u64, Status)> {
    let i = &i.for_here()?;
    let r = map_image(i, nt, 0, u64::MAX)?;
    if let Some(s) = i.stubs.as_ref().filter(|_| r.0 == i.base) {
        let mut vm = kernel::vm();
        s.map(&mut vm, r.0, &s.original)?;
        vm.fresh.push(r.0);
    }
    Ok(r)
}

/// Called by each thread before it first runs code of the guest. What is still as `map_fresh` left
/// it becomes as in every other process. Where somebody has written, that stays, and of the stubs
/// only those change that are as they were.
pub fn before_running() {
    let mut vm = kernel::vm();
    for base in std::mem::take(&mut vm.fresh) {
        // Something else may be there by now.
        let Some(i) = vm.region(base).filter(|r| r.0 == base).and_then(|r| r.1.held::<Image>()) else { continue };
        let Some(s) = &i.stubs else { continue };
        let done = if s.untouched(&vm, base) { s.map(&mut vm, base, &i.own) } else { rewrite_here(&mut vm, base, &i.pe) };
        // They still work as they are, only slower.
        if let Err(e) = done {
            gap!("system call stubs of the image at {base:#x} stay as they are: {e:#x}");
        }
    }
}

/// Makes the stubs of an image in this process lead into the kernel, those that are whole.
fn rewrite_here(vm: &mut Vm, base: u64, pe: &Pe) -> Result<()> {
    let size = align_up(pe.image_size.into(), PAGE);
    let readable = |vm: &Vm, at| vm.query(at).is_ok_and(|i| i.state == MEM_COMMIT && i.protect & (PAGE_NOACCESS | PAGE_GUARD) == 0);
    let there = |p: u64| unsafe { vm::slice(base + p, PAGE as usize) };
    let mut image = vec![0u8; size as usize];
    for s in pe.sections.iter().filter(|s| s.flags & 0x2000_0000 != 0) {
        for p in pages_of(s).filter(|p| *p < size && readable(vm, base + p)) {
            image[p as usize..][..PAGE as usize].copy_from_slice(there(p));
        }
    }
    for p in crate::trap::rewrite(pe, &mut image).iter().flat_map(|i| pages_of(&pe.sections[*i])).filter(|p| *p < size) {
        let new = &image[p as usize..][..PAGE as usize];
        if !readable(vm, base + p) || new == there(p) {
            continue;
        }
        if vm.may_write(base + p, PAGE) {
            unsafe { vm::store(base + p, new) };
            arch::flush_code(base + p, PAGE);
            continue;
        }
        let to = vm.view(base + p, PAGE).ok_or(ACCESS_DENIED)?;
        unsafe { std::ptr::copy_nonoverlapping(new.as_ptr(), to as *mut u8, new.len()) };
        arch::flush_code(to, PAGE);
        drop_view(to, PAGE);
    }
    Ok(())
}

impl Image {
    /// A file that has all of it.
    fn whole(&self) -> Result<i32> {
        if self.same.is_empty() {
            return Ok(self.own.as_raw_fd());
        }
        let mut w = self.whole.lock();
        if w.is_none() {
            let file = contents(&self.file)?;
            let fd = memfd(align_up(self.pe.image_size.into(), PAGE))?;
            write_all(&fd, &lay_out(&self.pe, &file, self.base)?, 0)?;
            *w = Some(fd);
        }
        Ok(w.as_ref().unwrap().as_raw_fd())
    }
}

fn lay_out(pe: &Pe, file: &[u8], base: u64) -> Result<Vec<u8>> {
    let mut data = pe.layout(file, base)?;
    crate::trap::rewrite(pe, &mut data);
    Ok(data)
}

fn write_all(fd: &OwnedFd, mut data: &[u8], at: usize) -> Result<()> {
    let mut at = at as i64;
    while !data.is_empty() {
        let n = unsafe { libc::pwrite(fd.as_raw_fd(), data.as_ptr().cast(), data.len(), at) };
        if n <= 0 {
            return Err(NO_MEMORY);
        }
        at += n as i64;
        data = &data[n as usize..];
    }
    Ok(())
}

/// Maps an image into the calling process. The base in its header is the one it has, so
/// that the loader has nothing left to do.
pub fn map_image(i: &Arc<Image>, nt: &str, want: u64, limit: u64) -> Result<(u64, Status)> {
    let i = &i.for_here()?;
    let pe = &i.pe;
    let size = align_up(pe.image_size.into(), PAGE);
    let mut vm = kernel::vm();
    let limit = limit.min(if is_low(pe) { u32::MAX.into() } else { guest_end() - 1 });
    let mut reserve = |at| vm.reserve(at, size, PAGE_EXECUTE_WRITECOPY, MEM_IMAGE, limit, 0);
    let base = match want {
        0 if i.base + size - 1 <= limit => reserve(i.base).or_else(|_| reserve(0))?,
        0 => reserve(0)?,
        w => reserve(w)?,
    };
    let shared = base == i.base;
    if shared {
        vm.map_file(base, size, i.own.as_raw_fd(), 0, PAGE_READONLY)?;
    } else {
        // Its place is taken, by a second view for example: this one gets a private copy.
        let file = contents(&i.file)?;
        let data = lay_out(pe, &file, base).inspect_err(|_| _ = vm.release(base, 0))?;
        vm.commit(base, size, PAGE_READWRITE)?;
        unsafe { vm::store(base, &data) };
        vm.protect(base, size, PAGE_READONLY)?;
    }
    // Neighbours that are alike are mapped at once: where, how much, where in the file, how.
    let mut parts: Vec<(u64, u64, u64, u32)> = vec![];
    for s in &pe.sections {
        let start = u64::from(s.rva);
        let len = align_up(u64::from(if s.vsize == 0 { s.raw_size } else { s.vsize }), PAGE);
        let len = len.min(size.saturating_sub(start));
        let p = match s.flags >> 29 {
            0 => PAGE_NOACCESS,
            1 => PAGE_EXECUTE,
            2 => PAGE_READONLY,
            3 => PAGE_EXECUTE_READ,
            4 | 6 => PAGE_WRITECOPY,
            _ => PAGE_EXECUTE_WRITECOPY,
        };
        if len == 0 {
            continue;
        }
        // IMAGE_SCN_MEM_SHARED: all processes see each other's changes.
        if s.flags & 0x1000_0000 != 0 && p == PAGE_WRITECOPY && shared {
            vm.map_file(base + start, len, i.own.as_raw_fd(), start, PAGE_READWRITE)?;
            continue;
        }
        // What is in the image's file as it is comes from there.
        let same = i.same.iter().find(|s| shared && s.0 == start);
        let done = same.map_or(0, |s| s.1.min(len));
        if let Some(s) = same {
            match parts.last_mut() {
                Some(l) if l.0 + l.1 == start && l.2 + l.1 == s.2 && l.3 == p => l.1 += done,
                _ => parts.push((start, done, s.2, p)),
            }
        }
        if done < len && p != PAGE_READONLY {
            vm.protect(base + start + done, len - done, p)?;
        }
    }
    for (start, len, off, p) in parts {
        vm.map_file(base + start, len, i.file.as_raw_fd(), off, p)?;
    }
    vm.set_file(base, nt.into());
    vm.hold(base, i.clone());
    for &(start, end) in &pe.native {
        vm.set_native(base + u64::from(start), (end - start).into(), true);
    }
    note!("image {nt} at {base:#x}+{size:#x}");
    drop(vm);
    crate::km::debug::mapped(nt, base);
    // STATUS_IMAGE_MACHINE_TYPE_MISMATCH
    let fits = match pe.machine {
        m if super::hybrid::here() => Some(m) == arch::TRANSLATED_MACHINE,
        m => m == arch::MACHINE || super::narrow::here() && Some(m) == arch::NARROW_MACHINE,
    };
    Ok((base, if fits { SUCCESS } else { 0x4000_000E }))
}

/// The file of a program, or of what should have been one, as process creation returns it.
pub fn open_program(nt: &str, host: &Host) -> Result<(u64, Arc<ob::File>)> {
    let f = host.open_to_keep(libc::O_RDONLY).map_err(|_| ACCESS_DENIED)?;
    let f = Arc::new(ob::File {
        fd: f,
        path: nt.into(),
        host: host.clone(),
        dir: false,
        pos: Default::default(),
        append: false,
        shared: false,
        listing: Default::default(),
        watcher: Default::default(),
        doomed: 0.into(),
        writer: None,
        share: Default::default(),
        io: Default::default(),
    });
    Ok((ob::create(Object::File(f.clone()), None, 0x12_0089).0, f))
}
/// A file handle and a section handle for an image, as process creation returns them.
pub fn open_image(nt: &str, i: &Arc<Image>) -> Result<(u64, u64)> {
    let (file, f) = open_program(nt, &i.host)?;
    let s = Section {
        file: Some(f),
        memfd: None,
        size: i.pe.image_size.into(),
        protect: PAGE_EXECUTE,
        attributes: SEC_IMAGE,
        image: Some(i.clone()),
        data: None,
    };
    Ok((file, ob::create(Object::Section(s.into()), None, 0xF_001F).0))
}

fn unmap(cx: &mut Cx, how: u32) -> Result<Status> {
    let addr = cx.a(1);
    super::memory::in_process(cx.a(0), move |vm| {
        let r = vm.region(addr).filter(|r| r.1.kind != MEM_PRIVATE).map(|r| r.0);
        let base = r.ok_or(NOT_MAPPED_VIEW)?;
        if how & MEM_PRESERVE_PLACEHOLDER != 0 { vm.empty(base, 0) } else { vm.release(base, 0) }
    })?;
    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt;

    /// With five sections and relocations for the second.
    fn program() -> Vec<u8> {
        let mut f = vec![0u8; 0x5000];
        let mut put = |at: usize, b: &[u8]| f[at..at + b.len()].copy_from_slice(b);
        put(0, b"MZ");
        put(0x3C, &[0x40]);
        put(0x40, b"PE");
        put(0x46, &[5]);
        put(0x54, &[0xF0]);
        put(0x58, &[0x0B, 2]);
        put(0x58 + 24, &0x1_4000_0000u64.to_le_bytes());
        put(0x58 + 56, &[0x6000u32.to_le_bytes(), 0x400u32.to_le_bytes()].concat());
        put(0x58 + 108, &[16]);
        // The relocations are in the first section and concern the second.
        put(0x58 + 112 + 40, &[0x1000u32.to_le_bytes(), 12u32.to_le_bytes()].concat());
        put(0x1000, &[0, 0x20, 0, 0, 12, 0, 0, 0, 8, 0xA0, 0, 0]);
        put(0x2008, &0x1_4000_1234u64.to_le_bytes());
        // Where it is in memory, its size there, where it is in the file, its size there.
        let sections = [
            [0x1000u32, 0x1000, 0x1000, 0x1000],
            [0x2000, 0x1000, 0x2000, 0x1000],
            [0x3000, 0x800, 0x3200, 0x800],
            [0x4000, 0x10, 0x4000, 0x200],
            [0x5000, 0x1000, 0x9000, 0x200],
        ];
        for (i, [rva, size, raw, raw_size]) in sections.into_iter().enumerate() {
            put(0x148 + 40 * i + 8, &[size, rva, raw_size, raw].map(u32::to_le_bytes).concat());
        }
        put(0x3200, b"not at a page");
        put(0x4000, b"0123456789abcdefthis is past its end");
        f
    }

    /// What is mapped from the file and what is not make up the image.
    #[test]
    fn images_are_shared_with_their_files() {
        let f = program();
        let file = std::fs::File::from(memfd(f.len() as u64).unwrap());
        file.write_all_at(&f, 0).unwrap();

        let pe = Pe::parse(&f).unwrap();
        let base = 0x3000_0000;
        let (own, same, _) = share(&pe, Some(&file), &f, base).unwrap();
        assert_eq!(same, [(0x1000, 0x1000, 0x1000)]);
        // Without a file to map from, all of it is a copy.
        let (all, none, _) = share(&pe, None, &f, base).unwrap();
        assert!(none.is_empty() && contents(&all.into()).unwrap() == pe.layout(&f, base).unwrap());
        let mut m = contents(&own.into()).unwrap();
        assert!(m[0x1000..0x2000].iter().all(|b| *b == 0));
        m[0x1000..0x2000].copy_from_slice(&f[0x1000..0x2000]);
        assert!(m == pe.layout(&f, base).unwrap());
        assert_eq!(m[0x2008..0x2010], (base + 0x1234).to_le_bytes());
        assert_eq!(&m[0x4000..0x4012], b"0123456789abcdef\0\0");
    }
    #[test]
    fn a_file_is_either_written_to_or_an_image() {
        let images: &'static Mutex<Images> = Box::leak(Box::default());
        // Where code can be mapped from, whatever the temporary directory is.
        let memory = memfd(0).unwrap();
        let path = std::path::PathBuf::from(format!("/proc/self/fd/{}", memory.as_raw_fd()));
        let mut f = program();
        // Without relocations it goes where it says.
        f[0x58 + 112 + 44] = 0;
        std::fs::write(&path, &f).unwrap();
        let m = path.metadata().unwrap().into();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();

        // Who writes already may go on, and the image stays as it was.
        let w = Writer::new(images, &m).unwrap();
        assert!(w.is_for(&m));
        let i = image_of(images, &Host::named(&path), false).unwrap();
        assert!(i.same.is_empty() && images.lock().making.is_empty());
        assert_eq!(i.level(), wk_signature::level::UNSIGNED);
        file.write_all_at(b"changed", 0x1100).unwrap();
        file.set_len(0x1800).unwrap();
        let all = std::fs::File::from(i.own.try_clone().unwrap());
        assert!(contents(&all).unwrap() == i.pe.layout(&f, i.pe.base).unwrap());
        // Nobody else may begin to.
        assert_eq!(Writer::new(images, &m).err(), Some(SHARING_VIOLATION));
        drop((i, w));

        // It is mapped from the file when nobody writes any more.
        file.write_all_at(&f, 0).unwrap();
        let i = image_of(images, &Host::named(&path), false).unwrap();
        assert_eq!(i.same.len(), 2);
        // Nobody has signed it, which is found out when somebody asks.
        assert_eq!(i.level.load(Acquire), Image::NOT_ASKED);
        assert_eq!((i.level(), i.level.load(Acquire)), (wk_signature::level::UNSIGNED, wk_signature::level::UNSIGNED));
        assert!(Arc::ptr_eq(&i, &image_of(images, &Host::named(&path), false).unwrap()));
        assert_eq!(Writer::new(images, &m).err(), Some(SHARING_VIOLATION));
        drop(i);
        drop(Writer::new(images, &m).unwrap());
        assert!(images.lock().all.is_empty() && images.lock().writers.is_empty());
    }
    #[test]
    fn a_file_is_not_cut_short_under_a_section() {
        let images: &'static Mutex<Images> = Box::leak(Box::default());
        let fd = memfd(0x2800).unwrap();
        let key = key(&fstat(&fd).unwrap());
        assert_eq!(Data::new(images, &fd, 0x4000, false).err(), Some(SECTION_TOO_BIG));
        let (one, size) = Data::new(images, &fd, 0, false).unwrap();
        assert_eq!(size, 0x2800);
        let (two, size) = Data::new(images, &fd, 0x5000, true).unwrap();
        assert_eq!((size, fstat(&fd).unwrap().len()), (0x5000, 0x5000));
        let may = |at| images.lock().may_end(&key, at).err();
        assert_eq!((may(0x4000), may(0x4001), may(u64::MAX)), (Some(USER_MAPPED_FILE), None, None));
        drop(two);
        // Within its last page nothing is lost that a view shows.
        assert_eq!((may(0x2000), may(0x2001), may(0)), (Some(USER_MAPPED_FILE), None, Some(USER_MAPPED_FILE)));
        drop(one);
        assert!(may(0).is_none() && images.lock().data.is_empty());
    }
    #[test]
    fn a_process_killed_at_an_image_leaves_its_file_free() {
        let images: &'static Mutex<Images> = Box::leak(Box::default());
        let file = std::fs::File::from(memfd(0).unwrap());
        let m = file.metadata().unwrap().into();
        images.lock().making.reserve(1);
        let child = unsafe { libc::fork() };
        if child == 0 {
            crate::lock::forget_tid();
            let host = std::process::id();
            images.lock().making.push((key(&m), host));
            let _making = Making(images, key(&m));
            loop {
                unsafe { libc::pause() };
            }
        }
        while images.lock().making.is_empty() {
            std::thread::yield_now();
        }
        assert_eq!(Writer::new(images, &m).err(), Some(SHARING_VIOLATION));
        unsafe {
            libc::kill(child, libc::SIGKILL);
            libc::waitpid(child, std::ptr::null_mut(), 0);
        }
        assert_eq!(Writer::new(images, &m).err(), Some(SHARING_VIOLATION));
        images.lock().gone(child as u32);
        drop(Writer::new(images, &m).unwrap());
    }
}

//! Sections: data files, anonymous memory, and images laid out the way the loader expects.
use super::{Blob, Cx, Handler, put, reply};
use crate::{
    arch,
    kernel::{self, kernel},
    ob::{self, Object, Section},
    pe::Pe,
    status::*,
    vm::{self, *},
};
use std::{
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    path::Path,
    sync::Arc,
};

const SEC_IMAGE: u32 = 0x100_0000;
const SEC_IMAGE_NO_EXECUTE: u32 = 0x1100_0000;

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
        map(cx.a(1), cx.a(0), cx.a(2), cx.a(5), cx.a(6), cx.d(9), limit)
    }),
    ("NtMapViewOfSectionEx", |cx| {
        map(cx.a(1), cx.a(0), cx.a(2), cx.a(3), cx.a(4), cx.d(6), u64::MAX)
    }),
    ("NtUnmapViewOfSection", unmap),
    ("NtUnmapViewOfSectionEx", unmap),
    ("NtFlushVirtualMemory", |_| Ok(SUCCESS)),
    ("NtQuerySection", |cx| {
        let s = section(cx.a(0))?;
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

fn section(h: u64) -> Result<Arc<Section>> {
    match ob::get(h)? {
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
        .b(0)
        .d(p.loader_flags)
        .d(p.image_size)
        .d(p.checksum)
}

pub fn memfd(size: u64) -> Result<OwnedFd> {
    unsafe {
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
    let file = if cx.a(6) == 0 || cx.d(5) & SEC_PARTITION_OWNER_HANDLE != 0 { None } else { Some(ob::file(cx.a(6))?) };
    let s = make(file, max, cx.d(4), cx.d(5))?;
    super::sync::create(cx, Object::Section(s.into()))
}

/// A section of a file, or of memory if there is none.
pub fn make(file: Option<Arc<ob::File>>, max: u64, protect: u32, attributes: u32) -> Result<Section> {
    let mut s = Section { file: None, memfd: None, size: max, protect, attributes, image: None };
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
    let len = std::fs::metadata(&f.host).map_err(|_| OBJECT_NAME_NOT_FOUND)?.len();
    if attributes & (SEC_IMAGE | SEC_IMAGE_NO_EXECUTE) != 0 {
        let i = image(&f.host)?;
        s.size = i.pe.image_size.into();
        s.image = Some(i);
    } else {
        if len == 0 && max == 0 {
            return Err(0xC000_011E);
        }
        if max > len {
            if protect & 0x44 == 0 {
                return Err(SECTION_TOO_BIG);
            }
            if unsafe { libc::ftruncate(f.fd.as_raw_fd(), max as i64) } != 0 {
                return Err(host_error());
            }
        }
        s.size = if max == 0 { len } else { max };
    }
    note!("{}", f.path);
    s.file = Some(f);
    Ok(s)
}

fn map(process: u64, h: u64, pbase: u64, poff: u64, psize: u64, prot: u32, _limit: u64) -> Result<Status> {
    let s = section(h)?;
    let p = super::process::target(process)?;
    let want: u64 = unsafe { vm::read(pbase) };
    if let (Some(i), Some(f)) = (s.image.clone(), &s.file) {
        let (path, size) = (f.path.clone(), u64::from(i.pe.image_size));
        let (base, status) = p.run(move || map_image(&i, &path, want))??;
        put(pbase, base);
        put(psize, size);
        return Ok(status);
    }
    let off: u64 = if poff == 0 { 0 } else { unsafe { vm::read(poff) } };
    let off_down = off & !(GRAIN - 1);
    let size: u64 = unsafe { vm::read(psize) };
    if off >= s.size {
        return Err(INVALID_VIEW_SIZE);
    }
    let size = if size == 0 { s.size - off_down } else { size + off - off_down };
    if size > align_up(s.size, PAGE) - off_down {
        return Err(INVALID_VIEW_SIZE);
    }
    let size = align_up(size, PAGE);
    let base = p.run(move || map_view(&s, want, off_down, size, prot))??;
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
            return Some(i.fd.as_raw_fd());
        }
        let file = self.file.as_ref().map(|f| f.fd.as_raw_fd());
        file.or_else(|| self.memfd.as_ref().map(|m| m.as_raw_fd()))
    }
}

/// Memory that is no file.
pub fn anonymous(size: u64) -> Result<Section> {
    let size = align_up(size, PAGE);
    let memfd = Some(memfd(size)?);
    Ok(Section { file: None, memfd, size, protect: PAGE_READWRITE, attributes: 0x800_0000, image: None })
}

/// Maps a part of a data section into the calling process.
pub fn map_view(s: &Section, want: u64, offset: u64, size: u64, prot: u32) -> Result<u64> {
    let size = align_up(size, PAGE);
    let fd = s.descriptor().ok_or(INVALID_PARAMETER)?;
    let mut vm = kernel::vm();
    let base = vm.reserve(want, size, prot, MEM_MAPPED, u64::MAX, 0)?;
    if let Err(e) = vm.map_file(base, size, fd, offset, prot) {
        let _ = vm.release(base, 0);
        return Err(e);
    }
    if let Some(f) = &s.file {
        vm.set_file(base, f.path.clone());
    }
    Ok(base)
}
const INVALID_VIEW_SIZE: Status = 0xC000_001F;

/// An image file, laid out and relocated once. All processes map the same pages at the same
/// address; only what a process writes to is copied for it.
pub struct Image {
    pub pe: Arc<Pe>,
    base: u64,
    fd: OwnedFd,
    host: std::path::PathBuf,
}

/// The shared copy of an image file, which is made if this is its first use.
pub fn image(host: &Path) -> Result<Arc<Image>> {
    let m = host.metadata().map_err(|_| OBJECT_NAME_NOT_FOUND)?;
    let key = (m.dev(), m.ino(), m.mtime() * 1_000_000_000 + m.mtime_nsec());
    if let Some(i) = kernel().images.lock().get(&key) {
        return Ok(i.clone());
    }
    let file = std::fs::read(host).map_err(|_| ACCESS_DENIED)?;
    let pe = Pe::parse(&file)?;
    let size = align_up(pe.image_size.into(), GRAIN);
    let movable = pe.dirs.get(5).is_some_and(|d| d.1 != 0) && pe.dll_characteristics & 0x40 != 0;
    let base = if movable {
        kernel().next_image.fetch_sub(size, std::sync::atomic::Ordering::AcqRel) - size
    } else {
        pe.base
    };
    let data = lay_out(&pe, &file, base)?;
    let fd = memfd(align_up(pe.image_size.into(), PAGE))?;
    write_all(&fd, &data)?;
    let i = Arc::new(Image { pe: pe.into(), base, fd, host: host.into() });
    // Another process may have been faster; then its copy is the one.
    Ok(kernel().images.lock().entry(key).or_insert(i).clone())
}

fn lay_out(pe: &Pe, file: &[u8], base: u64) -> Result<Vec<u8>> {
    let mut data = pe.layout(file, base)?;
    crate::trap::rewrite(pe, &mut data);
    Ok(data)
}

fn write_all(fd: &OwnedFd, mut data: &[u8]) -> Result<()> {
    let mut at = 0;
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
pub fn map_image(i: &Image, nt: &str, want: u64) -> Result<(u64, Status)> {
    let pe = &i.pe;
    let size = align_up(pe.image_size.into(), PAGE);
    let mut vm = kernel::vm();
    let mut reserve = |at| vm.reserve(at, size, PAGE_EXECUTE_WRITECOPY, MEM_IMAGE, u64::MAX, 0);
    let base = match want {
        0 => reserve(i.base).or_else(|_| reserve(0))?,
        w => reserve(w)?,
    };
    if base == i.base {
        vm.map_file(base, size, i.fd.as_raw_fd(), 0, PAGE_WRITECOPY)?;
    } else {
        // Its place is taken, by a second view for example: this one gets a private copy.
        let file = std::fs::read(&i.host).map_err(|_| ACCESS_DENIED)?;
        let data = lay_out(pe, &file, base).inspect_err(|_| _ = vm.release(base, 0))?;
        vm.commit(base, size, PAGE_READWRITE)?;
        unsafe { vm::store(base, &data) };
    }
    vm.protect(base, size, PAGE_READONLY)?;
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
        if s.flags & 0x1000_0000 != 0 && p == PAGE_WRITECOPY && base == i.base {
            vm.map_file(base + start, len, i.fd.as_raw_fd(), start, PAGE_READWRITE)?;
        } else {
            vm.protect(base + start, len, p)?;
        }
    }
    vm.set_file(base, nt.into());
    note!("image {nt} at {base:#x}+{size:#x}");
    drop(vm);
    crate::km::debug::mapped(nt, base);
    // STATUS_IMAGE_MACHINE_TYPE_MISMATCH
    Ok((base, if pe.machine == arch::MACHINE { SUCCESS } else { 0x4000_000E }))
}

/// A file handle and a section handle for an image, as process creation returns them.
pub fn open_image(nt: &str, i: &Arc<Image>) -> Result<(u64, u64)> {
    let f = std::fs::File::open(&i.host).map_err(|_| ACCESS_DENIED)?;
    let f = Arc::new(ob::File {
        fd: f.into(),
        path: nt.into(),
        host: i.host.clone(),
        dir: false,
        pos: Default::default(),
        append: false,
        listing: Default::default(),
        watcher: Default::default(),
        doomed: false,
        io: Default::default(),
    });
    let s = Section {
        file: Some(f.clone()),
        memfd: None,
        size: i.pe.image_size.into(),
        protect: PAGE_EXECUTE,
        attributes: SEC_IMAGE,
        image: Some(i.clone()),
    };
    let file = ob::create(Object::File(f), None, 0x12_0089).0;
    Ok((file, ob::create(Object::Section(s.into()), None, 0xF_001F).0))
}

fn unmap(cx: &mut Cx) -> Result<Status> {
    let addr = cx.a(1);
    super::memory::in_process(cx.a(0), move |vm| {
        let r = vm.region(addr).filter(|r| r.1.kind != MEM_PRIVATE).map(|r| r.0);
        vm.release(r.ok_or(NOT_MAPPED_VIEW)?, 0)
    })?;
    Ok(SUCCESS)
}

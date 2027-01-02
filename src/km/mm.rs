//! Memory: sections, and views of them that all drivers see.
use super::{Out as _, exports, image, state};
use crate::{
    libc,
    kernel,
    nt::section,
    ob::{ObjId, Object, Section, tables},
    status::*,
    vm::*,
};
use std::sync::{Arc, atomic::Ordering::*};

/// A part of a section in the address space of drivers. Each process maps it when it first
/// touches it.
pub struct View {
    size: u64,
    offset: u64,
    section: Arc<Section>,
    id: ObjId,
}

impl View {
    pub fn size(&self) -> u64 {
        self.size
    }
}

/// Maps a page a driver has touched, if it belongs to a view. `absent`: nothing was there.
pub fn fault(addr: u64, absent: bool) -> bool {
    if !image::views().contains(&addr) {
        return false;
    }
    // The table of objects may be locked by whoever touched the page.
    let (at, size, offset, s) = {
        let v = state().views.lock();
        let Some((at, v)) = v.range(..=addr).next_back().filter(|(at, v)| addr < *at + v.size) else { return false };
        (*at, v.size, v.offset, v.section.clone())
    };
    let Some(fd) = s.descriptor() else { return false };
    unsafe {
        // If it is there already, another thread has touched it at the same time and was faster, or
        // this is another kind of fault.
        let mut seen = 0u8;
        if libc::mincore((addr & !(PAGE - 1)) as *mut _, 1, &mut seen) == 0 {
            return absent;
        }
        // All processes have the same copy of an image, which is not for drivers to change.
        let kind = if s.image.is_some() { libc::MAP_PRIVATE } else { libc::MAP_SHARED };
        let flags = kind | libc::MAP_FIXED;
        let map = |prot| libc::mmap(at as *mut _, size as usize, prot, flags, fd, offset as i64);
        // Files may have been opened for reading only.
        map(libc::PROT_READ | libc::PROT_WRITE) != libc::MAP_FAILED || map(libc::PROT_READ) != libc::MAP_FAILED
    }
}

/// Maps memory of drivers a second time, in this process, so that it can be written there.
pub fn alias(at: u64, len: u64) -> Option<u64> {
    let (start, n) = (at & !(PAGE - 1), align_up(at % PAGE + len, PAGE) as usize);
    unsafe {
        // From a length of none, shared memory gets another place and keeps the one it has.
        let to = libc::mremap(start as *mut _, 0, n, libc::MREMAP_MAYMOVE);
        if to == libc::MAP_FAILED {
            return None;
        }
        libc::mprotect(to, n, libc::PROT_READ | libc::PROT_WRITE);
        Some(to as u64 + at % PAGE)
    }
}

/// Lets code of a driver run, or no longer. Other processes may be running it, and each has a
/// protection of its own, so that nobody loses the right to.
pub fn protect_code(at: u64, len: u64, run: bool) -> Status {
    let Some(d) = image::at(at) else { return NOT_FOUND };
    if at + len > d.base + u64::from(d.pe.image_size) {
        return 0xC000_0018;
    }
    let prot = libc::PROT_READ | if run { libc::PROT_EXEC } else { libc::PROT_WRITE };
    if unsafe { libc::mprotect(at as *mut _, len as usize, prot) } != 0 {
        return NO_MEMORY;
    }
    if run {
        crate::arch::flush_code(at, len);
    }
    SUCCESS
}

pub fn writable(addr: u64) -> bool {
    let vm = kernel::vm();
    let Ok(i) = vm.query(addr) else { return false };
    i.protect & 0xCC != 0 || i.protect & PAGE_GUARD != 0
}

fn read_or(p: *const u64, v: u64) -> u64 {
    if p.is_null() { v } else { unsafe { p.read() } }
}

pub fn map_view(section: u64, base: *mut u64, size: *mut u64, offset: u64) -> Status {
    let mut t = tables();
    let Some(id) = t.by_body(section) else { return INVALID_PARAMETER };
    let Object::Section(s) = t.object(id).clone() else { return OBJECT_TYPE_MISMATCH };
    let n = match read_or(size, 0) {
        0 => s.size - offset,
        n => n,
    };
    let n = align_up(n, PAGE);
    if offset + n > align_up(s.size, PAGE) {
        return 0xC000_001F;
    }
    t.hold(id);
    drop(t);
    let at = state().next_view.fetch_add(align_up(n, GRAIN) + GRAIN, AcqRel);
    if at + n > image::views().end {
        return NO_MEMORY;
    }
    state().views.lock().insert(at, View { size: n, offset, section: s, id });
    unsafe {
        base.put(at);
        if !size.is_null() {
            size.put(n);
        }
    }
    note!("driver view {at:#x}+{n:#x}");
    SUCCESS
}

fn unmap_view(base: u64) -> Status {
    let Some(v) = state().views.lock().remove(&base) else { return NOT_MAPPED_VIEW };
    // The addresses are not used again, so that other processes may keep theirs.
    unsafe { libc::munmap(base as *mut _, v.size as usize) };
    tables().unref(v.id);
    SUCCESS
}

exports! { TABLE:
    MmCreateSection(out: *mut u64, _access: u32, _oa: u64, size: *const u64, protect: u32, attributes: u32,
                    file: u64, object: u64) -> Status {
        let file = if object != 0 {
            match super::object(object).map(|i| tables().object(i).clone()) {
                Some(Object::File(f)) => Some(f),
                _ => return INVALID_PARAMETER,
            }
        } else if file != 0 && attributes & section::SEC_PARTITION_OWNER_HANDLE == 0 {
            match crate::ob::file(file) { Ok(f) => Some(f), Err(e) => return e }
        } else {
            None
        };
        match section::make(file, read_or(size, 0), protect, attributes) {
            Ok(s) => {
                let mut t = tables();
                let id = t.add(Object::Section(s.into()), None);
                unsafe { out.put(t.body(id)) };
                SUCCESS
            }
            Err(e) => e,
        }
    }
    MmMapViewInSessionSpace(section: u64, base: *mut u64, size: *mut u64) -> Status { map_view(section, base, size, 0) }
    MmMapViewInSystemSpace(section: u64, base: *mut u64, size: *mut u64) -> Status { map_view(section, base, size, 0) }
    MmMapViewInSessionSpaceEx(section: u64, base: *mut u64, size: *mut u64, offset: *const u64, _flags: u64) -> Status {
        map_view(section, base, size, read_or(offset, 0))
    }
    MmUnmapViewInSessionSpace(base: u64) -> Status { unmap_view(base) }
    MmUnmapViewInSystemSpace(base: u64) -> Status { unmap_view(base) }
    // Pages come when they are touched.
    MmCommitSessionMappedView(_base: u64, _size: u64) -> Status { SUCCESS }

    MmMapViewOfSection(section: u64, process: u64, base: *mut u64, _zero: u64, _commit: u64, offset: *mut u64,
                       size: *mut u64, _inherit: u32, _kind: u32, protect: u32) -> Status {
        let Some(Object::Section(s)) = super::object(section).map(|i| tables().object(i).clone()) else {
            return INVALID_PARAMETER;
        };
        let Some(p) = super::ps::process(process) else { return INVALID_PARAMETER };
        let (want, off) = unsafe { (base.read(), read_or(offset, 0) & !(GRAIN - 1)) };
        let n = match read_or(size, 0) { 0 => s.size - off, n => align_up(n, PAGE) };
        let s: Arc<_> = s;
        if let Err(e) = section::to_write(&s, protect) {
            return e;
        }
        match p.run(move || section::map_view(&s, want, off, n, protect)).and_then(|r| r) {
            Ok(at) => {
                note!("view for process {}: {at:#x}+{n:#x}", p.pid);
                unsafe { base.put(at); size.put(n) };
                SUCCESS
            }
            Err(e) => e,
        }
    }
    MmUnmapViewOfSection(process: u64, base: u64) -> Status {
        let Some(p) = super::ps::process(process) else { return INVALID_PARAMETER };
        p.run(move || {
            let mut vm = kernel::vm();
            let r = vm.region(base).map(|r| r.0).ok_or(NOT_MAPPED_VIEW)?;
            vm.release(r, 0)
        }).and_then(|r| r).map_or_else(|e| e, |_| SUCCESS)
    }
    MmCopyVirtualMemory(from: u64, at: u64, to: u64, out: u64, size: u64, mode: u8, done: *mut u64) -> Status {
        use crate::nt::memory::{PARTIAL_COPY, transfer};
        // For a program only between what belongs to programs.
        let beyond = |p: u64| p.checked_add(size).is_none_or(|e| e > crate::vm::guest_end());
        if mode != 0 && (beyond(at) || beyond(out)) {
            return ACCESS_VIOLATION;
        }
        let (Some(from), Some(to)) = (super::ps::process(from), super::ps::process(to)) else { return INVALID_PARAMETER };
        // One of them is the caller.
        let n = match (from.is_me(), to.is_me()) {
            (_, true) => transfer(&from, at, out, size, false),
            (true, _) => transfer(&to, out, at, size, true),
            _ => return NOT_SUPPORTED,
        };
        unsafe { done.put(n) };
        if n == size { SUCCESS } else { PARTIAL_COPY }
    }
    MmSecureVirtualMemory(addr: u64, _size: u64, _mode: u32) -> u64 { addr | 1 }
    MmUnsecureVirtualMemory(_h: u64) {}
    MmPageEntireDriver(at: u64) -> u64 { image::at(at).map_or(0, |d| d.base) }
    // Drivers stay in memory as a whole. The handle only has to be one.
    MmLockPagableDataSection(at: u64) -> u64 { image::at(at).map_or(0, |d| d.base) }
    MmUnlockPagableImageSection(_handle: u64) {}
    MmIsVerifierEnabled(flags: *mut u32) -> Status { unsafe { flags.put(0) }; NOT_SUPPORTED }
    MmPrefetchVirtualAddresses() -> Status { SUCCESS }
    MmIsDriverVerifyingByAddress(_at: u64) -> u32 { 0 }

    MmLoadSystemImage(name: u64, _prefix: u64, _base_name: u64, _flags: u32, handle: *mut u64, base: *mut u64) -> Status {
        let name = crate::nt::ustr(name);
        let Some(d) = image::find(&name) else {
            gap!("driver {name} is not there");
            return OBJECT_NAME_NOT_FOUND;
        };
        note!("driver {name} at {:#x}", d.base);
        unsafe { handle.put(d.base); base.put(d.base) };
        SUCCESS
    }
    MmUnloadSystemImage(_h: u64) -> Status { SUCCESS }
    MmGetSystemRoutineAddress(name: u64) -> u64 {
        let name = crate::nt::ustr(name);
        note!("looking for {name}");
        image::export("ntoskrnl.exe", &name).unwrap_or(0)
    }
    MmGetSystemRoutineAddressEx(name: u64, _module: u64) -> u64 { MmGetSystemRoutineAddress(name) }
    RtlFindExportedRoutineByName(base: u64, name: *const std::ffi::c_char) -> u64 {
        let name = unsafe { std::ffi::CStr::from_ptr(name) }.to_string_lossy();
        let found = image::at(base).and_then(|d| image::export(&d.name, &name));
        if found.is_none() { note!("no export {name}"); }
        found.unwrap_or(0)
    }
}

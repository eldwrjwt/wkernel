//! What drivers of devices ask for: properties, descriptions of memory for transfers, locks
//! against removal, power.
use super::{Out as _, ex, exports, image, ke, mm, obj};
use crate::{
    ob::{self, Object, tables},
    status::*,
    vm::{self, PAGE},
};
use std::sync::atomic::{AtomicI32, Ordering::*};

fn get<T: Copy>(p: u64, at: u64) -> T {
    unsafe { vm::read(p + at) }
}
fn set<T>(p: u64, at: u64, v: T) {
    unsafe { vm::write(p + at, v) }
}

/// Fields of MDL.
mod mdl {
    pub const NEXT: u64 = 0;
    pub const SIZE: u64 = 8;
    pub const FLAGS: u64 = 0xA;
    pub const MAPPED: u64 = 0x18;
    pub const START: u64 = 0x20;
    pub const COUNT: u64 = 0x28;
    pub const OFFSET: u64 = 0x2C;
    pub const LENGTH: u64 = 0x30;
    /// Has an address for the kernel; its pages are locked.
    pub const READY: u16 = 3;
    pub const HAS_ADDRESS: u16 = 1;
    /// Locked to be written to.
    pub const WRITE: u16 = 0x80;
    /// `ex` gave the pages.
    pub const OWN: u16 = 0x4000;
}

fn mdl_size(at: u64, len: u64) -> u64 {
    mdl::LENGTH + 8 * ((at & (PAGE - 1)) + len).div_ceil(PAGE)
}
fn init_mdl(m: u64, at: u64, len: u64) {
    set(m, mdl::NEXT, 0u64);
    set(m, mdl::SIZE, mdl_size(at, len) as u16);
    set(m, mdl::FLAGS, 0u16);
    set(m, mdl::START, at & !(PAGE - 1));
    set(m, mdl::COUNT, len as u32);
    set(m, mdl::OFFSET, (at & (PAGE - 1)) as u32);
}
/// What a list describes: address and length.
fn mdl_range(m: u64) -> (u64, u64) {
    (get::<u64>(m, mdl::START) + u64::from(get::<u32>(m, mdl::OFFSET)), get::<u32>(m, mdl::COUNT).into())
}
/// The kernel sees the memory of the process where the process does.
fn ready(m: u64) -> u64 {
    let at = get::<u64>(m, mdl::START) + u64::from(get::<u32>(m, mdl::OFFSET));
    set(m, mdl::MAPPED, at);
    set(m, mdl::FLAGS, get::<u16>(m, mdl::FLAGS) | mdl::READY);
    at
}
/// Locks what a list describes. What a driver writes to although the process may not gets no
/// address from this: the driver has to ask for one of the kernel's.
pub fn lock(m: u64, user: bool, write: bool) {
    let at = ready(m);
    if !write {
        return;
    }
    let (at, len) = (at, get::<u32>(m, mdl::COUNT).into());
    let mut flags = get::<u16>(m, mdl::FLAGS) | mdl::WRITE;
    if at < vm::guest_end() && !crate::kernel::vm().may_write(at, len) {
        if user {
            crate::guard::refused(ACCESS_VIOLATION, 1, at);
        }
        flags &= !mdl::HAS_ADDRESS;
    }
    set(m, mdl::FLAGS, flags);
}
/// Where the kernel may write what the list describes. Code of drivers and what the process may
/// not write to can only be written in another place.
fn mapped(m: u64) -> u64 {
    let (at, len) = mdl_range(m);
    let flags = get::<u16>(m, mdl::FLAGS);
    let to = if image::at(at).is_some_and(|d| d.is_code((at - d.base) as u32)) {
        mm::alias(at, len)
    } else if flags & (mdl::WRITE | mdl::HAS_ADDRESS) == mdl::WRITE && at < vm::guest_end() {
        crate::kernel::vm().view(at, len)
    } else {
        return ready(m);
    };
    let to = to.unwrap_or(0);
    ready(m);
    set(m, mdl::MAPPED, to);
    if to == 0 {
        set(m, mdl::FLAGS, flags);
    }
    to
}
/// Takes back an address that `mapped` made.
fn unmap(m: u64) {
    let ((at, len), flags) = (mdl_range(m), get::<u16>(m, mdl::FLAGS));
    let to: u64 = get(m, mdl::MAPPED);
    if flags & mdl::HAS_ADDRESS == 0 || to == at || to == 0 {
        return;
    }
    if at < vm::guest_end() {
        // It may have been code. The guest's own address may be gone by now.
        crate::arch::flush_code(to, len);
    }
    vm::drop_view(to, len);
    if at < vm::guest_end() {
        set(m, mdl::FLAGS, flags & !mdl::HAS_ADDRESS);
    } else {
        ready(m);
    }
}
fn pages(len: u64) -> u64 {
    let n = vm::align_up(len, PAGE);
    let at = ex::zeroed(n);
    let m = ex::zeroed(mdl_size(at, n));
    init_mdl(m, at, n);
    ready(m);
    set(m, mdl::FLAGS, get::<u16>(m, mdl::FLAGS) | mdl::OWN);
    m
}

/// Makes or opens an event by name; its address and a handle to it.
fn named_event(name: u64, manual: bool, handle: *mut u64) -> u64 {
    let name = if name == 0 { None } else { Some(crate::nt::ustr(name)).filter(|n| !n.is_empty()) };
    let Ok((h, _)) = ob::create_as(Object::Event { manual, signaled: true }, name, 0x1F_0003, ob::KERNEL) else { return 0 };
    unsafe { handle.put(h) };
    let mut t = tables();
    t.find(h, 0).map_or(0, |id| t.body(id))
}

/// The count in an IO_REMOVE_LOCK, whose event follows it.
fn users<'a>(lock: u64) -> &'a AtomicI32 {
    unsafe { &*vm::part::<AtomicI32>(lock + 4) }
}
fn leave(lock: u64) {
    if users(lock).fetch_sub(1, AcqRel) == 1 {
        ke::KeSetEvent(lock + 8, 0, 0);
    }
}

exports! { TABLE:
    IoCreateNotificationEvent(name: u64, handle: *mut u64) -> u64 { named_event(name, true, handle) }
    IoCreateSynchronizationEvent(name: u64, handle: *mut u64) -> u64 { named_event(name, false, handle) }

    IoAllocateMdl(at: u64, len: u32, secondary: u8, _quota: u8, irp: u64) -> u64 {
        let m = ex::zeroed(mdl_size(at, len.into()));
        init_mdl(m, at, len.into());
        if irp != 0 {
            let first: u64 = get(irp, 8);
            if secondary != 0 && first != 0 {
                let mut last = first;
                while get::<u64>(last, mdl::NEXT) != 0 { last = get(last, mdl::NEXT) }
                set(last, mdl::NEXT, m);
            } else {
                set(irp, 8, m);
            }
        }
        m
    }
    IoFreeMdl(m: u64) { ex::free(m) }
    MmSizeOfMdl(at: u64, len: u64) -> u64 { mdl_size(at, len) }
    MmCreateMdl(m: u64, at: u64, len: u64) -> u64 {
        let m = if m == 0 { ex::zeroed(mdl_size(at, len)) } else { m };
        init_mdl(m, at, len);
        m
    }
    // IoReadAccess is 0; the others write.
    MmProbeAndLockPages(m: u64, mode: u8, what: u32) { lock(m, mode != 0, what != 0) }
    MmUnlockPages(m: u64) {
        unmap(m);
        set(m, mdl::FLAGS, get::<u16>(m, mdl::FLAGS) & !(mdl::READY | mdl::WRITE));
    }
    MmMapLockedPagesSpecifyCache(m: u64, _mode: u8, _cache: u32, _want: u64, _check: u32, _priority: u32) -> u64 { mapped(m) }
    MmMapLockedPages(m: u64, _mode: u8) -> u64 { mapped(m) }
    MmUnmapLockedPages(_at: u64, m: u64) { unmap(m) }
    MmChangeImageProtection(m: u64, _table: u64, size: u64, what: u32) -> Status {
        let (at, len) = (get::<u64>(m, mdl::START), u64::from(get::<u32>(m, mdl::COUNT)));
        if !matches!(what, 1 | 2) || size >> 32 != 0 || get::<u32>(m, mdl::OFFSET) != 0 || len % PAGE != 0 {
            return INVALID_PARAMETER;
        }
        // Windows checks the pages against the table if a hypervisor guards the code.
        if what == 1 && size != 0 {
            gap!("the code at {} is not checked before it may run", crate::boot::symbol(at));
        }
        mm::protect_code(at, len, what == 1)
    }
    MmBuildMdlForNonPagedPool(m: u64) { ready(m); }
    MmAllocatePagesForMdl(_low: u64, _high: u64, _skip: u64, len: u64) -> u64 { pages(len) }
    MmAllocatePagesForMdlEx(_low: u64, _high: u64, _skip: u64, len: u64, _cache: u32, _flags: u32) -> u64 { pages(len) }
    MmFreePagesFromMdl(m: u64) {
        if get::<u16>(m, mdl::FLAGS) & mdl::OWN != 0 { ex::free(get(m, mdl::START)) }
    }
    MmAllocateContiguousMemory(len: u64, _high: u64) -> u64 { ex::zeroed(vm::align_up(len, PAGE)) }
    MmAllocateContiguousMemorySpecifyCache(len: u64, _low: u64, _high: u64, _boundary: u64, _cache: u32) -> u64 {
        ex::zeroed(vm::align_up(len, PAGE))
    }
    MmAllocateContiguousNodeMemory(len: u64, _low: u64, _high: u64, _boundary: u64, _protect: u32, _node: u32) -> u64 {
        ex::zeroed(vm::align_up(len, PAGE))
    }
    // Pairs of start and length, up to one of zeros.
    MmGetPhysicalMemoryRangesEx(_partition: u64, _flags: u32) -> u64 {
        let list = ex::zeroed(0x20);
        unsafe { vm::write(list, [0x1000, crate::nt::sysinfo::memory_pages() * PAGE]) };
        list
    }
    MmGetPhysicalMemoryRanges() -> u64 { MmGetPhysicalMemoryRangesEx(0, 0) }
    MmFreeContiguousMemory(at: u64) { ex::free(at) }
    MmFreeContiguousMemorySpecifyCache(at: u64, _len: u64, _cache: u32) { ex::free(at) }

    IoInitializeRemoveLockEx(lock: u64, _tag: u32, _minutes: u32, _high: u32, _size: u32) {
        set(lock, 0, 0u32);
        users(lock).store(1, Release);
        ke::KeInitializeEvent(lock + 8, 1, 0);
    }
    IoAcquireRemoveLockEx(lock: u64, _tag: u64, _file: u64, _line: u32, _size: u32) -> Status {
        users(lock).fetch_add(1, AcqRel);
        if get::<u8>(lock, 0) != 0 { leave(lock); return 0xC000_0056 }
        SUCCESS
    }
    IoReleaseRemoveLockEx(lock: u64, _tag: u64, _size: u32) { leave(lock) }
    IoReleaseRemoveLockAndWaitEx(lock: u64, _tag: u64, _size: u32) {
        set(lock, 0, 1u8);
        leave(lock);
        if users(lock).fetch_sub(1, AcqRel) > 1 { ke::KeWaitForSingleObject(lock + 8, 0, 0, 0, std::ptr::null()); }
    }

    // Devices have no properties yet.
    IoGetDevicePropertyData(_d: u64, _key: u64, _language: u32, _flags: u32, _len: u32, _buf: u64, used: *mut u32, _kind: u64) -> Status {
        unsafe { used.put(0) };
        OBJECT_NAME_NOT_FOUND
    }
    IoGetDeviceInterfacePropertyData(_link: u64, _key: u64, _language: u32, _flags: u32, _len: u32, _buf: u64, used: *mut u32, _kind: u64) -> Status {
        unsafe { used.put(0) };
        OBJECT_NAME_NOT_FOUND
    }
    IoSetDevicePropertyData() -> Status { SUCCESS }
    IoSetDeviceInterfacePropertyData() -> Status { SUCCESS }
    IoGetDeviceAttachmentBaseRef(d: u64) -> u64 { obj::ObfReferenceObject(d); d }
    IoGetLowerDeviceObject(_d: u64) -> u64 { 0 }
    IoWMIHandleToInstanceName() -> Status { NOT_FOUND }
    IoWMIQuerySingleInstance() -> Status { NOT_FOUND }
    IoWMIQueryAllData() -> Status { NOT_FOUND }
    IoQueryDeviceDescription() -> Status { NOT_FOUND }
    IoIsWdmVersionAvailable(_major: u8, _minor: u8) -> u8 { 1 }
    IoQueueThreadIrp(_p: u64) {}
    IoSetThreadHardErrorMode(_on: u8) -> u8 { 1 }

    // Everything always has power.
    PoSetPowerState(_d: u64, _kind: u32, _state: u32) -> u32 { 1 }
    PoCallDriver(d: u64, p: u64) -> Status { super::io::IofCallDriver(d, p) }
    PoStartNextPowerIrp(_p: u64) {}
    PoNotifyVSyncChange(_on: u8) {}
    PoDisableSleepStates() -> Status { SUCCESS }
    PoReenableSleepStates() -> Status { SUCCESS }

    TtmNotifyDeviceArrival() -> Status { SUCCESS }
    TtmNotifyDeviceDeparture() -> Status { SUCCESS }
    TtmNotifyDeviceInput() -> Status { SUCCESS }
    PcwRegister(out: *mut u64, _info: u64) -> Status { unsafe { out.put(1) }; SUCCESS }
    PcwUnregister(_r: u64) {}
    PcwCreateInstance(out: *mut u64) -> Status { unsafe { out.put(1) }; SUCCESS }
    PcwCloseInstance(_i: u64) {}
}

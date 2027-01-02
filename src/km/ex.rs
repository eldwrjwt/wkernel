//! Pool, look-aside lists and the locks of the executive. The locks are words in memory of
//! the drivers; all processes see them, and who has to wait sleeps on them in the host.
use super::{Out as _, exports, image, ke, state};
use crate::{
    arch,
    lock::{Bell, RawLock, futex_wait, futex_wake},
    status::*,
    vm,
};
use std::{
    alloc::{Layout, alloc, alloc_zeroed, dealloc},
    collections::HashMap,
    sync::atomic::{AtomicI32, AtomicU16, AtomicU32, AtomicU64, Ordering::*},
    time::{Duration, Instant},
};

/// Sizes of the blocks that begin a page; smaller ones have theirs in front.
pub type Pool = crate::lock::Mutex<HashMap<u64, u64>>;

const HEADER: u64 = 16;

/// A small block with its header. What follows that never begins a page, or it would pass for a
/// large block: the heap aligns to 32 by itself from 64 bytes on.
fn small(size: u64) -> Layout {
    let align = if size + HEADER <= 48 { 32 } else { 16 };
    unsafe { Layout::from_size_align_unchecked((size + HEADER) as usize, align) }
}

pub fn allocate(size: u64, zero: bool) -> u64 {
    unsafe {
        let get = |l| if zero { alloc_zeroed(l) } else { alloc(l) } as u64;
        if size >= vm::PAGE {
            let l = Layout::from_size_align_unchecked(size as usize, vm::PAGE as usize);
            let p = get(l);
            if p != 0 {
                state().pool.lock().insert(p, size);
            }
            return p;
        }
        let p = get(small(size));
        if p == 0 {
            return 0;
        }
        vm::write(p, size);
        p + HEADER
    }
}
pub fn zeroed(size: u64) -> u64 {
    allocate(size, true)
}
pub fn size_of_block(p: u64) -> u64 {
    if p & (vm::PAGE - 1) == 0 { state().pool.lock().get(&p).copied().unwrap_or(0) } else { unsafe { vm::read(p - HEADER) } }
}
pub fn free(p: u64) {
    if p == 0 {
        return;
    }
    unsafe {
        if p & (vm::PAGE - 1) == 0 {
            let Some(size) = state().pool.lock().remove(&p) else {
                gap!("a driver frees {p:#x}, which is not allocated");
                return;
            };
            super::ke::forget(p, size);
            dealloc(p as *mut u8, Layout::from_size_align_unchecked(size as usize, vm::PAGE as usize));
        } else {
            let size: u64 = vm::read(p - HEADER);
            super::ke::forget(p, size);
            dealloc((p - HEADER) as *mut u8, small(size));
        }
    }
}

const WRITE: u64 = 0;
const READ: u64 = 1;
const FAST: u64 = 2;
const RESOURCE: u64 = 3;
/// The locks of drivers that a thread has: address, and in the lowest bits the kind. Only the
/// thread itself changes it, and when it is gone whoever cleans up.
#[derive(Default)]
pub struct Held {
    count: AtomicU32,
    at: [AtomicU64; 24],
    /// The resource in whose queue of writers the thread is.
    queued: AtomicU64,
}
impl Held {
    fn add(&self, lock: u64) {
        let n = self.count.load(Relaxed);
        if let Some(a) = self.at.get(n as usize) {
            a.store(lock, Relaxed);
            self.count.store(n + 1, Release);
        }
    }
    fn remove(&self, lock: u64) {
        let n = (self.count.load(Relaxed) as usize).min(self.at.len());
        // Mostly the last one. If another thread has taken it, it is not here.
        let Some(i) = self.at[..n].iter().rposition(|a| a.load(Relaxed) == lock) else { return };
        for k in i + 1..n {
            self.at[k - 1].store(self.at[k].load(Relaxed), Relaxed);
        }
        self.count.store(n as u32 - 1, Release);
    }
    /// Lets go of all of them for a thread, `owner` to drivers, that will not do it. What they
    /// protect may be half changed; but others would wait for ever.
    pub fn release(&self, tid: u32, owner: u64) {
        let p = self.queued.swap(0, AcqRel);
        if p != 0 {
            Resource::at(p).leave_queue();
            say!("wkernel: thread {tid:x} ends in the queue for a resource of a driver's at {p:#x}");
        }
        let n = (self.count.swap(0, AcqRel) as usize).min(self.at.len());
        for a in self.at[..n].iter().rev() {
            let (p, kind) = match a.swap(0, AcqRel) {
                0 => continue,
                a => (a & !3, a & 3),
            };
            let what = match kind {
                WRITE => "a lock for writing",
                READ => "a lock for reading",
                FAST => "a mutex",
                _ => "a resource",
            };
            let done = match kind {
                WRITE | READ => Rw::at(p).unlock_if(kind == WRITE),
                FAST => {
                    let its = owner == unsafe { vm::read::<u64>(p + 8) };
                    if its {
                        unlock_fast(p);
                    }
                    its
                }
                _ => Resource::at(p).release(owner),
            };
            let r = if done { "is let go" } else { "is not its any more" };
            say!("wkernel: thread {tid:x} ends with {what} of a driver's at {p:#x}, which {r}");
        }
    }
}
fn note_lock(p: u64, kind: u64) {
    if let Some(t) = crate::kernel::any_thread() {
        t.held.add(p | kind);
    }
}
fn note_unlock(p: u64, kind: u64) {
    if let Some(t) = crate::kernel::any_thread() {
        t.held.remove(p | kind);
    }
}
fn lock_rw(p: u64, write: bool) {
    Rw::at(p).lock(write);
    note_lock(p, if write { WRITE } else { READ });
}
fn try_rw(p: u64, write: bool) -> u8 {
    let r = Rw::at(p).try_lock(write);
    if r {
        note_lock(p, if write { WRITE } else { READ });
    }
    r.into()
}
fn unlock_rw(p: u64, write: bool) {
    note_unlock(p, if write { WRITE } else { READ });
    Rw::at(p).unlock(write);
}
fn acquire(p: u64, want: Want, wait: bool) -> u8 {
    let r = Resource::at(p).acquire(want, wait);
    if r {
        note_lock(p, RESOURCE);
    }
    r.into()
}
fn release(p: u64) {
    note_unlock(p, RESOURCE);
    if !Resource::at(p).release(super::ps::current_thread()) {
        gap!("a driver releases a resource it does not hold");
    }
}

/// A lock for many readers or one writer in a single word.
#[repr(transparent)]
pub struct Rw(AtomicU32);
const WRITER: u32 = 1 << 30;
const WAITED: u32 = 1 << 31;
impl Rw {
    pub fn at(p: u64) -> &'static Rw {
        unsafe { &*vm::part::<Rw>(p) }
    }
    fn try_lock(&self, write: bool) -> bool {
        let mut v = self.0.load(Relaxed);
        loop {
            let busy = if write { v & !WAITED != 0 } else { v & WRITER != 0 };
            if busy {
                return false;
            }
            let to = v + if write { WRITER } else { 1 };
            match self.0.compare_exchange_weak(v, to, Acquire, Relaxed) {
                Ok(_) => return true,
                Err(n) => v = n,
            }
        }
    }
    pub fn lock(&self, write: bool) {
        for _ in 0..100 {
            if self.try_lock(write) {
                return;
            }
            std::hint::spin_loop();
        }
        while !self.try_lock(write) {
            let v = self.0.load(Relaxed);
            if v & !WAITED == 0 || (!write && v & WRITER == 0) {
                continue;
            }
            if v & WAITED != 0 || self.0.compare_exchange(v, v | WAITED, Relaxed, Relaxed).is_ok() {
                futex_wait(&self.0, v | WAITED, None);
            }
        }
    }
    /// Whether somebody has it for writing.
    fn is_written(&self) -> bool {
        self.0.load(Relaxed) & WRITER != 0
    }
    /// Lets go, unless nobody has it that way.
    fn unlock_if(&self, write: bool) -> bool {
        let v = self.0.load(Relaxed) & !WAITED;
        let held = if write { v == WRITER } else { v != 0 && v < WRITER };
        if held {
            self.unlock(write);
        }
        held
    }
    pub fn unlock(&self, write: bool) {
        let v = self.0.fetch_sub(if write { WRITER } else { 1 }, Release) - if write { WRITER } else { 1 };
        if v == WAITED && self.0.fetch_and(!WAITED, Relaxed) & WAITED != 0 {
            futex_wake(&self.0, i32::MAX);
        }
    }
}

/// An ERESOURCE: exclusive for one thread, which may take it again, or shared by several.
#[repr(C)]
struct Resource {
    lock: RawLock,
    bell: Bell,
    owner: AtomicU64,
    depth: u32,
    /// Writers in the queue, whom new readers let go first.
    writers: u32,
    /// How many threads have it. Drivers read this themselves, here: EngIsSemaphoreOwned does.
    active: AtomicU16,
    /// Those who sleep.
    waiters: AtomicU32,
    readers: *mut Vec<(u64, u32)>,
}
const _: () = assert!(std::mem::offset_of!(Resource, active) == 0x18 && size_of::<Resource>() <= 0x68);
#[derive(Clone, Copy, PartialEq)]
enum Want {
    Write,
    Read,
    /// Even if writers wait.
    ReadNow,
}
impl Resource {
    #[allow(clippy::mut_from_ref)]
    fn at(p: u64) -> &'static mut Resource {
        if p == 0 {
            gap!("a driver uses a resource that is not there");
            super::callers(&p as *const u64 as u64);
        }
        unsafe { &mut *vm::part::<Resource>(p) }
    }
    fn readers(&mut self) -> &mut Vec<(u64, u32)> {
        if self.readers.is_null() {
            self.readers = Box::into_raw(Box::default());
        }
        unsafe { &mut *self.readers }
    }
    /// To be called with the lock, after a change of who has it.
    fn count(&mut self) {
        let n = if self.owner.load(Relaxed) != 0 { 1 } else { self.readers().len() };
        self.active.store(n as u16, Relaxed);
    }
    fn acquire(&mut self, want: Want, wait: bool) -> bool {
        let me = super::ps::current_thread();
        // A thread that ends here must not stay in the queue: no reader would get in any more.
        let note = |p| {
            if let Some(t) = crate::kernel::any_thread() {
                t.held.queued.store(p, Release);
            }
        };
        let mut queued = false;
        loop {
            self.lock.lock();
            let count = self.bell.count();
            let owner = self.owner.load(Relaxed);
            let done = if owner == me {
                self.depth += 1;
                true
            } else if owner != 0 {
                false
            } else if want == Want::Write {
                let free = self.readers().is_empty();
                if free {
                    self.owner.store(me, Relaxed);
                    self.depth = 1;
                }
                free
            } else {
                let held = self.readers().iter_mut().find(|r| r.0 == me);
                if let Some(r) = held {
                    r.1 += 1;
                    true
                } else if want == Want::Read && self.writers > 0 {
                    false
                } else {
                    self.readers().push((me, 1));
                    true
                }
            };
            if done {
                self.count();
            }
            if want == Want::Write {
                if done && queued {
                    note(0);
                    self.writers -= 1;
                } else if !done && !queued && wait {
                    self.writers += 1;
                    note(self as *const Self as u64);
                    queued = true;
                }
            }
            if !done && wait {
                self.waiters.fetch_add(1, Relaxed);
            }
            self.lock.unlock();
            if done || !wait {
                return done;
            }
            self.bell.sleep(count, Some(Instant::now() + Duration::from_secs(10)));
            self.waiters.fetch_sub(1, Relaxed);
        }
    }
    /// For a writer that will not come back for it.
    fn leave_queue(&mut self) {
        self.lock.lock();
        self.writers = self.writers.saturating_sub(1);
        self.lock.unlock();
        self.bell.ring();
    }
    /// False if `me` does not have it.
    fn release(&mut self, me: u64) -> bool {
        let mut had = true;
        self.lock.lock();
        if self.owner.load(Relaxed) == me {
            self.depth -= 1;
            if self.depth == 0 {
                self.owner.store(0, Relaxed);
            }
        } else if let Some(i) = self.readers().iter().position(|r| r.0 == me) {
            let r = self.readers();
            r[i].1 -= 1;
            if r[i].1 == 0 {
                r.swap_remove(i);
            }
        } else {
            had = false;
        }
        self.count();
        let ring = self.waiters.load(Relaxed) != 0;
        self.lock.unlock();
        if ring {
            self.bell.ring();
        }
        had
    }
    fn held(&mut self, exclusive: bool) -> u32 {
        let me = super::ps::current_thread();
        if self.owner.load(Relaxed) == me {
            return self.depth;
        }
        if exclusive {
            return 0;
        }
        self.lock.lock();
        let n = self.readers().iter().find(|r| r.0 == me).map_or(0, |r| r.1);
        self.lock.unlock();
        n
    }
    fn delete(&mut self) {
        if !self.readers.is_null() {
            drop(unsafe { Box::from_raw(self.readers) });
            self.readers = std::ptr::null_mut();
        }
    }
}
fn clear(p: u64, n: usize) {
    unsafe { vm::fill(p, n) }
}

/// FAST_MUTEX: the count is 1 when it is free, below 0 when somebody waits.
fn lock_fast(p: u64) {
    let c = unsafe { &*vm::part::<AtomicI32>(p) };
    if c.compare_exchange(1, 0, Acquire, Relaxed).is_err() {
        while c.swap(-1, Acquire) != 1 {
            futex_wait(unsafe { &*vm::part::<AtomicU32>(p) }, -1i32 as u32, None);
        }
    }
    unsafe { vm::write(p + 8, super::ps::current_thread()) };
    note_lock(p, FAST);
}
fn unlock_fast(p: u64) {
    unsafe { vm::write(p + 8, 0u64) };
    if unsafe { &*vm::part::<AtomicI32>(p) }.swap(1, Release) != 0 {
        futex_wake(unsafe { &*vm::part::<AtomicU32>(p) }, 1);
    }
}

fn release_fast(p: u64) {
    note_unlock(p, FAST);
    unlock_fast(p);
}

/// Fields of GENERAL_LOOKASIDE, whose lists drivers also use without calling us.
fn init_lookaside(p: u64, get: u64, put: u64, size: u64, tag: u32, kind: u32) {
    clear(p, 0x60);
    let or = |f: u64, d: u64| if f == 0 { d } else { f };
    unsafe {
        vm::write(p + 0x10, [4u16, 256]);
        vm::write(p + 0x24, [kind, tag, size as u32]);
        vm::write(p + 0x30, or(get, image::callable(ExAllocatePoolWithTag as *const ())));
        vm::write(p + 0x38, or(put, image::callable(ExFreePool as *const ())));
    }
}
/// The same for LOOKASIDE_LIST_EX, whose functions also get the list.
fn init_lookaside_ex(p: u64, get: u64, put: u64, size: u64, tag: u32) {
    extern "efiapi" fn get_ex(_kind: u32, size: u64, _tag: u32, _list: u64) -> u64 {
        allocate(size, false)
    }
    extern "efiapi" fn put_ex(p: u64, _list: u64) {
        free(p)
    }
    let or = |f: u64, d: *const ()| if f == 0 { image::callable(d) } else { f };
    init_lookaside(p, or(get, get_ex as *const ()), or(put, put_ex as *const ()), size, tag, 0);
}
fn take_lookaside(p: u64, ex: bool) -> u64 {
    unsafe {
        let ([kind, tag, size], f) = (vm::read::<[u32; 3]>(p + 0x24), vm::read::<u64>(p + 0x30));
        arch::call(f, [kind.into(), size.into(), tag.into(), if ex { p } else { 0 }])
    }
}
fn give_lookaside(p: u64, block: u64, ex: bool) {
    unsafe { arch::call(vm::read(p + 0x38), [block, if ex { p } else { 0 }]) };
}

const RUNDOWN: u64 = 1;

exports! { TABLE:
    ExAllocatePool2(flags: u64, size: u64, _tag: u32) -> u64 {
        // POOL_FLAG_UNINITIALIZED
        allocate(size, flags & 2 == 0)
    }
    ExAllocatePool3(flags: u64, size: u64, _tag: u32, _more: u64, _n: u32) -> u64 { allocate(size, flags & 2 == 0) }
    ExAllocatePoolWithTag(_kind: u32, size: u64, _tag: u32) -> u64 { allocate(size, false) }
    ExAllocatePool(_kind: u32, size: u64) -> u64 { allocate(size, false) }
    ExAllocatePoolWithQuotaTag(_kind: u32, size: u64, _tag: u32) -> u64 { allocate(size, false) }
    ExFreePool(p: u64) { free(p) }
    ExFreePool2(p: u64, _tag: u32, _more: u64, _n: u32) { free(p) }
    ExFreePoolWithTag(p: u64, _tag: u32) { free(p) }
    ExQueryPoolBlockSize(p: u64, quota: *mut u8) -> u64 {
        if !quota.is_null() { unsafe { quota.put(0) } }
        size_of_block(p)
    }

    ExInitializePagedLookasideList(p: u64, get: u64, put: u64, _flags: u32, size: u64, tag: u32, _depth: u16) {
        init_lookaside(p, get, put, size, tag, 1)
    }
    ExInitializeNPagedLookasideList(p: u64, get: u64, put: u64, _flags: u32, size: u64, tag: u32, _depth: u16) {
        init_lookaside(p, get, put, size, tag, 0)
    }
    ExInitializeLookasideListEx(p: u64, get: u64, put: u64, _kind: u32, _flags: u32, size: u64, tag: u32, _depth: u16) -> Status {
        init_lookaside_ex(p, get, put, size, tag);
        SUCCESS
    }
    ExDeletePagedLookasideList(p: u64) { empty(p, false) }
    ExDeleteNPagedLookasideList(p: u64) { empty(p, false) }
    ExDeleteLookasideListEx(p: u64) { empty(p, true) }
    ExAllocateFromPagedLookasideList(p: u64) -> u64 { take_lookaside(p, false) }
    ExAllocateFromNPagedLookasideList(p: u64) -> u64 { take_lookaside(p, false) }
    ExAllocateFromLookasideListEx(p: u64) -> u64 { take_lookaside(p, true) }
    ExFreeToPagedLookasideList(p: u64, block: u64) { give_lookaside(p, block, false) }
    ExFreeToNPagedLookasideList(p: u64, block: u64) { give_lookaside(p, block, false) }
    ExFreeToLookasideListEx(p: u64, block: u64) { give_lookaside(p, block, true) }

    ExAcquirePushLockExclusiveEx(p: u64, _flags: u32) { lock_rw(p, true) }
    ExAcquirePushLockSharedEx(p: u64, _flags: u32) { lock_rw(p, false) }
    ExTryAcquirePushLockExclusiveEx(p: u64, _flags: u32) -> u8 { try_rw(p, true) }
    ExTryAcquirePushLockSharedEx(p: u64, _flags: u32) -> u8 { try_rw(p, false) }
    ExReleasePushLockExclusiveEx(p: u64, _flags: u32) { unlock_rw(p, true) }
    ExReleasePushLockSharedEx(p: u64, _flags: u32) { unlock_rw(p, false) }
    ExAcquireSpinLockExclusive(p: u64) -> u8 { lock_rw(p, true); 0 }
    ExAcquireSpinLockShared(p: u64) -> u8 { lock_rw(p, false); 0 }
    ExReleaseSpinLockExclusive(p: u64, _irql: u8) { unlock_rw(p, true) }
    ExReleaseSpinLockShared(p: u64, _irql: u8) { unlock_rw(p, false) }
    ExAcquireSpinLockExclusiveAtDpcLevel(p: u64) { lock_rw(p, true) }
    ExAcquireSpinLockSharedAtDpcLevel(p: u64) { lock_rw(p, false) }
    ExReleaseSpinLockExclusiveFromDpcLevel(p: u64) { unlock_rw(p, true) }
    ExReleaseSpinLockSharedFromDpcLevel(p: u64) { unlock_rw(p, false) }
    ExInitializePushLock(p: u64) { clear(p, 8) }
    ExReleasePushLockEx(p: u64, _flags: u32) { unlock_rw(p, Rw::at(p).is_written()) }
    // Nothing in the kernel takes functions of drivers this way.
    ExRegisterExtension(_out: u64, _version: u32, _registration: u64) -> Status { NOT_FOUND }
    ExUnregisterExtension(_e: u64) {}
    // There is no secure kernel to share random numbers with.
    VslExchangeEntropy() -> Status { NOT_SUPPORTED }
    // The same locks by the names of the manager of file system filters.
    FltInitializePushLock(p: u64) { clear(p, 8) }
    FltDeletePushLock(_p: u64) {}
    FltAcquirePushLockExclusiveEx(p: u64, _flags: u32) { lock_rw(p, true) }
    FltAcquirePushLockSharedEx(p: u64, _flags: u32) { lock_rw(p, false) }
    FltReleasePushLockEx(p: u64, _flags: u32) { unlock_rw(p, Rw::at(p).is_written()) }
    // A KLOCK_QUEUE_HANDLE has the lock at 8.
    KeAcquireInStackQueuedSpinLock(p: u64, handle: u64) { lock_rw(p, true); unsafe { vm::write(handle + 8, p) } }
    KeAcquireInStackQueuedSpinLockAtDpcLevel(p: u64, handle: u64) { lock_rw(p, true); unsafe { vm::write(handle + 8, p) } }
    KeReleaseInStackQueuedSpinLock(handle: u64) { unlock_rw(unsafe { vm::read(handle + 8) }, true) }
    KeReleaseInStackQueuedSpinLockFromDpcLevel(handle: u64) { unlock_rw(unsafe { vm::read(handle + 8) }, true) }
    KeLowerIrql(_to: u8) {}
    // What drivers for ARM64 call for it.
    KfLowerIrql(_to: u8) {}
    KfRaiseIrql(_to: u8) -> u8 { 0 }
    ExInterlockedInsertHeadList(list: u64, entry: u64, lock: u64) -> u64 {
        lock_rw(lock, true);
        let first: u64 = unsafe { vm::read(list) };
        unsafe {
            vm::write(entry, [first, list]);
            vm::write(first + 8, entry);
            vm::write(list, entry);
        }
        unlock_rw(lock, true);
        if first == list { 0 } else { first }
    }
    ExInterlockedInsertTailList(list: u64, entry: u64, lock: u64) -> u64 {
        lock_rw(lock, true);
        let last: u64 = unsafe { vm::read(list + 8) };
        unsafe {
            vm::write(entry, [list, last]);
            vm::write(last, entry);
            vm::write(list + 8, entry);
        }
        unlock_rw(lock, true);
        if last == list { 0 } else { last }
    }
    ExInterlockedRemoveHeadList(list: u64, lock: u64) -> u64 {
        lock_rw(lock, true);
        let first: u64 = unsafe { vm::read(list) };
        if first != list {
            unsafe {
                let next: u64 = vm::read(first);
                vm::write(list, next);
                vm::write(next + 8, list);
            }
        }
        unlock_rw(lock, true);
        if first == list { 0 } else { first }
    }
    ExQueryDepthSList(p: u64) -> u16 { unsafe { vm::read(p) } }

    // RTL_RUN_ONCE: 1 while someone is at it, 2 and the context when it is done. With
    // RTL_RUN_ONCE_ASYNC several may try, and the first to finish counts.
    RtlRunOnceBeginInitialize(p: u64, flags: u32, context: *mut u64) -> Status {
        let state = unsafe { &*vm::part::<AtomicU64>(p) };
        loop {
            let v = state.load(Acquire);
            if v & 3 == 2 {
                if !context.is_null() { unsafe { context.put(v & !3) } }
                return SUCCESS;
            }
            // RTL_RUN_ONCE_CHECK_ONLY
            if flags & 1 != 0 { return UNSUCCESSFUL }
            let new = if flags & 2 != 0 { 3 } else { 1 };
            if v == 0 && state.compare_exchange(0, new, AcqRel, Acquire).is_ok() || v == 3 && new == 3 { return PENDING }
            std::thread::yield_now();
        }
    }
    RtlRunOnceComplete(p: u64, flags: u32, context: u64) -> Status {
        let state = unsafe { &*vm::part::<AtomicU64>(p) };
        // RTL_RUN_ONCE_INIT_FAILED
        let new = if flags & 4 != 0 { 0 } else { context | 2 };
        let old = if flags & 2 != 0 { 3 } else { 1 };
        if state.compare_exchange(old, new, AcqRel, Acquire).is_ok() { SUCCESS } else { UNSUCCESSFUL }
    }
    RtlRunOnceExecuteOnce(p: u64, f: u64, a: u64, context: *mut u64) -> Status {
        match RtlRunOnceBeginInitialize(p, 0, context) {
            PENDING => {
                let mut c = 0u64;
                let done = unsafe { arch::call(f, [p, a, &raw mut c as u64]) } as u32 != 0;
                RtlRunOnceComplete(p, if done { 0 } else { 4 }, c);
                if done && !context.is_null() { unsafe { context.put(c) } }
                if done { SUCCESS } else { UNSUCCESSFUL }
            }
            s => s,
        }
    }

    KeInitializeSpinLock(p: u64) { clear(p, 8) }
    KeAcquireSpinLockRaiseToDpc(p: u64) -> u8 { lock_rw(p, true); 0 }
    KeReleaseSpinLock(p: u64, _irql: u8) { unlock_rw(p, true) }
    KeAcquireSpinLockAtDpcLevel(p: u64) { lock_rw(p, true) }
    KeReleaseSpinLockFromDpcLevel(p: u64) { unlock_rw(p, true) }

    ExAcquireFastMutex(p: u64) { ke::KeEnterCriticalRegion(); lock_fast(p) }
    ExAcquireFastMutexUnsafe(p: u64) { lock_fast(p) }
    ExReleaseFastMutex(p: u64) { release_fast(p); ke::KeLeaveCriticalRegion() }
    ExReleaseFastMutexUnsafe(p: u64) { release_fast(p) }
    ExTryToAcquireFastMutex(p: u64) -> u8 {
        let r = unsafe { &*vm::part::<AtomicI32>(p) }.compare_exchange(1, 0, Acquire, Relaxed).is_ok();
        if r {
            ke::KeEnterCriticalRegion();
            unsafe { vm::write(p + 8, super::ps::current_thread()) };
            note_lock(p, FAST);
        }
        r.into()
    }
    ExEnterCriticalRegionAndAcquireFastMutexUnsafe(p: u64) -> u64 {
        ke::KeEnterCriticalRegion();
        lock_fast(p);
        super::ps::PsGetCurrentThreadWin32Thread()
    }
    ExReleaseFastMutexUnsafeAndLeaveCriticalRegion(p: u64) { release_fast(p); ke::KeLeaveCriticalRegion() }
    KeInitializeGuardedMutex(p: u64) { clear(p, 0x38); unsafe { vm::write(p, 1u32) } }
    KeAcquireGuardedMutex(p: u64) { ke::KeEnterGuardedRegion(); lock_fast(p) }
    KeReleaseGuardedMutex(p: u64) { release_fast(p); ke::KeLeaveGuardedRegion() }

    ExInitializeResourceLite(p: u64) -> Status { clear(p, 0x68); SUCCESS }
    ExReinitializeResourceLite(p: u64) -> Status { Resource::at(p).delete(); clear(p, 0x68); SUCCESS }
    ExDeleteResourceLite(p: u64) -> Status { Resource::at(p).delete(); SUCCESS }
    ExAcquireResourceExclusiveLite(p: u64, wait: u8) -> u8 { acquire(p, Want::Write, wait != 0) }
    ExAcquireResourceSharedLite(p: u64, wait: u8) -> u8 { acquire(p, Want::Read, wait != 0) }
    ExAcquireSharedStarveExclusive(p: u64, wait: u8) -> u8 { acquire(p, Want::ReadNow, wait != 0) }
    ExReleaseResourceLite(p: u64) { release(p) }
    ExReleaseResourceAndLeaveCriticalRegion(p: u64) { release(p); ke::KeLeaveCriticalRegion() }
    ExEnterCriticalRegionAndAcquireResourceExclusive(p: u64) -> u64 {
        ke::KeEnterCriticalRegion();
        acquire(p, Want::Write, true);
        super::ps::PsGetCurrentThreadWin32Thread()
    }
    ExEnterCriticalRegionAndAcquireResourceShared(p: u64) -> u64 {
        ke::KeEnterCriticalRegion();
        acquire(p, Want::Read, true);
        super::ps::PsGetCurrentThreadWin32Thread()
    }
    ExEnterPriorityRegionAndAcquireResourceShared(p: u64) -> u64 {
        ke::KeEnterCriticalRegion();
        acquire(p, Want::Read, true);
        super::ps::PsGetCurrentThreadWin32Thread()
    }
    ExIsResourceAcquiredExclusiveLite(p: u64) -> u8 { (Resource::at(p).held(true) != 0).into() }
    ExIsResourceAcquiredSharedLite(p: u64) -> u32 { Resource::at(p).held(false) }

    ExInitializeFastResource(p: u64, _flags: u32) { clear(p, 0x68) }
    ExDeleteFastResource(p: u64) { Resource::at(p).delete() }
    ExInitializeFastOwnerEntry(_p: u64) {}
    ExAcquireFastResourceExclusive(p: u64, _owner: u64, _flags: u32) -> u8 { acquire(p, Want::Write, true) }
    ExAcquireFastResourceShared(p: u64, _owner: u64, _flags: u32) -> u8 { acquire(p, Want::Read, true) }
    ExReleaseFastResource(p: u64, _owner: u64) { release(p) }
    ExIsFastResourceHeld(p: u64) -> u8 { (Resource::at(p).held(false) != 0).into() }
    ExIsFastResourceHeldExclusive(p: u64) -> u8 { (Resource::at(p).held(true) != 0).into() }
    ExIsFastResourceContended(p: u64) -> u8 { (Resource::at(p).waiters.load(Relaxed) != 0).into() }

    // The count of users is above a bit that says that no more are let in.
    ExInitializeRundownProtection(p: u64) { clear(p, 8) }
    ExReInitializeRundownProtection(p: u64) { clear(p, 8) }
    ExRundownCompleted(p: u64) { unsafe { vm::write(p, RUNDOWN) } }
    ExAcquireRundownProtection(p: u64) -> u8 {
        let c = unsafe { &*vm::part::<AtomicU64>(p) };
        c.try_update(AcqRel, Relaxed, |v| if v & RUNDOWN == 0 { v.checked_add(2) } else { None }).is_ok().into()
    }
    ExReleaseRundownProtection(p: u64) {
        let c = unsafe { &*vm::part::<AtomicU64>(p) };
        match c.try_update(AcqRel, Relaxed, |v| v.checked_sub(2)) {
            Ok(v) if v == 2 | RUNDOWN => futex_wake(unsafe { &*vm::part::<AtomicU32>(p) }, i32::MAX),
            Ok(_) => {}
            // Counting below zero would make the next one to come in the last of very many.
            Err(v) => {
                gap!("a driver gives back rundown protection at {p:#x} that it does not have: {v}");
                super::callers(&raw const p as u64);
            }
        }
    }
    ExWaitForRundownProtectionRelease(p: u64) {
        let (c, w) = unsafe { (&*vm::part::<AtomicU64>(p), &*vm::part::<AtomicU32>(p)) };
        c.fetch_or(RUNDOWN, AcqRel);
        loop {
            let v = c.load(Acquire);
            if v == RUNDOWN { break }
            futex_wait(w, v as u32, Some(Duration::from_millis(100)));
        }
    }
}

/// Frees what a look-aside list still holds.
fn empty(p: u64, ex: bool) {
    let pop = super::image::export("ntoskrnl.exe", "ExpInterlockedFlushSList").unwrap();
    let mut at = super::enter(pop, [p, 0, 0, 0]);
    while at != 0 {
        let next: u64 = unsafe { vm::read(at) };
        give_lookaside(p, at, ex);
        at = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_blocks_do_not_begin_a_page() {
        for size in 0..vm::PAGE {
            let l = small(size);
            let all: Vec<u64> = (0..300).map(|_| unsafe { alloc(l) } as u64).collect();
            assert!(all.iter().all(|p| (p + HEADER) % vm::PAGE != 0), "{size}");
            all.iter().for_each(|p| unsafe { dealloc(*p as *mut u8, l) });
        }
    }

    #[test]
    fn rundown_protection_counts_users() {
        let c = AtomicU64::new(0);
        let p = c.as_ptr() as u64;
        assert_eq!((ExAcquireRundownProtection(p), ExAcquireRundownProtection(p)), (1, 1));
        ExReleaseRundownProtection(p);
        ExReleaseRundownProtection(p);
        // Once more than it was taken: that is the driver's fault, and the next one still gets in.
        ExReleaseRundownProtection(p);
        assert_eq!(c.load(Relaxed), 0);
        assert_eq!(ExAcquireRundownProtection(p), 1);
        std::thread::scope(|s| {
            s.spawn(|| ExWaitForRundownProtectionRelease(p));
            while c.load(Acquire) & RUNDOWN == 0 {
                std::thread::yield_now();
            }
            assert_eq!(ExAcquireRundownProtection(p), 0);
            ExReleaseRundownProtection(p);
        });
        assert_eq!(c.load(Relaxed), RUNDOWN);
        ExReInitializeRundownProtection(p);
        assert_eq!(ExAcquireRundownProtection(p), 1);
        ExReleaseRundownProtection(p);
        ExRundownCompleted(p);
        assert_eq!(ExAcquireRundownProtection(p), 0);
    }

    #[test]
    fn who_ends_lets_go_of_locks() {
        let words: [AtomicU64; 4] = Default::default();
        let at = |i: usize| words[i].as_ptr() as u64;
        let held = Held::default();
        for (i, kind) in [WRITE, READ, WRITE, READ].into_iter().enumerate() {
            Rw::at(at(i)).lock(kind == WRITE);
            held.add(at(i) | kind);
        }
        // Somebody else reads too, and has let go of the last one for the thread.
        Rw::at(at(1)).lock(false);
        Rw::at(at(3)).unlock(false);
        // Not in the order in which they were taken.
        held.remove(at(0) | WRITE);
        Rw::at(at(0)).unlock(true);
        held.release(1, 0);
        assert!(Rw::at(at(0)).try_lock(true) && Rw::at(at(2)).try_lock(true) && Rw::at(at(3)).try_lock(true));
        assert!(!Rw::at(at(1)).try_lock(true));
        Rw::at(at(1)).unlock(false);
        assert!(Rw::at(at(1)).try_lock(true));
    }

    #[test]
    fn who_ends_leaves_the_queue_of_writers() {
        let words: [AtomicU64; 13] = Default::default();
        let p = words[0].as_ptr() as u64;
        let held = Held::default();
        Resource::at(p).writers = 2;
        held.queued.store(p, Relaxed);
        held.release(1, 0);
        // Only once.
        held.release(1, 0);
        assert_eq!(Resource::at(p).writers, 1);
    }

    #[test]
    fn who_has_it_is_counted() {
        let words: [AtomicU64; 13] = Default::default();
        let r = Resource::at(words[0].as_ptr() as u64);
        r.readers().extend([(1, 1), (2, 2)]);
        r.count();
        let active = || words[3].load(Relaxed) as u16;
        assert_eq!(active(), 2);
        assert!(r.release(1) && r.release(2));
        assert_eq!(active(), 1);
        assert!(r.release(2) && !r.release(2));
        assert_eq!(active(), 0);
        r.delete();
    }

    #[test]
    fn more_locks_than_are_noted() {
        let held = Held::default();
        for i in 1..40 {
            held.add(i << 4);
        }
        for i in (1..40).rev() {
            held.remove(i << 4);
        }
        assert_eq!(held.count.load(Relaxed), 0);
    }
}

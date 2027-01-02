//! What the kernel proper gives drivers: objects to wait for, and the threads that do.
//!
//! An event or mutex in a driver's own memory becomes an object of ours when it is first
//! used, so that there is one way to wait for everything.
use super::{Out as _, exports};
use crate::{
    arch,
    kernel,
    lock::Mutex,
    nt::deadline,
    ob::{self, ObjId, Object, Tables, tables},
    status::*,
    vm,
};
use std::sync::atomic::Ordering::{Acquire, Relaxed};
use std::{cell::Cell, collections::BTreeMap};

pub type Raw = Mutex<BTreeMap<u64, ObjId>>;

fn raw() -> &'static Raw {
    &super::state().raw
}

/// Drops the objects that lay in memory that is being freed.
pub fn forget(p: u64, size: u64) {
    let gone: Vec<_> = {
        let mut r = raw().lock();
        if r.range(p..p + size).next().is_none() {
            return;
        }
        let at: Vec<u64> = r.range(p..p + size).map(|e| *e.0).collect();
        at.iter().filter_map(|a| r.remove(a)).collect()
    };
    let mut t = tables();
    gone.into_iter().for_each(|i| t.unref(i));
}

/// What is at `p` is waited for as this object, until `forget`.
pub fn name(p: u64, id: ObjId) {
    raw().lock().insert(p, id);
}

/// Makes an object for a structure in a driver's memory.
fn place(t: &mut Tables, p: u64, o: Object) -> ObjId {
    if let Some(id) = t.by_body(p) {
        // The body of an object the driver created, as an event for example.
        *t.object(id) = o;
        return id;
    }
    let id = t.add(o, None);
    if let Some(old) = raw().lock().insert(p, id) {
        t.unref(old);
    }
    id
}

/// The object a driver means with a pointer to something to wait for.
fn waitable(t: &mut Tables, p: u64) -> ObjId {
    if let Some(id) = t.by_body(p) {
        return id;
    }
    let known = raw().lock().get(&p).copied();
    if let Some(id) = known {
        return id;
    }
    // DISPATCHER_HEADER: type and state, as the compiler may have filled them in.
    let (kind, state) = unsafe { (vm::read::<u8>(p), vm::read::<i32>(p + 4)) };
    let o = match kind & 0x7F {
        2 => Object::Mutant { owner: 0, count: 0, abandoned: false },
        5 => Object::Semaphore { count: state, max: i32::MAX },
        8 | 9 => Object::Timer { manual: kind == 8, signaled: state != 0, due: None, period: 0 },
        k => Object::Event { manual: k == 0, signaled: state != 0 },
    };
    place(t, p, o)
}

fn wait(objects: &[u64], all: bool, user: bool, alertable: bool, timeout: *const i64) -> Status {
    let until = deadline(timeout as u64);
    let wait = |until| {
        let mut t = tables();
        let ids: Vec<ObjId> = objects.iter().map(|p| waitable(&mut t, *p)).collect();
        ob::wait_for(t, &ids, until, ob::How { all, alertable: alertable && user, must: !user && !alertable })
    };
    if crate::log::trace() && until.is_none() {
        // Says who waits for long.
        let soon = std::time::Instant::now() + std::time::Duration::from_secs(3);
        match wait(Some(soon)) {
            Ok(TIMEOUT) => {
                note!("waits for {objects:x?}");
                super::callers(&raw const until as u64);
            }
            r => return answer(r, user),
        }
    }
    answer(wait(until), user)
}
/// What ends a thread is a procedure call to user mode, and that is how a wait is told. One of the
/// kernel's own that is alertable ends too, as an alert: drivers ask then whether the thread is to end.
fn answer(r: Result<Status>, user: bool) -> Status {
    match r {
        Err(THREAD_IS_TERMINATING) if user => USER_APC,
        Err(THREAD_IS_TERMINATING) => ALERTED,
        r => r.unwrap_or_else(|e| e),
    }
}

/// Changes an event; its old state.
fn event(p: u64, to: Option<bool>) -> u32 {
    let mut t = tables();
    let id = waitable(&mut t, p);
    let old = match t.object(id) {
        Object::Event { signaled, .. } => std::mem::replace(signaled, to.unwrap_or(*signaled)),
        Object::Timer { signaled, .. } => *signaled,
        _ => false,
    };
    if to == Some(true) && !old {
        t.changed(id);
    }
    old.into()
}

fn init(p: u64, kind: u8, state: i32, o: Object) {
    unsafe {
        vm::fill(p, 0x18);
        vm::write(p, [kind, 0, 6, 0]);
        vm::write(p + 4, state);
        vm::write(p + 8, [p + 8, p + 8]);
    }
    let mut t = tables();
    place(&mut t, p, o);
}

fn set_timer(p: u64, due: i64, period: u32, dpc: u64) -> u8 {
    let when = deadline(&raw const due as u64).map(|d| {
        kernel::uptime() + d.saturating_duration_since(std::time::Instant::now()).as_nanos() as u64 / 100
    });
    let mut t = tables();
    let id = waitable(&mut t, p);
    super::work::on_timer(id, (dpc != 0).then_some(super::work::Fire::Dpc(dpc)));
    let ran = t.timer_runs(id);
    t.set_timer(id, when, period);
    ran.into()
}

thread_local! {
    static REGIONS: Cell<i32> = const { Cell::new(0) };
    static ATTACHED: Cell<u64> = const { Cell::new(0) };
}
/// Whether calls of drivers may come between now.
pub fn open_to_calls() -> bool {
    REGIONS.get() == 0
}
/// The process a thread works for instead of its own.
pub fn attached() -> u64 {
    ATTACHED.get()
}
/// Replaces what a thread remembers here.
pub fn carry(c: (i32, u64)) -> (i32, u64) {
    (REGIONS.replace(c.0), ATTACHED.replace(c.1))
}

/// Works for another process, and in its memory. What was before is to be given to `detach`. As
/// for `inline`, see `visit`.
#[inline(never)]
fn attach(process: u64) -> [u64; 2] {
    super::ps::current_thread();
    let old = switch(process);
    // What is done for the system process concerns the memory of drivers, which is everywhere.
    let elsewhere = process != super::ps::system_process() && super::ps::pid(process) as u32 != kernel::me().pid;
    let moved = elsewhere
        && (super::ps::process(process).is_some_and(|p| super::visit::go(&p))
            // It is gone. What the driver looks for is not to be found in some other process.
            || super::state().work.system.get().is_some_and(|p| !p.is_me() && super::visit::go(p)));
    [old, moved.into()]
}
#[inline(never)]
fn detach(old: [u64; 2]) {
    if old[1] != 0 {
        super::visit::back();
    }
    switch(old[0]);
}
/// The calling thread works for a process, but not in its memory, until this is dropped.
pub struct Behalf(u64);
impl Behalf {
    /// 0 for no other than now.
    pub fn of(process: u64) -> Self {
        let own = process == 0 || ATTACHED.get() == 0 && process == super::ps::own_process();
        Behalf(if own { ATTACHED.get() } else { switch(process) })
    }
}
impl Drop for Behalf {
    fn drop(&mut self) {
        if ATTACHED.get() != self.0 {
            switch(self.0);
        }
    }
}
/// Returns the process before, 0 being the thread's own.
fn switch(process: u64) -> u64 {
    crate::ob::set_holder(if process == 0 { 0 } else { super::ps::pid(process) as u32 });
    ATTACHED.replace(process)
}

/// Does what the system process would do, as far as drivers can tell.
pub fn as_system<R>(f: impl FnOnce() -> R) -> R {
    let old = attach(super::ps::system_process());
    struct Back([u64; 2]);
    impl Drop for Back {
        fn drop(&mut self) {
            detach(self.0);
        }
    }
    let _back = Back(old);
    f()
}


/// The base priority of a process; that of a thread is kept relative to it.
const NORMAL: i32 = 8;

/// The host schedules all threads alike, but the scheduler of dxgmms2 sets its priority until it
/// reads back what it set.
fn set_priority(thread: u64, to: i32) -> i32 {
    super::ps::thread_of(thread).map_or(NORMAL, |t| NORMAL + t.priority.swap(to - NORMAL, Relaxed))
}

exports! { TABLE:
    KeInitializeEvent(p: u64, kind: u32, state: u8) {
        init(p, kind as u8, (state != 0).into(), Object::Event { manual: kind == 0, signaled: state != 0 })
    }
    KeSetEvent(p: u64, _increment: i32, _wait: u8) -> u32 { event(p, Some(true)) }
    KeResetEvent(p: u64) -> u32 { event(p, Some(false)) }
    KeClearEvent(p: u64) { event(p, Some(false)); }
    KeReadStateEvent(p: u64) -> u32 { event(p, None) }
    KePulseEvent(p: u64, _increment: i32, _wait: u8) -> u32 {
        let mut t = tables();
        let id = waitable(&mut t, p);
        t.pulse(id).unwrap_or(false).into()
    }
    KeInitializeMutex(p: u64, _level: u32) { init(p, 2, 1, Object::Mutant { owner: 0, count: 0, abandoned: false }) }
    KeReleaseMutex(p: u64, _wait: u8) -> i32 {
        let mut t = tables();
        let id = waitable(&mut t, p);
        let Object::Mutant { owner, count, .. } = t.object(id) else { return 0 };
        *count = count.saturating_sub(1);
        if *count == 0 { *owner = 0; t.changed(id); }
        0
    }
    KeInitializeSemaphore(p: u64, count: i32, max: i32) { init(p, 5, count, Object::Semaphore { count, max }) }
    KeReleaseSemaphore(p: u64, _increment: i32, n: i32, _wait: u8) -> i32 {
        let mut t = tables();
        let id = waitable(&mut t, p);
        let Object::Semaphore { count, .. } = t.object(id) else { return 0 };
        let old = *count;
        *count += n;
        t.changed(id);
        old
    }
    KeInitializeTimer(p: u64) { init(p, 8, 0, Object::Timer { manual: true, signaled: false, due: None, period: 0 }) }
    KeInitializeTimerEx(p: u64, kind: u32) {
        init(p, 8 + kind as u8, 0, Object::Timer { manual: kind == 0, signaled: false, due: None, period: 0 })
    }
    KeSetTimer(p: u64, due: i64, dpc: u64) -> u8 { set_timer(p, due, 0, dpc) }
    KeSetTimerEx(p: u64, due: i64, period: u32, dpc: u64) -> u8 { set_timer(p, due, period, dpc) }
    KeSetCoalescableTimer(p: u64, due: i64, period: u32, _delay: u32, dpc: u64) -> u8 { set_timer(p, due, period, dpc) }
    KeCancelTimer(p: u64) -> u8 {
        let mut t = tables();
        let id = waitable(&mut t, p);
        let was = matches!(t.object(id), Object::Timer { due: Some(_), .. });
        t.set_timer(id, None, 0);
        was.into()
    }

    KeWaitForSingleObject(p: u64, _reason: u32, mode: u8, alertable: u8, timeout: *const i64) -> Status {
        wait(&[p], false, mode != 0, alertable != 0, timeout)
    }
    KeWaitForMutexObject(p: u64, reason: u32, mode: u8, alertable: u8, timeout: *const i64) -> Status {
        KeWaitForSingleObject(p, reason, mode, alertable, timeout)
    }
    KeWaitForMultipleObjects(n: u32, list: *const u64, kind: u32, _reason: u32, mode: u8, alertable: u8,
                             timeout: *const i64, _blocks: u64) -> Status {
        let list = &unsafe { vm::elements::<u64>(list as u64, n as usize) };
        // WaitAll is 0.
        wait(list, kind == 0, mode != 0, alertable != 0, timeout)
    }
    KeDelayExecutionThread(mode: u8, alertable: u8, time: *const i64) -> Status {
        match wait(&[], false, mode != 0, alertable != 0, time) { TIMEOUT => SUCCESS, s => s }
    }

    KeReadStateMutex(p: u64) -> i32 {
        let mut t = tables();
        let id = waitable(&mut t, p);
        match t.object(id) { Object::Mutant { count, .. } => 1 - *count as i32, _ => 1 }
    }
    KeQueryInterruptTimePrecise(counter: *mut u64) -> u64 { unsafe { counter.put(kernel::uptime()) }; kernel::uptime() }
    KeQueryUnbiasedInterruptTime() -> u64 { kernel::uptime() }
    RtlGetMultiTimePrecise(counter: *mut u64, _kinds: u32, times: *mut u64) -> Status {
        unsafe { counter.put(kernel::uptime()); times.put(kernel::uptime()) };
        SUCCESS
    }
    KeQueryRuntimeThread(_t: u64, user: *mut u32) -> u32 { unsafe { user.put(0) }; 0 }
    KeSetActualBasePriorityThread(t: u64, p: i32) -> i32 { set_priority(t, p) }
    KeStallExecutionProcessor(us: u32) { std::thread::sleep(std::time::Duration::from_micros(us.into())) }
    KeSynchronizeExecution(_interrupt: u64, f: u64, a: u64) -> u8 { unsafe { arch::call(f, [a]) as u8 } }
    KeQueryActiveProcessorCountEx(_group: u16) -> u32 { crate::nt::sysinfo::processors() }
    KeGetCurrentProcessorNumberEx(out: u64) -> u32 {
        let n = unsafe { libc::sched_getcpu() }.max(0) as u32 % crate::nt::sysinfo::processors();
        // PROCESSOR_NUMBER: all are in one group.
        if out != 0 { unsafe { vm::write(out, [0u8, 0, n as u8, 0]) } }
        n
    }
    // A driver has the registers of the thread that called it, and the host keeps them all.
    KeSaveExtendedProcessorState(_mask: u64, _to: u64) -> Status { SUCCESS }
    KeRestoreExtendedProcessorState(_from: u64) {}
    KeGetRecommendedSharedDataAlignment() -> u32 { 64 }

    KeEnterCriticalRegion() { REGIONS.set(REGIONS.get() + 1) }
    KeLeaveCriticalRegion() {
        REGIONS.set(REGIONS.get() - 1);
        if kernel::thread().called.load(Acquire) != 0 {
            super::apc::run();
        }
    }
    KeEnterGuardedRegion() { KeEnterCriticalRegion() }
    KeLeaveGuardedRegion() { KeLeaveCriticalRegion() }
    KeAreApcsDisabled() -> u8 { (REGIONS.get() != 0).into() }
    KeAreAllApcsDisabled() -> u8 { 0 }
    KeGetCurrentIrql() -> u8 { 0 }
    KeIsExecutingDpc() -> u32 { 0 }
    KeQueryTimeIncrement() -> u32 { 156_250 }
    KeSetKernelStackSwapEnable(_on: u8) -> u8 { 1 }
    KeQueryPriorityThread(t: u64) -> i32 { super::ps::thread_of(t).map_or(NORMAL, |t| NORMAL + t.priority.load(Relaxed)) }
    KeSetPriorityThread(t: u64, p: i32) -> i32 { set_priority(t, p) }

    KeIsAttachedProcess() -> u8 { let a = ATTACHED.get(); (a != 0 && a != super::ps::own_process()).into() }
    KeAttachProcess(p: u64) { attach(p); }
    KeDetachProcess() { detach([0, super::visit::here().into()]) }
    // A KAPC_STATE has room for more.
    KeStackAttachProcess(p: u64, save: *mut [u64; 2]) { let old = attach(p); unsafe { save.put(old) } }
    KeUnstackDetachProcess(save: *const [u64; 2]) { detach(unsafe { save.read() }) }

    KeExpandKernelStackAndCallout(f: u64, a: u64, _size: u64) -> Status { unsafe { arch::call(f, [a]) }; SUCCESS }
    KeExpandKernelStackAndCalloutEx(f: u64, a: u64, _size: u64, _wait: u8, _context: u64) -> Status { unsafe { arch::call(f, [a]) }; SUCCESS }

    KeAddSystemServiceTable(table: u64, _counts: u64, limit: u32, _arguments: u64, index: u32) -> u8 {
        note!("system call table {index} at {table:#x} with {limit:#x} entries");
        // Index 2 has the same calls for processes that may not make all of them.
        if index != 1 { return 1 }
        let Some(d) = super::image::at(table) else { return 0 };
        super::state().base.store(d.base, std::sync::atomic::Ordering::Release);
        super::state().services.store(table, std::sync::atomic::Ordering::Release);
        super::state().count.store(limit, std::sync::atomic::Ordering::Release);
        1
    }

    KeUserModeCallback(number: u32, input: *const u8, len: u32, output: *mut u64, out_len: *mut u32) -> Status {
        super::ps::callback(number, super::bytes(input, len), output, out_len)
    }
}

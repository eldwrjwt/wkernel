//! Calls that drivers have a thread make between other things: asynchronous procedure calls.
use super::{enter, exports, ke, ps};
use crate::{arch, kernel, vm};
use std::sync::atomic::Ordering::*;

/// Fields of KAPC.
mod field {
    pub const KIND: u64 = 0;
    pub const SIZE: u64 = 2;
    pub const THREAD: u64 = 0x08;
    /// Kernel routine, rundown routine, normal routine, normal context, two arguments.
    pub const ROUTINES: u64 = 0x20;
    pub const MODE: u64 = 0x51;
    pub const INSERTED: u64 = 0x52;
    pub const LENGTH: usize = 0x58;
}

/// Makes the calls that are due, if this is a time for them.
pub fn run() {
    let t = kernel::thread();
    while ke::open_to_calls() {
        let Some(apc) = t.calls.lock().pop_front() else { return };
        t.called.fetch_sub(1, AcqRel);
        make(apc);
    }
}
/// Has a thread make a call in the kernel when it can. The object tables may be locked.
pub fn later(t: &kernel::Thread, f: u64, [context, a, b]: [u64; 3]) {
    let apc = super::ex::zeroed(field::LENGTH as u64);
    unsafe { vm::write(apc + field::ROUTINES, [0, 0, f, context, a, b]) };
    let mut calls = t.calls.lock();
    if t.sealed.load(Acquire) != 0 {
        drop(calls);
        return super::ex::free(apc);
    }
    calls.push_back(apc);
    drop(calls);
    t.called.fetch_add(1, AcqRel);
    t.bell.ring();
}
/// Makes one call, or if it is for the guest, has the thread make it when it can.
fn make(apc: u64) {
    let t = kernel::thread();
    {
        let [kernel_routine, _, mut normal, mut context, mut a, mut b]: [u64; 6] =
            unsafe { vm::read(apc + field::ROUTINES) };
        let user = unsafe { vm::read::<u8>(apc + field::MODE) } != 0;
        unsafe { vm::write(apc + field::INSERTED, 0u8) };
        if kernel_routine == 0 {
            // From `later`.
            super::ex::free(apc);
            enter(normal, [context, a, b, 0]);
            return;
        }
        // The first may free the APC and change the rest.
        let args = [&raw mut normal, &raw mut context, &raw mut a, &raw mut b].map(|p| p as u64);
        super::outside(|| unsafe { arch::call(kernel_routine, [apc, args[0], args[1], args[2], args[3]]) });
        if normal == 0 {
        } else if user {
            t.apcs.lock().push_back([normal, context, a, b].into());
        } else {
            enter(normal, [context, a, b, 0]);
        }
    }
}

/// The calling thread ends: makes the calls that are for itself, and tells those who wait for one
/// by the guest's code that there will be none.
pub fn rundown() {
    let t = kernel::thread();
    loop {
        let next = {
            let mut c = t.calls.lock();
            if c.is_empty() {
                // Seen by whoever comes for the lock next.
                t.sealed.store(1, Release);
            }
            c.pop_front()
        };
        let Some(apc) = next else { return };
        t.called.fetch_sub(1, AcqRel);
        match unsafe { vm::read::<u8>(apc + field::MODE) } {
            0 => make(apc),
            _ => dropped(apc).into_iter().for_each(|(f, a)| _ = enter(f, a)),
        }
    }
}
/// What is to be called for an APC that is dropped. Without a rundown routine it is memory that
/// the kernel frees.
fn dropped(apc: u64) -> Option<super::work::Item> {
    let routine: u64 = unsafe {
        vm::write(apc + field::INSERTED, 0u8);
        vm::read(apc + field::ROUTINES + 8)
    };
    if routine == 0 {
        super::ex::free(apc);
        return None;
    }
    Some((routine, [apc, 0, 0, 0]))
}
/// The same for the APC of a thread that has vanished, whose own routines cannot be called.
pub fn drop_later(apc: u64) {
    let [kernel_routine, rundown, normal]: [u64; 3] = unsafe { vm::read(apc + field::ROUTINES) };
    if kernel_routine == 0 || rundown != 0 || normal != 0 && unsafe { vm::read::<u8>(apc + field::MODE) } != 0 {
        dropped(apc).into_iter().for_each(super::work::push);
    }
}

exports! { TABLE:
    KeInitializeApc(apc: u64, thread: u64, _environment: u32, kernel: u64, rundown: u64, normal: u64, mode: u8, context: u64) {
        unsafe {
            vm::fill(apc, field::LENGTH);
            vm::write(apc + field::KIND, 0x12u8);
            vm::write(apc + field::SIZE, field::LENGTH as u16);
            vm::write(apc + field::THREAD, thread);
            let (mode, context) = if normal == 0 { (0, 0) } else { (mode, context) };
            vm::write(apc + field::ROUTINES, [kernel, rundown, normal, context]);
            vm::write(apc + field::MODE, mode);
        }
    }
    KeInsertQueueApc(apc: u64, a: u64, b: u64, _boost: i32) -> u8 {
        let Some(t) = ps::thread_of(unsafe { vm::read(apc + field::THREAD) }) else { return 0 };
        let mut calls = t.calls.lock();
        if t.sealed.load(Acquire) != 0 || unsafe { vm::read::<u8>(apc + field::INSERTED) } != 0 {
            return 0;
        }
        unsafe {
            vm::write(apc + field::ROUTINES + 0x20, [a, b]);
            vm::write(apc + field::INSERTED, 1u8);
        }
        calls.push_back(apc);
        drop(calls);
        t.called.fetch_add(1, AcqRel);
        if t.tid == kernel::tid() { run() } else { t.bell.ring() }
        1
    }
}

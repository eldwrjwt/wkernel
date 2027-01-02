//! Kernel stacks. All processes see them at the same addresses: drivers hand out pointers to
//! what they have on their stack, and threads of other processes follow them.
use crate::libc::*;
use std::{
    cell::Cell,
    ptr::null_mut,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::*},
};

fn base() -> usize {
    crate::vm::guest_end() as usize + 0x1F_0000_0000
}
const COUNT: usize = 4000;
/// What a stack takes, with a page below it that ends the process if it is touched.
const STEP: usize = 1 << 20;
fn first() -> usize {
    base() + (1 << 20)
}

/// Who has the stacks: the host's thread in the lower half, its process in the upper one. The
/// host itself clears the lower half when the thread has left its stack for good.
struct Owners {
    next: AtomicU32,
    of: [AtomicU64; COUNT],
}

fn owners() -> &'static Owners {
    unsafe { &*(base() as *const Owners) }
}

/// Maps the stacks, before there is a second process.
pub fn prepare() {
    let flags = MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE;
    let size = first() - base() + COUNT * STEP;
    let m = unsafe { mmap(base() as *mut c_void, size, PROT_READ | PROT_WRITE, flags, -1, 0) };
    assert_eq!(m, base() as *mut c_void, "no room for stacks");
}

/// The calling host thread, as an owner.
pub fn me() -> u64 {
    unsafe { (getpid() as u64) << 32 | syscall(SYS_gettid) as u64 }
}

/// A stack for the calling host thread; returns its upper end.
pub fn take() -> usize {
    let me = me();
    let o = owners();
    for _ in 0..COUNT {
        let i = o.next.fetch_add(1, Relaxed) as usize % COUNT;
        let old = o.of[i].load(Acquire);
        if old as u32 == 0 && o.of[i].compare_exchange(old, me, AcqRel, Relaxed).is_ok() {
            let low = first() + i * STEP;
            unsafe { mprotect(low as *mut c_void, 4096, PROT_NONE) };
            return low + STEP;
        }
    }
    panic!("no stack left");
}

fn index(at: usize) -> Option<usize> {
    at.checked_sub(first()).map(|n| n / STEP).filter(|i| *i < COUNT)
}

/// Whether all processes see what is at `at`, and it is a stack.
pub fn is_shared(at: u64) -> bool {
    index(at as usize).is_some()
}

/// Whether `at` is on one of the stacks and has less than `size` bytes below it.
pub fn is_full(at: u64, size: usize) -> bool {
    index(at as usize).is_some_and(|i| (at as usize) < first() + i * STEP + 4096 + size)
}

/// Gives the stack that `at` is in from one owner to another, 0 being none. False if it is not
/// the first one's.
pub fn pass(at: u64, from: u64, to: u64) -> bool {
    index(at as usize).is_some_and(|i| owners().of[i].compare_exchange(from, to, AcqRel, Relaxed).is_ok())
}

/// The upper end of the stack that the caller is on, if it is one of these.
pub fn top() -> Option<usize> {
    let here = 0u8;
    index(&raw const here as usize).map(|i| first() + (i + 1) * STEP)
}

thread_local! {
    /// Where the host thread has left the stack that the C library gave it.
    static HOME: Cell<u64> = const { Cell::new(0) };
    /// What it does on one of these, and the stack it has taken instead of one that is lost.
    static WORK: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
    static SECOND: Cell<usize> = const { Cell::new(0) };
}

/// Does `f`, which ends in `leave`, on a stack of the kernel's.
pub fn run(f: impl FnOnce() + 'static) {
    extern "C" fn main() -> ! {
        WORK.take().expect("something to do")();
        unreachable!("a thread went on after its end")
    }
    let top = take();
    WORK.set(Some(Box::new(f)));
    unsafe { crate::arch::switch(HOME.with(Cell::as_ptr), crate::arch::coroutine(top, main)) };
    // Nothing runs on them any more.
    HOME.set(0);
    for t in [top, SECOND.take()] {
        pass(t.wrapping_sub(1) as u64, me(), 0);
    }
}

/// Goes on with `f` on the kernel stack of the calling thread, or if that is lost on a new one.
pub fn move_to(lost: bool, f: impl FnOnce() + 'static) -> ! {
    extern "C" fn main(_: *mut c_void) -> ! {
        WORK.take().expect("something to do")();
        unreachable!("a thread went on after its end")
    }
    WORK.set(Some(Box::new(f)));
    let mut top = crate::arch::stack() as usize;
    if lost || top == 0 {
        top = take();
        SECOND.set(top);
        crate::arch::set_stack(top);
    }
    unsafe { crate::arch::call_on(top, main, null_mut()) }
}

/// Ends the calling host thread, which runs on one of these stacks, and only it.
pub fn leave() -> ! {
    if HOME.get() != 0 {
        // The C library frees what it has for the thread.
        unsafe { crate::arch::switch(&mut 0, HOME.get()) };
    }
    let here = 0u8;
    unsafe {
        if let Some(i) = index(&raw const here as usize) {
            // The lower half, on machines that store it first.
            syscall(SYS_set_tid_address, owners().of[i].as_ptr());
        }
        syscall(SYS_exit, 0);
    }
    unreachable!()
}

/// Takes back the stacks of a process that is gone from the host.
pub fn reclaim(pid: u32) {
    for o in &owners().of {
        let old = o.load(Acquire);
        if (old >> 32) as u32 == pid && old as u32 != 0 {
            let _ = o.compare_exchange(old, 0, AcqRel, Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stacks_come_back() {
        prepare();
        static TURNS: AtomicU32 = AtomicU32::new(0);
        // More than there are.
        for _ in 0..COUNT + 10 {
            assert!(top().is_none());
            run(|| {
                assert!(top().is_some());
                TURNS.fetch_add(1, Relaxed);
                leave()
            });
        }
        assert_eq!(TURNS.load(Relaxed) as usize, COUNT + 10);
        // A stack that was passed on is not this thread's to give back.
        let mut at = 0;
        let p = &raw mut at as usize;
        run(move || {
            let t = top().unwrap() as u64 - 1;
            assert!(pass(t, me(), 7));
            unsafe { *(p as *mut u64) = t };
            leave()
        });
        assert!(!pass(at, me(), 0) && pass(at, 7, 0));
    }
}

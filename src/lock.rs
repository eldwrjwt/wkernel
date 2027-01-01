//! Locks and wake-ups that work between processes. The standard library's do not: they use
//! process-private futexes.
use crate::clock;
use std::{
    cell::{Cell, UnsafeCell},
    ops::{Deref, DerefMut},
    panic::Location,
    ptr::null,
    sync::atomic::{AtomicU32, Ordering::*},
    time::{Duration, Instant},
};

thread_local! {
    static TID: Cell<u32> = const { Cell::new(0) };
}

/// The host's id of the calling thread.
pub fn host_tid() -> u32 {
    let mut t = TID.get();
    if t == 0 {
        t = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
        TID.set(t);
    }
    t
}
/// To be called in the child after a fork.
pub fn forget_tid() {
    TID.set(0);
    LATER.with(|l| (l.depth.set(0), l.rung.set(0)));
}

/// Bells that were rung while the thread had a lock that those they wake want first of all. Only
/// the sleepers' waking is put off: the count has changed, and who looks does not go to sleep.
struct Later {
    depth: Cell<u32>,
    rung: Cell<usize>,
    /// On the heap, which stays mapped. Should a bell be gone by then, somebody wakes for nothing.
    bells: [Cell<*mut u32>; 16],
}
thread_local! {
    static LATER: Later = const { Later { depth: Cell::new(0), rung: Cell::new(0), bells: [const { Cell::new(std::ptr::null_mut()) }; 16] } };
}
impl Later {
    /// Notes a bell, if it is to be later and there is room.
    fn note(&self, word: &AtomicU32) -> bool {
        let n = self.rung.get();
        if self.depth.get() == 0 {
            return false;
        }
        if self.bells[..n].iter().any(|b| b.get() == word.as_ptr()) {
            return true;
        }
        let Some(b) = self.bells.get(n) else { return false };
        b.set(word.as_ptr());
        self.rung.set(n + 1);
        true
    }
}

/// From here to `wake_now` the thread's bells wake nobody. Goes into itself.
pub fn wake_later() {
    LATER.with(|l| l.depth.set(l.depth.get() + 1));
}
/// To be called once the lock is free.
pub fn wake_now() {
    LATER.with(|l| {
        l.depth.set(l.depth.get() - 1);
        if l.depth.get() == 0 {
            for b in &l.bells[..l.rung.replace(0)] {
                wake_at(b.get(), i32::MAX);
            }
        }
    });
}

/// Sleeps while `*word == seen`; false if the time ran out.
pub fn futex_wait(word: &AtomicU32, seen: u32, left: Option<Duration>) -> bool {
    let ts = left.map(|d| libc::timespec {
        tv_sec: d.as_secs().min(i32::MAX as u64) as i64,
        tv_nsec: d.subsec_nanos().into(),
    });
    let p = ts.as_ref().map_or(null(), |t| t as *const _);
    let r = unsafe { libc::syscall(libc::SYS_futex, word.as_ptr(), libc::FUTEX_WAIT, seen, p) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ETIMEDOUT)
}
pub fn futex_wake(word: &AtomicU32, n: i32) {
    wake_at(word.as_ptr(), n);
}
fn wake_at(word: *mut u32, n: i32) {
    unsafe { libc::syscall(libc::SYS_futex, word, libc::FUTEX_WAKE, n) };
}

/// Makes each running thread of this process do what a memory barrier does or, with `code`, look at
/// its instructions again.
pub fn fence_threads(code: bool) {
    use libc::*;
    let ask = |what: c_int| unsafe { syscall(SYS_membarrier, what, 0, 0) } == 0;
    let (what, register) = match code {
        true => (MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE),
        false => (MEMBARRIER_CMD_PRIVATE_EXPEDITED, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED),
    };
    // A process has to say once that it will want this.
    if !ask(what) && !(ask(register) && ask(what)) && !ask(MEMBARRIER_CMD_GLOBAL) {
        gap!("this host has no barrier for all threads: {}", std::io::Error::last_os_error());
    }
}

/// Holds the owner's host thread id, so that a lock whose owner was killed can be taken.
#[repr(transparent)]
pub struct RawLock(AtomicU32);
const WAITERS: u32 = 1 << 31;

impl RawLock {
    pub const fn new() -> Self {
        RawLock(AtomicU32::new(0))
    }
    #[inline]
    #[track_caller]
    pub fn lock(&self) {
        let me = host_tid();
        if self.0.compare_exchange(0, me, Acquire, Relaxed).is_err() {
            self.contend(me, Location::caller());
        }
    }
    /// Takes it only if it is free.
    #[inline]
    pub fn try_lock(&self) -> bool {
        self.0.load(Relaxed) == 0 && self.0.compare_exchange(0, host_tid(), Acquire, Relaxed).is_ok()
    }
    #[cold]
    fn contend(&self, me: u32, from: &'static Location) {
        let begun = clock::begin();
        let sleeps = self.queue(me);
        clock::waited(begun, sleeps, from);
    }
    /// Waits until it is free and takes it; how often the thread slept for that.
    fn queue(&self, me: u32) -> u64 {
        let mut sleeps = 0;
        for _ in 0..100 {
            if self.0.load(Relaxed) == 0 && self.0.compare_exchange(0, me, Acquire, Relaxed).is_ok() {
                return sleeps;
            }
            std::hint::spin_loop();
        }
        loop {
            let v = self.0.load(Relaxed);
            let take = |from| self.0.compare_exchange(from, me | WAITERS, Acquire, Relaxed).is_ok();
            if v == 0 {
                if take(0) {
                    return sleeps;
                }
                continue;
            }
            let waited = v | WAITERS;
            if v != waited && self.0.compare_exchange(v, waited, Relaxed, Relaxed).is_err() {
                continue;
            }
            sleeps += 1;
            if !futex_wait(&self.0, waited, Some(Duration::from_millis(200))) {
                let owner = v & !WAITERS;
                let gone = unsafe { libc::syscall(libc::SYS_tkill, owner, 0) } != 0;
                if gone && take(waited) {
                    return sleeps;
                }
            }
        }
    }
    /// Whether the calling thread has it.
    pub fn is_mine(&self) -> bool {
        self.0.load(Relaxed) & !WAITERS == host_tid()
    }
    #[inline]
    pub fn unlock(&self) {
        if self.0.swap(0, Release) & WAITERS != 0 {
            futex_wake(&self.0, 1);
        }
    }
}

pub struct Mutex<T> {
    raw: RawLock,
    value: UnsafeCell<T>,
}
unsafe impl<T: Send> Sync for Mutex<T> {}
unsafe impl<T: Send> Send for Mutex<T> {}

pub struct Guard<'a, T>(&'a Mutex<T>);

impl<T> Mutex<T> {
    pub const fn new(value: T) -> Self {
        Mutex { raw: RawLock::new(), value: UnsafeCell::new(value) }
    }
    pub fn is_mine(&self) -> bool {
        self.raw.is_mine()
    }
    #[track_caller]
    pub fn lock(&self) -> Guard<'_, T> {
        self.raw.lock();
        Guard(self)
    }
}
impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.0.value.get() }
    }
}
impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.0.value.get() }
    }
}
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        self.0.raw.unlock();
    }
}

/// Something one or more threads sleep on until it is rung.
#[derive(Default)]
pub struct Bell(AtomicU32);
impl Bell {
    /// To be read before the condition is checked, and given to `sleep`.
    pub fn count(&self) -> u32 {
        self.0.load(Acquire)
    }
    pub fn ring(&self) {
        self.0.fetch_add(1, Release);
        if !LATER.with(|l| l.note(&self.0)) {
            futex_wake(&self.0, i32::MAX);
        }
    }
    /// False if the time ran out.
    pub fn sleep(&self, count: u32, until: Option<Instant>) -> bool {
        let left = until.map(|u| u.saturating_duration_since(Instant::now()));
        if left.is_some_and(|l| l.is_zero()) {
            return false;
        }
        futex_wait(&self.0, count, left)
    }
}

/// A bell that tells who rang it.
#[derive(Default)]
pub struct Doorbell {
    bell: Bell,
    by: AtomicU32,
}
impl Doorbell {
    pub fn ring(&self) {
        self.by.store(crate::kernel::tid(), Relaxed);
        self.bell.ring();
    }
    /// The guest thread that did so last; 0 if it was none.
    pub fn rung_by(&self) -> u32 {
        self.by.load(Relaxed)
    }
}
impl Deref for Doorbell {
    type Target = Bell;
    fn deref(&self) -> &Bell {
        &self.bell
    }
}

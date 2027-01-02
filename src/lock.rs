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

fn membarrier(what: libc::c_int) -> bool {
    unsafe { libc::syscall(libc::SYS_membarrier, what, 0, 0) == 0 }
}
/// Says that this process will want `fence_threads`. With one thread that costs nothing; once there
/// are more, the host waits until all processors have been through its scheduler, some 10 ms.
pub fn will_fence_threads() {
    membarrier(libc::MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED);
    if crate::arch::CODE_IS_SEPARATE {
        membarrier(libc::MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE);
    }
}
/// Makes each running thread of this process do what a memory barrier does or, with `code`, look at
/// its instructions again.
pub fn fence_threads(code: bool) {
    use libc::*;
    let ask = membarrier;
    let (what, register) = match code {
        true => (MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE),
        false => (MEMBARRIER_CMD_PRIVATE_EXPEDITED, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED),
    };
    // The first process, or a host that refused before.
    if !ask(what) && !(ask(register) && ask(what)) && !ask(MEMBARRIER_CMD_GLOBAL) && !visit_processors() {
        say!("wkernel: this host has no barrier for all threads any more, and programs could run old code");
        unsafe { _exit(134) }
    }
}
/// Whether `fence_threads` can be done here.
pub fn can_fence_threads() -> bool {
    membarrier(libc::MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE) || membarrier(libc::MEMBARRIER_CMD_GLOBAL) || visit_processors()
}
/// The same without the host's help: the calling thread runs on each processor in turn. What ran there
/// has been interrupted then, and its return to the program does what is wanted. Processors that the
/// host keeps this process from have none of its threads. False if it could go to none.
fn visit_processors() -> bool {
    const SIZE: usize = size_of::<libc::cpu_set_t>();
    unsafe {
        let mut before: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, SIZE, &mut before) != 0 {
            return false;
        }
        let mut been = false;
        for i in 0..libc::sysconf(libc::_SC_NPROCESSORS_CONF).max(1) as usize {
            let mut one: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_SET(i, &mut one);
            been |= libc::sched_setaffinity(0, SIZE, &one) == 0;
        }
        libc::sched_setaffinity(0, SIZE, &before);
        been
    }
}

/// Holds the owner's host thread id, so that a lock whose owner was killed can be taken.
#[repr(transparent)]
pub struct RawLock(AtomicU32);
const WAITERS: u32 = 1 << 31;
/// How often a thread looks whether the lock is free before it sleeps. To sleep and be woken takes
/// longer than all of them, and many times as long as most locks are held.
const LOOKS: u32 = 1000;

impl RawLock {
    pub const fn new() -> Self {
        RawLock(AtomicU32::new(0))
    }
    #[inline]
    #[track_caller]
    pub fn lock(&self) {
        self.lock_from(0);
    }
    /// Takes it, from `dead` at once: a thread found dead when it had another lock. Tells whom it
    /// was taken from if that one is dead, or else `dead`.
    #[inline]
    #[track_caller]
    fn lock_from(&self, dead: u32) -> u32 {
        let me = host_tid();
        match self.0.compare_exchange(0, me, Acquire, Relaxed) {
            Ok(_) => dead,
            Err(_) => self.contend(me, dead, Location::caller()),
        }
    }
    /// Takes it only if it is free.
    #[inline]
    pub fn try_lock(&self) -> bool {
        self.0.load(Relaxed) == 0 && self.0.compare_exchange(0, host_tid(), Acquire, Relaxed).is_ok()
    }
    #[cold]
    fn contend(&self, me: u32, dead: u32, from: &'static Location) -> u32 {
        let begun = clock::begin();
        let (sleeps, dead) = self.queue(me, dead);
        clock::waited(begun, sleeps, from);
        dead
    }
    /// Waits until it is free and takes it; how often the thread slept for that, and who is dead.
    fn queue(&self, me: u32, mut dead: u32) -> (u64, u32) {
        let mut sleeps = 0;
        for _ in 0..LOOKS {
            if self.0.load(Relaxed) == 0 && self.0.compare_exchange(0, me, Acquire, Relaxed).is_ok() {
                return (sleeps, dead);
            }
            std::hint::spin_loop();
        }
        loop {
            let v = self.0.load(Relaxed);
            let take = |from| self.0.compare_exchange(from, me | WAITERS, Acquire, Relaxed).is_ok();
            if v == 0 {
                if take(0) {
                    return (sleeps, dead);
                }
                continue;
            }
            let waited = v | WAITERS;
            if v != waited && self.0.compare_exchange(v, waited, Relaxed, Relaxed).is_err() {
                continue;
            }
            let owner = v & !WAITERS;
            let in_time = owner != dead && {
                sleeps += 1;
                futex_wait(&self.0, waited, Some(Duration::from_millis(200)))
            };
            if !in_time {
                let gone = unsafe { libc::syscall(libc::SYS_tkill, owner, 0) } != 0;
                if gone && take(waited) {
                    return (sleeps, owner);
                }
                // The number may be another thread's by now.
                dead = 0;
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

const PLACES: usize = 8;
/// On lines of memory of its own.
#[repr(align(128))]
struct Place(RawLock);

/// Many may read at once, or one may write. A reader takes one of several locks and a writer all
/// of them, so that there is no count of readers, which would stay wrong if one of them was
/// killed: each place is taken from a dead owner as any other lock is. Who reads must not do so
/// again before it is done.
pub struct Shared<T> {
    places: [Place; PLACES],
    value: UnsafeCell<T>,
}
unsafe impl<T: Send + Sync> Sync for Shared<T> {}
unsafe impl<T: Send> Send for Shared<T> {}

pub struct Reading<'a, T>(&'a Shared<T>, usize);
pub struct Writing<'a, T>(&'a Shared<T>);

impl<T> Shared<T> {
    pub const fn new(value: T) -> Self {
        Shared { places: [const { Place(RawLock::new()) }; PLACES], value: UnsafeCell::new(value) }
    }
    #[track_caller]
    pub fn read(&self) -> Reading<'_, T> {
        let first = host_tid() as usize;
        let free = (first..first + PLACES).map(|i| i % PLACES).find(|&i| self.places[i].0.try_lock());
        let i = free.unwrap_or(first % PLACES);
        if free.is_none() {
            self.places[i].0.lock();
        }
        Reading(self, i)
    }
    #[track_caller]
    pub fn write(&self) -> Writing<'_, T> {
        let mut dead = 0;
        for p in &self.places {
            dead = p.0.lock_from(dead);
        }
        Writing(self)
    }
}
impl<T> Deref for Reading<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.0.value.get() }
    }
}
impl<T> Drop for Reading<'_, T> {
    fn drop(&mut self) {
        self.0.places[self.1].0.unlock();
    }
}
impl<T> Deref for Writing<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.0.value.get() }
    }
}
impl<T> DerefMut for Writing<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.0.value.get() }
    }
}
impl<T> Drop for Writing<'_, T> {
    fn drop(&mut self) {
        // The first place is where the next writer waits: it goes last.
        for p in self.0.places.iter().rev() {
            p.0.unlock();
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processors_can_be_visited() {
        let now = || unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            assert_eq!(libc::sched_getaffinity(0, size_of_val(&set), &mut set), 0);
            (0..libc::CPU_SETSIZE as usize).filter(|i| libc::CPU_ISSET(*i, &set)).collect::<Vec<_>>()
        };
        let before = now();
        assert!(can_fence_threads() && visit_processors());
        assert_eq!(now(), before);
    }

    /// In memory that is shared with the processes that are forked.
    fn shared<T>(value: T) -> &'static T {
        unsafe {
            let flags = libc::MAP_SHARED | libc::MAP_ANONYMOUS;
            let at = libc::mmap(std::ptr::null_mut(), size_of::<T>(), libc::PROT_READ | libc::PROT_WRITE, flags, -1, 0);
            assert_ne!(at, libc::MAP_FAILED);
            at.cast::<T>().write(value);
            &*at.cast()
        }
    }
    fn child(run: impl FnOnce()) -> i32 {
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            forget_tid();
            run();
            unsafe { libc::_exit(0) };
        }
        pid
    }
    fn reap(pid: i32) {
        assert_eq!(unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) }, pid);
    }
    /// A process that is killed once it has what `take` takes.
    fn killed<G>(take: impl FnOnce() -> G) {
        let there = shared(AtomicU32::new(0));
        let pid = child(|| {
            let _held = take();
            there.store(1, Release);
            loop {
                unsafe { libc::pause() };
            }
        });
        while there.load(Acquire) == 0 {
            std::thread::yield_now();
        }
        unsafe { libc::kill(pid, libc::SIGKILL) };
        reap(pid);
    }

    #[test]
    fn a_lock_is_taken_from_a_killed_owner() {
        let m = shared(Mutex::new(1));
        killed(|| m.lock());
        *m.lock() += 1;
        assert_eq!(*m.lock(), 2);
    }

    #[test]
    fn a_killed_reader_holds_up_neither_writers_nor_readers() {
        let s = shared(Shared::new(1));
        for _ in 0..3 {
            killed(|| s.read());
        }
        assert_eq!(*s.read(), 1);
        *s.write() += 1;
        assert_eq!(*s.read(), 2);
        assert!(s.places.iter().all(|p| p.0.0.load(Relaxed) == 0));
    }

    #[test]
    fn a_killed_writer_holds_up_nobody() {
        let s = shared(Shared::new(1));
        killed(|| s.write());
        assert_eq!(*s.read(), 1);
        // A writer finds out once, not for each place.
        let begun = Instant::now();
        *s.write() += 1;
        assert!(begun.elapsed() < Duration::from_millis(2 * 200));
        assert_eq!(*s.read(), 2);
        // A writer that was killed before it had all places.
        killed(|| s.places[0].0.lock());
        *s.write() += 1;
        assert_eq!(*s.read(), 3);
    }

    #[test]
    fn readers_read_at_once_and_writers_alone() {
        // On several lines of memory, which a processor may see change in any order.
        let s = shared(Shared::new([0u64; 64]));
        let (one, two) = (s.read(), s.read());
        assert_ne!(one.1, two.1);
        drop((one, two));
        const ROUNDS: u64 = 20_000;
        let all: Vec<i32> = (0..4)
            .map(|n| {
                child(|| {
                    for i in 0..ROUNDS {
                        if (i + n) % 4 == 0 {
                            s.write().iter_mut().for_each(|v| *v += 1);
                        } else {
                            let r = s.read();
                            if r.iter().any(|v| *v != r[0]) {
                                unsafe { libc::abort() };
                            }
                        }
                    }
                })
            })
            .collect();
        all.into_iter().for_each(reap);
        assert_eq!(*s.read(), [ROUNDS; 64]);
    }

    #[test]
    fn bells_wake_when_the_lock_is_free() {
        let bell = Bell::default();
        wake_later();
        wake_later();
        bell.ring();
        bell.ring();
        assert_eq!(bell.count(), 2);
        LATER.with(|l| assert_eq!((l.depth.get(), l.rung.get()), (2, 1)));
        wake_now();
        LATER.with(|l| assert_eq!((l.depth.get(), l.rung.get()), (1, 1)));
        wake_now();
        LATER.with(|l| assert_eq!((l.depth.get(), l.rung.get()), (0, 0)));
        // More than there is room for: those wake at once, and none is lost.
        let many: [Bell; 20] = Default::default();
        wake_later();
        many.iter().for_each(Bell::ring);
        LATER.with(|l| assert_eq!(l.rung.get(), 16));
        wake_now();
        assert!(many.iter().all(|b| b.count() == 1));
    }
}

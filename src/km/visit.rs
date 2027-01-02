//! Work of drivers in the memory of another process. A thread of the host cannot change its
//! address space, but stacks and heap of drivers are the same everywhere: a thread of the other
//! process takes over the stack where it is, and returns it in the same way. Meanwhile the
//! thread that owns the stack sleeps on one of its own.
//!
//! So `go` and `back` return on another host thread, which has other thread-local variables. A
//! compiler may find the address of these only once in a function, and does so for ARM64. No function may
//! use them both before and after one of the two; those around it are never inlined.
use super::{ke, ps, seh};
use crate::{
    arch, kernel,
    kernel::{Process, Thread, me},
    lock::{Bell, Mutex},
    ob, stack,
    status::UNSUCCESSFUL,
};
use std::{
    cell::Cell,
    ptr::{null, null_mut},
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering::*},
    },
    time::{Duration, Instant},
};

/// What the kernel remembers of a thread in thread-local variables.
struct Memory {
    thread: kernel::Carried,
    holder: u32,
    wait: (i32, u64),
    current: ps::Current,
    origin: seh::Origin,
    modes: (bool, bool),
    calls: Vec<(u64, u64)>,
}

impl Memory {
    /// Takes it from the calling host thread.
    fn take() -> Self {
        Memory {
            thread: kernel::carry(Default::default()),
            holder: ob::carry_holder(0),
            wait: ke::carry((0, 0)),
            current: ps::carry(Default::default()),
            origin: seh::carry(Default::default()),
            modes: (super::GUEST.replace(false), super::NEWS.replace(false)),
            calls: super::CALLS.take(),
        }
    }
    fn give(self) {
        kernel::carry(self.thread);
        ob::carry_holder(self.holder);
        ke::carry(self.wait);
        ps::carry(self.current);
        seh::carry(self.origin);
        super::GUEST.set(self.modes.0);
        super::NEWS.set(self.modes.1);
        super::CALLS.set(self.calls);
    }
}

/// What has become of a visit.
const WAITING: u32 = 0;
const TAKEN: u32 = 1;
const DONE: u32 = 2;
const WITHDRAWN: u32 = 3;

/// A stack on its way from one host thread to another.
struct Visit {
    from: Arc<Process>,
    to: Arc<Process>,
    /// The host thread that the stack belongs to, as its owner.
    owner: u64,
    /// The guest thread, which the other side has to do without if `to` dies in the middle.
    thread: kernel::Carried,
    guest: Arc<Thread>,
    /// Where the stack was left.
    sp: AtomicU64,
    who: Mutex<Option<Memory>>,
    state: AtomicU32,
    bell: Bell,
}
impl Visit {
    /// Takes it back if nobody has taken it up.
    fn withdraw(&self) -> bool {
        self.state.compare_exchange(WAITING, WITHDRAWN, AcqRel, Acquire).is_ok()
    }
}

/// Visits of a process.
#[derive(Default)]
pub struct Visits {
    /// Those nobody has taken up, and how many threads wait for some.
    queue: Mutex<(Vec<Arc<Visit>>, usize)>,
    bell: Bell,
    /// How many there are, and whether more are let in.
    count: AtomicU32,
    /// What stands for the TEB of the threads that carry them out.
    pages: Mutex<Vec<u64>>,
}
const CLOSED: u32 = 1 << 31;

impl Visits {
    /// Frees what is left of them when the process is gone from the host.
    pub fn free(&self) {
        std::mem::take(&mut *self.pages.lock()).into_iter().for_each(super::ex::free);
        // Who has sent them finds out.
        self.queue.lock().0.clear();
    }
}

/// The stack for `asleep`. Not from the heap: that is shared, and nobody would free it there when
/// the process ends with the thread.
struct Asleep(*mut libc::c_void);
impl Asleep {
    const SIZE: usize = 1 << 16;
    fn new() -> Self {
        let (access, kind) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS);
        let p = unsafe { libc::mmap(null_mut(), Self::SIZE, access, kind, -1, 0) };
        assert_ne!(p, libc::MAP_FAILED);
        Asleep(p)
    }
}
impl Drop for Asleep {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.0, Self::SIZE) };
    }
}

thread_local! {
    /// The visit this thread has sent off, for its other stack to see.
    static SENT: Cell<*const Visit> = const { Cell::new(null()) };
    /// Where to go on with the other stack, and that stack.
    static OTHER: Cell<u64> = const { Cell::new(0) };
    static ASLEEP: Cell<Option<Asleep>> = const { Cell::new(None) };
    /// The visit this thread carries out, and where it came from.
    static HOST: Cell<*const Visit> = const { Cell::new(null()) };
    static BASE: Cell<u64> = const { Cell::new(0) };
}

/// Whether the calling thread lends itself to one of another process.
#[inline(never)]
pub fn here() -> bool {
    !HOST.get().is_null()
}

/// Goes on in the memory of `p`. False if that cannot be; then nothing has changed.
#[inline(never)]
pub fn go(p: &Arc<Process>) -> bool {
    if stack::top().is_none() {
        gap!("a driver attaches to process {:#x} on a stack of its process alone", p.pid);
        return false;
    }
    if p.visits.count.fetch_add(1, AcqRel) & CLOSED != 0 || !p.alive() {
        p.visits.count.fetch_sub(1, AcqRel);
        return false;
    }
    let v = Arc::new(Visit {
        from: me().clone(),
        to: p.clone(),
        owner: stack::me(),
        thread: kernel::carried(),
        guest: kernel::thread().clone(),
        sp: AtomicU64::new(0),
        who: Mutex::new(None),
        state: AtomicU32::new(WAITING),
        bell: Bell::default(),
    });
    send(Arc::as_ptr(&v));
    // From here on the thread is another one, unless nobody has taken it up.
    v.state.load(Acquire) == TAKEN
}

#[inline(never)]
fn send(v: *const Visit) {
    SENT.set(v);
    if OTHER.get() == 0 {
        let s = Asleep::new();
        OTHER.set(arch::coroutine(s.0 as usize + Asleep::SIZE, asleep));
        ASLEEP.set(Some(s));
    }
    unsafe { arch::switch((*v).sp.as_ptr(), OTHER.get()) }
}

/// What a thread does while its stack is away, on a stack for that.
extern "C" fn asleep() -> ! {
    loop {
        // Whoever has sent it off forgets it on the other side.
        let v = unsafe {
            Arc::increment_strong_count(SENT.get());
            Arc::from_raw(SENT.get())
        };
        *v.who.lock() = Some(Memory::take());
        offer(&v);
        loop {
            let n = v.bell.count();
            match v.state.load(Acquire) {
                DONE | WITHDRAWN => break,
                // Once the process is gone from the host, nobody will ring.
                _ if v.to.alive() => _ = v.bell.sleep(n, Some(Instant::now() + Duration::from_secs(1))),
                _ if v.withdraw() => {
                    v.to.visits.count.fetch_sub(1, AcqRel);
                }
                // It may have got done just before.
                _ if v.state.load(Acquire) == TAKEN => lost(v),
                _ => {}
            }
        }
        v.who.lock().take().expect("came back as somebody").give();
        let sp = v.sp.load(Acquire);
        drop(v);
        unsafe { arch::switch(OTHER.with(Cell::as_ptr), sp) }
    }
}

fn offer(v: &Arc<Visit>) {
    let visits = &v.to.visits;
    let more = {
        let mut q = visits.queue.lock();
        q.0.push(v.clone());
        q.0.len() > q.1
    };
    if !more {
        visits.bell.ring();
        return;
    }
    let for_it = v.clone();
    v.to.later(move || {
        if !kernel::host_thread(1 << 17, serve) && for_it.withdraw() {
            gap!("no thread for a visit");
            for_it.to.visits.count.fetch_sub(1, AcqRel);
            for_it.bell.ring();
        }
    });
}

/// The process has died with the calling thread's stack in use. Without that the thread cannot
/// go on.
fn lost(v: Arc<Visit>) -> ! {
    say!("wkernel: process {:#x} dies while thread {:x} of a driver works in it", v.to.pid, v.guest.tid);
    kernel::carry(v.thread.clone());
    v.guest.away.store(0, SeqCst);
    drop(v);
    stack::move_to(true, || super::give_up(UNSUCCESSFUL))
}

/// Takes visits of this process, one after the other.
fn serve() {
    let page = super::ex::zeroed(0x2000);
    me().visits.pages.lock().push(page);
    crate::trap::enter_kernel(page);
    let visits = &me().visits;
    loop {
        let n = visits.bell.count();
        let next = {
            let mut q = visits.queue.lock();
            let next = q.0.pop();
            if next.is_none() {
                q.1 += 1;
            }
            next
        };
        let Some(v) = next else {
            visits.bell.sleep(n, None);
            visits.queue.lock().1 -= 1;
            continue;
        };
        if v.state.compare_exchange(WAITING, TAKEN, AcqRel, Acquire).is_err() {
            // Withdrawn, and not counted any more.
            continue;
        }
        v.guest.away.fetch_add(1, SeqCst);
        // If the process it comes from has died, the stack may belong to somebody else by now.
        let (sp, me) = (v.sp.load(Acquire), stack::me());
        if stack::pass(sp, v.owner, me) {
            carry_out(&v, page);
            let _ = stack::pass(sp, me, v.owner);
        }
        v.guest.away.fetch_sub(1, SeqCst);
        v.state.store(DONE, Release);
        v.bell.ring();
        if !v.from.alive() {
            forsaken(&v, sp);
        }
        // From here on this process may end.
        visits.count.fetch_sub(1, AcqRel);
    }
}

/// Nobody waits for what comes back: the process has died, and `bury` has left the rest to us.
fn forsaken(v: &Visit, sp: u64) {
    let _ = stack::pass(sp, v.owner, 0);
    let Some(m) = v.who.lock().take() else { return };
    let (this, _) = m.current.whom();
    v.guest.held.release(v.guest.tid, this);
    v.from.forget(&v.thread);
}

#[inline(never)]
fn carry_out(v: &Arc<Visit>, page: u64) {
    v.who.lock().take().expect("sent with somebody").give();
    // Drivers find their thread there.
    arch::set_current_thread(page, ps::current_thread());
    HOST.set(Arc::as_ptr(v));
    unsafe { arch::switch(BASE.with(Cell::as_ptr), v.sp.load(Acquire)) };
    HOST.set(null());
    *v.who.lock() = Some(Memory::take());
}

/// Ends the innermost visit.
#[inline(never)]
pub fn back() {
    let v = HOST.get();
    assert!(!v.is_null(), "a driver detaches without having attached");
    unsafe { arch::switch((*v).sp.as_ptr(), BASE.get()) }
}

/// To be called before the calling process ends: waits for those who use its memory.
pub fn close() {
    let c = &me().visits.count;
    c.fetch_or(CLOSED, AcqRel);
    for _ in 0..5000 {
        if c.load(Acquire) == CLOSED {
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    gap!("process {:#x} ends while drivers use its memory", me().pid);
}

//! `--clock`, `--clock-long MS`: where the time of a run goes. It tells when processes start
//! and end, which system calls took long and which thread ended the wait, and at the end how
//! often each was made and how long all took, and how long threads waited for locks. Of a program
//! that draws with the host's GPU it tells how many calls of the library each frame has.
use crate::{arch::Frame, boot, gpu, kernel, nt, ob, win32k};
use std::{
    panic::Location,
    ptr::{from_ref, null_mut},
    sync::{
        OnceLock,
        atomic::{AtomicPtr, AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

/// System calls by number: those of ntdll, of win32k and of the host's Vulkan.
const CALLS: usize = 0x4000;
/// After how many frames it tells of them.
const FRAMES: u64 = 100;

#[derive(Default)]
struct Sum {
    count: AtomicU64,
    nanoseconds: AtomicU64,
}
impl Sum {
    const fn new() -> Self {
        Sum { count: AtomicU64::new(0), nanoseconds: AtomicU64::new(0) }
    }
    /// How many there are now.
    fn add(&self, took: Duration) -> u64 {
        self.nanoseconds.fetch_add(took.as_nanos() as u64, Relaxed);
        self.count.fetch_add(1, Relaxed) + 1
    }
    fn take(&self) -> (u64, Duration) {
        (self.count.swap(0, Relaxed), Duration::from_nanos(self.nanoseconds.swap(0, Relaxed)))
    }
}

/// Places in the program that take locks which others have.
const PLACES: usize = 256;

#[derive(Default)]
struct Wait {
    place: AtomicPtr<Location<'static>>,
    sum: Sum,
    sleeps: AtomicU64,
}

struct Clock {
    start: Instant,
    /// What counts as long.
    long: Duration,
    /// On the heap that all processes share.
    calls: Box<[Sum]>,
    waits: Box<[Wait]>,
}
static CLOCK: OnceLock<Clock> = OnceLock::new();

/// `long`: how many milliseconds a system call may take without being told of.
pub fn set(long: u64) {
    let long = Duration::from_millis(long);
    let calls = (0..CALLS).map(|_| Sum::default()).collect();
    let waits = (0..PLACES).map(|_| Wait::default()).collect();
    let _ = CLOCK.set(Clock { start: Instant::now(), long, calls, waits });
}

pub fn on() -> bool {
    CLOCK.get().is_some()
}

/// Says what has happened, with the time.
pub fn tell(what: impl FnOnce() -> String) {
    if let Some(c) = CLOCK.get() {
        say!("clock {:.3} {}", c.start.elapsed().as_secs_f64(), what());
    }
}

/// To be called before a system call of the guest's; then `end`.
pub fn begin() -> Option<Instant> {
    CLOCK.get().map(|_| Instant::now())
}
pub fn end(begun: Option<Instant>, number: u32, frame: &Frame) {
    let (Some(begun), Some(c)) = (begun, CLOCK.get()) else { return };
    let took = begun.elapsed();
    c.calls[number as usize % CALLS].add(took);
    frames(number, took);
    if took < c.long {
        return;
    }
    let name = nt::name(number);
    // Threads of pools wait there for something to do.
    if name == "NtWaitForWorkViaWorkerFactory" {
        return;
    }
    let on = if name.starts_with("NtWaitForSingleObject") || name.starts_with("NtAlpcSend") || name.contains("File") {
        ob::id(frame.arg(0)).map(|id| {
            let mut t = ob::tables();
            format!(" {} {}", t.object(id).kind(), t.name_of(id))
        })
    } else {
        Err(0)
    };
    tell(|| {
        format!(
            "[{:x}:{:x}] {name} took {:.3} = {:#x}{} rung by {:x} from {}",
            kernel::me().pid,
            kernel::tid(),
            took.as_secs_f64(),
            frame.ret(),
            on.unwrap_or_default(),
            kernel::thread().bell.rung_by(),
            boot::symbol(frame.caller())
        )
    });
    if took > c.long * 4 {
        for a in boot::callers(frame.sp()).take(70) {
            say!("    from {}", boot::symbol(a));
        }
    }
}

/// Counts the calls of Vulkan's between the pictures that this process shows, by any way.
fn frames(number: u32, took: Duration) {
    static CALLS: Sum = Sum::new();
    static SHOWN: Sum = Sum::new();
    if number & gpu::TABLE_BIT != 0 {
        CALLS.add(took);
    } else if number & win32k::TABLE_BIT != 0
        && win32k::name(number).is_some_and(|n| n.starts_with("NtGdiDdDDIPresent"))
        && CALLS.count.load(Relaxed) != 0
        && SHOWN.add(took) == FRAMES
    {
        let ((calls, within), (_, shown)) = (CALLS.take(), SHOWN.take());
        tell(|| {
            let each = |t: Duration| t.as_secs_f64() * 1e3 / FRAMES as f64;
            format!(
                "[{:x}] {} calls of Vulkan's in each of {FRAMES} frames, {:.3} ms; to show it, {:.3} ms",
                kernel::me().pid,
                calls / FRAMES,
                each(within),
                each(shown)
            )
        });
    }
}

/// Notes that a thread waited for a lock that it took at `from`. Must not take one itself.
pub fn waited(begun: Option<Instant>, sleeps: u64, from: &'static Location) {
    let (Some(begun), Some(c)) = (begun, CLOCK.get()) else { return };
    let p = from_ref(from).cast_mut();
    for w in &c.waits {
        if w.place.load(Relaxed) == p || w.place.compare_exchange(null_mut(), p, Relaxed, Relaxed).is_ok() {
            w.sum.count.fetch_add(1, Relaxed);
            w.sum.nanoseconds.fetch_add(begun.elapsed().as_nanos() as u64, Relaxed);
            w.sleeps.fetch_add(sleeps, Relaxed);
            return;
        }
    }
}

/// Says what there is to say at the end.
pub fn sums() {
    let Some(c) = CLOCK.get() else { return };
    let mut all: Vec<_> = c.calls.iter().enumerate().filter(|(_, s)| s.count.load(Relaxed) != 0).collect();
    all.sort_by_key(|(_, s)| std::cmp::Reverse(s.nanoseconds.load(Relaxed)));
    for (i, s) in all {
        let (n, ns) = (s.count.load(Relaxed), s.nanoseconds.load(Relaxed));
        tell(|| format!("sum {:.3} s {n} {} ns {}", ns as f64 / 1e9, ns / n, nt::name(i as u32)));
    }
    let mut all: Vec<_> = c.waits.iter().filter(|w| w.sum.count.load(Relaxed) != 0).collect();
    all.sort_by_key(|w| std::cmp::Reverse(w.sum.nanoseconds.load(Relaxed)));
    for w in all {
        // The program is at the same address in all processes.
        let Some(place) = (unsafe { w.place.load(Relaxed).as_ref() }) else { continue };
        let (n, ns) = (w.sum.count.load(Relaxed), w.sum.nanoseconds.load(Relaxed));
        let sleeps = w.sleeps.load(Relaxed);
        tell(|| format!("lock {:.3} s {n} {} ns, slept {sleeps}: {place}", ns as f64 / 1e9, ns / n));
    }
}

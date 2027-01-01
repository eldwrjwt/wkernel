//! The clock interrupt, as far as there is one: a thread of the first process that sleeps until the
//! clocks in the shared page are to move on, or until a timer is due if that is earlier.

use std::{
    sync::atomic::{AtomicU32, AtomicU64, Ordering::*},
    time::{Duration, Instant},
};

use crate::{
    boot,
    kernel::{kernel, me, uptime},
    lock::Bell,
    ob::{Tables, tables},
};

/// How often the clocks move on, in units of 100 ns: usually, and at most if a process asks.
pub const COARSEST: u32 = 156_250;
pub const FINEST: u32 = 10_000;

pub struct Ticker {
    bell: Bell,
    /// Uptime until which the thread sleeps; 0 while it is awake, and will look at what is due.
    planned: AtomicU64,
    every: AtomicU32,
}
impl Default for Ticker {
    fn default() -> Self {
        Ticker { bell: Bell::default(), planned: AtomicU64::new(0), every: AtomicU32::new(COARSEST) }
    }
}
impl Ticker {
    pub fn every(&self) -> u32 {
        self.every.load(Acquire)
    }

    /// Notes in `due`, one of those the thread looks at, that there is something to do then.
    pub fn expect(&self, due: &AtomicU64, when: u64) {
        // Either this thread sees what is planned or the other one what is due.
        due.fetch_min(when, SeqCst);
        if when < self.planned.load(SeqCst) {
            self.bell.ring();
        }
    }

    fn sleep(&self) {
        let (n, now) = (self.bell.count(), uptime());
        let next = |every: u32| (now / u64::from(every) + 1) * u64::from(every);
        // The tick count goes by the coarsest, whatever the others do.
        let clocks = next(self.every()).min(next(COARSEST));
        self.planned.store(clocks, SeqCst);
        let k = kernel();
        let until = clocks.min(k.next_timer.load(SeqCst)).min(k.trace_due.load(SeqCst));
        self.planned.store(until, SeqCst);
        let left = Duration::from_nanos(until.saturating_sub(now) * 100);
        self.bell.sleep(n, Some(Instant::now() + left));
        self.planned.store(0, SeqCst);
    }

    pub fn run(&self) -> ! {
        loop {
            self.sleep();
            // Before the timers: who is woken by one finds that it is time.
            boot::tick();
            crate::nt::etw::tick();
            crate::gpu::owned::tick();
            if kernel().next_timer.load(Acquire) <= uptime() {
                tables().run_timers();
            }
        }
    }

    /// Goes by the finest that a process asks for.
    pub fn settle(&self, t: &Tables) -> u32 {
        let asked = t.processes.values().map(|p| p.resolution.load(Acquire)).filter(|r| *r != 0);
        let every = asked.min().unwrap_or(COARSEST);
        if every < self.every.swap(every, AcqRel) {
            self.bell.ring();
        }
        every
    }
}

/// What the calling process asks for; 0 is nothing. Returns what it asked for before.
pub fn ask(every: u32) -> u32 {
    let every = if every == 0 { 0 } else { every.clamp(FINEST, COARSEST) };
    let before = me().resolution.swap(every, AcqRel);
    kernel().ticker.settle(&tables());
    before
}

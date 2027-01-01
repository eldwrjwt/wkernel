//! Follows a thread instruction by instruction and logs the functions it calls and what they
//! return; for finding out why a program does not do what it should.
use crate::{arch::{Frame, Step}, boot, kernel};
use std::sync::atomic::{AtomicU32, Ordering::*};

/// The thread of this process that is followed.
static WHO: AtomicU32 = AtomicU32::new(0);
/// Which kind of instruction the thread did last.
static LAST: AtomicU32 = AtomicU32::new(0);
static DEPTH: AtomicU32 = AtomicU32::new(40);
static STEPS: AtomicU32 = AtomicU32::new(0);

const MOST: u32 = 20_000_000;

pub fn begin(f: &mut Frame) {
    if WHO.compare_exchange(0, kernel::tid(), AcqRel, Acquire).is_ok() {
        crate::log::line(format_args!("follow [{:x}]\n", kernel::tid()));
        f.set_step(true);
    }
}

/// Handles a trap after a step. Says whether it was one of these.
pub fn step(f: &mut Frame) -> bool {
    if WHO.load(Acquire) != kernel::tid() {
        return false;
    }
    let depth = DEPTH.load(Relaxed);
    match LAST.load(Relaxed) {
        1 => {
            DEPTH.store(depth + 1, Relaxed);
            // What ntdll does by itself is of little interest.
            if !boot::in_ntdll(f.caller()) {
                let pad = depth.saturating_sub(20) as usize;
                crate::log::line(format_args!("follow {:pad$}{} ({})\n", "", boot::symbol(f.pc()), f.arguments()));
            }
        }
        2 => {
            DEPTH.store(depth.saturating_sub(1), Relaxed);
            if !boot::in_ntdll(f.pc()) {
                let pad = depth.saturating_sub(21) as usize;
                crate::log::line(format_args!("follow {:pad$}= {:x}\n", "", f.ret()));
            }
        }
        3 if !boot::in_ntdll(f.pc()) => {
            let pad = depth.saturating_sub(21) as usize;
            crate::log::line(format_args!("follow {:pad$}-> {} ({})\n", "", boot::symbol(f.pc()), f.arguments()));
        }
        _ => {}
    }
    LAST.store(match f.next() { Step::Call => 1, Step::Return => 2, Step::Jump => 3, Step::Other => 0 }, Relaxed);
    f.set_step(STEPS.fetch_add(1, Relaxed) < MOST);
    true
}

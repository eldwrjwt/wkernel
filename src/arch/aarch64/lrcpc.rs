//! Which loads that are ordered after stores of release the guest is told that the processor has.
//! Level 1 (FEAT_LRCPC) is `ldapr`, level 2 adds `ldapur` with an offset. Translators of x86 code
//! use them for nearly every load. Some processors have both but let only `ldapr` go before an
//! earlier store: after a store of release their `ldapur` waits until that is done, and translated
//! programs run at half the speed. There we tell of level 1 only. That is less than the processor
//! has, but all of it is there. It is measured, as no register tells.
//!
//! The registry is where Windows' translators and libraries look. A program that reads the register
//! itself, which ends with an exception on Windows, gets the host's own value from Linux.
use std::{
    arch::asm,
    hint::black_box,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::Instant,
};

/// ID_AA64ISAR1_EL1, as `identity` numbers it, and where the level is in it.
pub const REGISTER: u16 = 0x4031;
const SHIFT: u32 = 20;

static HOST: AtomicBool = AtomicBool::new(false);
/// The guest hears of the host's level, whatever it costs.
pub fn tell_host_level() {
    HOST.store(true, Relaxed)
}

/// The level to tell of, if the host has `host`, and the two loads take so long after a store.
fn level(host: u64, ldapr: u64, ldapur: u64) -> u64 {
    if host >= 2 && ldapur >= 4 * ldapr.max(1) { 1 } else { host }
}

/// Nanoseconds for a thousand pairs of a store and a load from another line: with `ldapr`, `ldapur`.
fn measure() -> (u64, u64) {
    #[repr(align(128))]
    struct Lines([u64; 32]);
    let mut lines = Lines([0; 32]);
    let at = black_box(&raw mut lines.0).cast::<u64>();
    macro_rules! time {
        ($load:literal) => {{
            let from = Instant::now();
            for _ in 0..1000 {
                unsafe { asm!("stlr x0, [x2]", concat!(".inst ", $load), in("x0") 0u64, out("x1") _, in("x2") at, in("x3") at.add(8), options(nostack)) };
            }
            from.elapsed().as_nanos() as u64
        }};
    }
    // The best of some rounds, as others may have had the processor in between.
    (0..8).fold((u64::MAX, u64::MAX), |best, _| {
        // ldapr x1, [x3] and ldapur x1, [x2, #64]
        (best.0.min(time!("0xF8BFC061")), best.1.min(time!("0xD9440041")))
    })
}

/// What the guest sees of that register. Found out once, in the first process.
pub fn shown(register: u64) -> u64 {
    static LEVEL: OnceLock<u64> = OnceLock::new();
    let host = register >> SHIFT & 15;
    let told = *LEVEL.get_or_init(|| {
        if host < 2 || HOST.load(Relaxed) {
            return host;
        }
        let (ldapr, ldapur) = measure();
        let told = level(host, ldapr, ldapur);
        crate::say!("wkernel: after a store of release 1000 ldapr take {ldapr} ns, 1000 ldapur {ldapur} ns: programs are told of LRCPC level {told}, the host has {host}");
        told
    });
    register & !(15 << SHIFT) | told << SHIFT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_slow_second_level_is_left_out() {
        assert_eq!(level(2, 300, 4750), 1);
        assert_eq!(level(3, 300, 4750), 1);
        assert_eq!(level(2, 300, 1200), 1);
        assert_eq!(level(2, 300, 1199), 2);
        assert_eq!(level(3, 300, 300), 3);
        // Both slow: nothing is won.
        assert_eq!(level(2, 4750, 4800), 2);
        // A clock that did not move.
        assert_eq!(level(2, 0, 0), 2);
        // What the host does not have is not told of.
        assert_eq!(level(1, 300, 4750), 1);
        assert_eq!(level(0, 300, 4750), 0);
    }

    #[test]
    fn nothing_else_in_the_register_changes() {
        let was = 0x0011_1100_1121_1012;
        let now = shown(was);
        assert_eq!(now & !(15 << SHIFT), was & !(15 << SHIFT));
        assert!([1, 2].contains(&(now >> SHIFT & 15)));
        // The same at every look.
        assert_eq!(shown(was), now);
    }
}

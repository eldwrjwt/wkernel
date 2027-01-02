//! Identifiers made of the time and a node, which the RPC library makes from ranges of time that
//! the kernel gives out.
use super::{Handler, put, token::{effective, sid}};
use crate::{kernel::kernel, status::*, vm};

/// In units of 100 ns: how much is given out at once, and how far back it starts, so that there is
/// some left for many that ask at the same time.
const RANGE: u64 = 10_000;
const BEHIND: u64 = 10_000_000;

#[derive(Default)]
pub struct State {
    /// Up to where the time was given out.
    end: u64,
    /// Random at first, and another one when the clock was set back.
    sequence: Option<u32>,
    node: Option<[u8; 6]>,
}

impl State {
    /// The start of the next range. None while the time for it has not come.
    fn next(&mut self, now: u64) -> Option<u64> {
        if self.end > now {
            self.sequence = self.sequence.map(|s| s.wrapping_add(1));
            self.end = 0;
        }
        let start = self.end.max(now.saturating_sub(BEHIND));
        if start + RANGE > now {
            return None;
        }
        self.end = start + RANGE;
        Some(start)
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut r = [0; N];
    let n = unsafe { libc::getrandom(r.as_mut_ptr().cast(), N, 0) };
    assert!(n == N as isize, "the host has no random numbers");
    r
}

pub const TABLE: &[(&str, Handler)] = &[
    // The time, how much of it, the sequence, the node.
    ("NtAllocateUuids", |cx| {
        let now = crate::fs::nt_time(std::time::SystemTime::now());
        let mut s = kernel().uuids.lock();
        let _ = s.sequence.get_or_insert_with(|| u32::from_le_bytes(random()));
        // The bit for groups marks a node that is no address of a network card.
        let node = *s.node.get_or_insert_with(|| {
            let mut n: [u8; 6] = random();
            n[0] |= 1;
            n
        });
        let (start, sequence) = (s.next(now).ok_or(RETRY)?, s.sequence.unwrap_or_default());
        drop(s);
        put(cx.a(0), start);
        put(cx.a(1), RANGE as u32);
        put(cx.a(2), sequence);
        put(cx.a(3), node);
        Ok(if node[0] & 1 != 0 { UUID_LOCAL_ONLY } else { SUCCESS })
    }),
    ("NtSetUuidSeed", |cx| {
        if effective().user != sid(5, &[18]) {
            return Err(ACCESS_DENIED);
        }
        kernel().uuids.lock().node = Some(unsafe { vm::read(cx.a(0)) });
        Ok(SUCCESS)
    }),
];

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_time_is_given_out_twice() {
        let mut s = State { sequence: Some(7), ..Default::default() };
        let now = 50 * BEHIND;
        assert_eq!((s.next(now), s.next(now)), (Some(now - BEHIND), Some(now - BEHIND + RANGE)));
        // Until all of it up to now is used.
        let rest = (0..).take_while(|_| s.next(now).is_some()).count() as u64;
        assert_eq!((rest + 2, s.end), (BEHIND / RANGE, now));
        assert_eq!((s.next(now + RANGE), s.sequence), (Some(now), Some(7)));
        // A clock that was set back gives times that were there before.
        assert_eq!((s.next(now / 2), s.sequence), (Some(now / 2 - BEHIND), Some(8)));
    }
}

//! Atomic changes of memory across a boundary of 16 bytes. The processor has none, but x86 does
//! with its `lock` prefix, and so the translators ask the system: with a `brk` of its own for each
//! size, which goes on behind it with the old value.
use super::{Frame, wk_cas8};
use crate::{guard::guarded, lock::Mutex, status::Status, vm};

/// Who changes such a place has this. An ordinary atomic change of one half may still come in
/// between, and then it is done anew; only who reads without one can see half of it.
static ONE: Mutex<()> = Mutex::new(());

/// What becomes of a value: its bits are cleared, flipped and added to; or it is replaced, if it
/// is the expected one.
#[derive(Clone, Copy)]
enum Change {
    Calculate { clear: u64, flip: u64, add: u64 },
    Replace { expected: u64, by: u64 },
}
impl Change {
    fn of(&self, old: u64) -> Option<u64> {
        match *self {
            Change::Calculate { clear, flip, add } => Some(((old & !clear) ^ flip).wrapping_add(add)),
            Change::Replace { expected, by } => (old == expected).then_some(by),
        }
    }
}

/// Changes `size` bytes at `at`, of which there are at most 8, and returns what was there.
/// # Safety
/// Whatever is there may be overwritten.
unsafe fn change(at: u64, size: u32, how: Change) -> u64 {
    let (low, shift) = (at & !7, (at & 7) * 8);
    let mask = u128::from(u64::MAX >> (64 - size * 8)) << shift;
    let (mask, high) = ([mask as u64, (mask >> 64) as u64], low + 8);
    let _one = ONE.lock();
    loop {
        let old: [u64; 2] = unsafe { [vm::read(low), if mask[1] != 0 { vm::read(high) } else { 0 }] };
        let all = u128::from(old[0]) | u128::from(old[1]) << 64;
        let value = (all >> shift) as u64 & (u64::MAX >> (64 - size * 8));
        // What is not as expected is written as it is: that fails as well where it must not be written.
        let new = u128::from(how.of(value).unwrap_or(value)) << shift;
        let new = [0, 1].map(|i| old[i] & !mask[i] | (new >> (64 * i)) as u64 & mask[i]);
        if unsafe { wk_cas8(low, old[0], new[0]) } != old[0] {
            continue;
        }
        if mask[1] == 0 || unsafe { wk_cas8(high, old[1], new[1]) } == old[1] {
            return value;
        }
        // Takes back the first half, unless it has been written since.
        let mut is = new[0];
        while (is ^ new[0]) & mask[0] == 0 {
            let seen = unsafe { wk_cas8(low, is, is & !mask[0] | old[0] & mask[0]) };
            if seen == is {
                break;
            }
            is = seen;
        }
    }
}

impl Frame {
    /// Does what a `brk` for `size` bytes asks for. If the memory cannot be written, where and why.
    pub fn change_across(&mut self, size: u32) -> Result<(), (Status, u64)> {
        let [at, kind, operand, flip, clear] = [0, 1, 2, 3, 4].map(|i| self.x(i));
        let how = match kind {
            1 => Change::Replace { expected: flip, by: operand },
            _ => Change::Calculate { clear, flip, add: operand },
        };
        // Both halves can be written, or nothing is.
        let next = (at & !7) + 8;
        for part in [Some(at), (at + u64::from(size) > next).then_some(next)].into_iter().flatten() {
            guarded(|| unsafe { vm::probe(part, 1) }).map_err(|s| (s, part))?;
        }
        let old = guarded(|| unsafe { change(at, size, how) }).map_err(|s| (s, at))?;
        self.set_x(0, old);
        self.set_pc(self.pc() + 4);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(16))]
    struct Line([u8; 48]);

    #[test]
    fn across_the_boundary() {
        let mut m = Line([0xEE; 48]);
        let add = |n| Change::Calculate { clear: 0, flip: 0, add: n };
        for (size, at) in [(2u32, 15u64), (4, 13), (4, 15), (8, 9), (8, 12), (8, 15), (4, 4), (8, 16), (2, 6)] {
            let all = u64::MAX >> (64 - size * 8);
            let p = m.0.as_ptr() as u64 + at;
            let v = 0x8877_6655_4433_2211 & all;
            let put = Change::Calculate { clear: u64::MAX, flip: 0, add: v };
            let is = |v: u64| {
                let b = unsafe { std::slice::from_raw_parts(p as *const u8, size as usize) };
                assert_eq!(b, &v.to_le_bytes()[..size as usize], "{size} at {at}");
            };
            unsafe {
                assert_eq!(change(p, size, put), 0xEEEE_EEEE_EEEE_EEEE & all);
                is(v);
                // A sum loses what does not fit.
                assert_eq!(change(p, size, add(all)), v);
                is(v - 1);
                assert_eq!(change(p, size, Change::Calculate { clear: 0xF0, flip: 0xF0, add: 0 }), v - 1);
                is(v - 1 | 0xF0);
                assert_eq!(change(p, size, Change::Replace { expected: 5, by: 6 }), v - 1 | 0xF0);
                is(v - 1 | 0xF0);
                assert_eq!(change(p, size, Change::Replace { expected: v - 1 | 0xF0, by: 6 }), v - 1 | 0xF0);
                is(6);
            }
            let own = at as usize..(at + u64::from(size)) as usize;
            assert!(m.0.iter().enumerate().all(|(i, b)| own.contains(&i) || *b == 0xEE), "{size} at {at}");
            m.0 = [0xEE; 48];
        }
    }

    /// None of the changes is lost, also not with others that change one half.
    #[test]
    fn by_many_at_once() {
        let m = Line([0; 48]);
        let p = m.0.as_ptr() as u64;
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..20000 {
                        unsafe { change(p + 12, 8, Change::Calculate { clear: 0, flip: 0, add: 0x1_0000_0001 }) };
                    }
                });
            }
            s.spawn(|| {
                let other = unsafe { &*((p + 8) as *const std::sync::atomic::AtomicU32) };
                for _ in 0..20000 {
                    other.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
        });
        assert_eq!(unsafe { ((p + 8) as *const [u32; 3]).read_volatile() }, [20000, 80000, 80000]);
    }
}

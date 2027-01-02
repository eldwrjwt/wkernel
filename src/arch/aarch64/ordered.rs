//! Loads and stores that are ordered with others and cross a boundary of 16 bytes. Translators use
//! them for all that x86 does in order. Where the processor can do that like any other access,
//! Windows has it do so (nAA in SCTLR_EL1, which needs FEAT_LSE2), and a translator does not expect
//! an exception. Linux leaves that off, so they fault, and are carried out here.
use super::{super::Load, Frame};
use crate::{guard::guarded, status::Status, vm};
use std::{
    sync::{
        LazyLock,
        atomic::{Ordering::SeqCst, fence},
    },
};

/// Whether the processor could do it.
static CAN: LazyLock<bool> = LazyLock::new(|| unsafe { libc::getauxval(libc::AT_HWCAP) } & libc::HWCAP_USCAT != 0);

/// What a fault is for: the register, the offset to the base, and whether it is a store.
type Ordered = (Load, i64, bool);

/// Decodes such an instruction for more than a byte, which cannot cross anything.
fn decode(i: u32) -> Option<Ordered> {
    let size = 1 << (i >> 30);
    let (kind, offset) = match i & 0x3FFF_FC00 {
        0x089F_FC00 => (0, 0),               // stlr
        0x08DF_FC00 | 0x38BF_C000 => (1, 0), // ldar, ldapr
        // stlur, ldapur and those that extend the sign
        _ if i & 0x3F20_0C00 == 0x1900_0000 => (i >> 22 & 3, i64::from((i << 11) as i32 >> 23)),
        _ => return None,
    };
    if size == 1 || kind > 1 && size == 8 || kind == 3 && size == 4 {
        return None;
    }
    let width = if size == 8 || kind == 2 { 8 } else { 4 };
    Some((Load { to: (i & 31) as usize, size, width, signed: kind > 1, len: 4 }, offset, kind == 0))
}

impl Frame {
    /// At a fault for an address that is not aligned: carries out such a load or store, or says why
    /// and where the memory cannot be accessed. `refuse` can say so for a store before. `None` for the
    /// others, which are exclusive or atomic and want their alignment from every processor.
    pub fn finish_ordered(&mut self, refuse: impl Fn(u64) -> Option<Status>) -> Option<Result<(), (Status, u64)>> {
        let i = guarded(|| unsafe { vm::read::<u32>(self.pc()) }).ok().filter(|_| *CAN)?;
        let (l, offset, store) = decode(i)?;
        let base = (i >> 5 & 31) as usize;
        let at = if base == 31 { self.sp() } else { self.x(base) }.wrapping_add_signed(offset);
        let last = at.wrapping_add(u64::from(l.size) - 1);
        // The first byte, and that of another page.
        let parts = [Some(at), (at / vm::PAGE != last / vm::PAGE).then_some(last & !(vm::PAGE - 1))];
        for part in parts.into_iter().flatten() {
            let refused = if store { refuse(part) } else { None };
            let there = || unsafe { if store { vm::probe(part, 1) } else { _ = vm::read::<u8>(part) } };
            if let Err(s) = refused.map_or_else(|| guarded(there), Err) {
                return Some(Err((s, part)));
            }
        }
        Some(guarded(|| unsafe { self.carry_out(&l, at, store) }).map_err(|s| (s, at)))
    }

    /// Plain accesses may cross the boundary.
    unsafe fn carry_out(&mut self, l: &Load, at: u64, store: bool) {
        let old = if l.to == 31 { 0 } else { self.x(l.to) };
        fence(SeqCst);
        let v = unsafe {
            match (store, l.size) {
                (true, 2) => (vm::write(at, old as u16), old).1,
                (true, 4) => (vm::write(at, old as u32), old).1,
                (true, _) => (vm::write(at, old), old).1,
                (_, 2) => vm::read::<u16>(at).into(),
                (_, 4) => vm::read::<u32>(at).into(),
                _ => vm::read::<u64>(at),
            }
        };
        fence(SeqCst);
        if !store && l.to != 31 {
            self.set_x(l.to, l.result(v, 0));
        }
        self.set_pc(self.pc() + 4);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instructions() {
        let l = |to, size, width, signed| Load { to, size, width, signed, len: 4 };
        for (i, is) in [
            (0x9940_12A0, (l(0, 4, 4, false), 1, false)),   // ldapur w0, [x21, #1]
            (0xD95F_8399, (l(25, 8, 8, false), -8, false)), // ldapur x25, [x28, #-8]
            (0x9980_0041, (l(1, 4, 8, true), 0, false)),    // ldapursw x1, [x2]
            (0x59C0_0041, (l(1, 2, 4, true), 0, false)),    // ldapursh w1, [x2]
            (0x9900_433B, (l(27, 4, 4, false), 4, true)),   // stlur w27, [x25, #4]
            (0xF8BF_C041, (l(1, 8, 8, false), 0, false)),   // ldapr x1, [x2]
            (0x889F_FC41, (l(1, 4, 4, false), 0, true)),    // stlr w1, [x2]
            (0x48DF_FC41, (l(1, 2, 4, false), 0, false)),   // ldarh w1, [x2]
        ] {
            assert_eq!(decode(i), Some(is), "{i:x}");
        }
        // ldapurb w0, [x21]; ldadd w1, w2, [x3]; ldaxr x2, [x0]; ldr w0, [x21]; ldur w0, [x21, #1]; ldr x0, [x1, x2]
        for i in [0x1940_02A0, 0xB821_0062, 0xC85F_FC02, 0xB940_02A0, 0xB840_12A0, 0xF862_6820] {
            assert!(decode(i).is_none(), "{i:x}");
        }
    }
}

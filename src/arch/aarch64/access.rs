//! Accesses to memory that may not be there; see the x86-64 ones. They do not touch x30, so a
//! fault can be made into a call from where the function was called here as well.
use super::super::Load;
use super::Frame;
use crate::vm;
use std::arch::global_asm;

global_asm!(
    r#"
    .text
    .globl wk_get1, wk_get2, wk_get4, wk_get8, wk_put1, wk_put2, wk_put4, wk_put8, wk_swap8, wk_cas8, wk_touch, wk_copy, wk_fill, wk_flush
    .hidden wk_get1, wk_get2, wk_get4, wk_get8, wk_put1, wk_put2, wk_put4, wk_put8, wk_swap8, wk_cas8, wk_touch, wk_copy, wk_fill, wk_flush
    .globl wk_access, wk_access_end, wk_refused
    .hidden wk_access, wk_access_end, wk_refused
    .balign 64
wk_access:
    .cfi_startproc
wk_get1:
    ldrb w0, [x0]
    ret
wk_get2:
    ldrh w0, [x0]
    ret
wk_get4:
    ldr w0, [x0]
    ret
wk_get8:
    ldr x0, [x0]
    ret
wk_put1:
    strb w1, [x0]
    ret
wk_put2:
    strh w1, [x0]
    ret
wk_put4:
    str w1, [x0]
    ret
wk_put8:
    str x1, [x0]
    ret
wk_swap8:
    ldaxr x2, [x0]
    stlxr w3, x1, [x0]
    cbnz w3, wk_swap8
    mov x0, x2
    ret
wk_cas8:                                // At, old, new. Returns what was there.
    ldaxr x3, [x0]
    cmp x3, x1
    b.ne 1f
    stlxr w4, x2, [x0]
    cbnz w4, wk_cas8
1:  mov x0, x3
    ret
wk_touch:                               // Writes what is there, whoever else writes.
    ldaxrb w2, [x0]
    stlxrb w3, w2, [x0]
    cbnz w3, wk_touch
    ret
wk_copy:                                // To, from, length.
    subs x2, x2, #16
    b.lo 2f
1:  ldp x3, x4, [x1], #16
    stp x3, x4, [x0], #16
    subs x2, x2, #16
    b.hs 1b
2:  ands x2, x2, #15
    b.eq 4f
3:  ldrb w3, [x1], #1
    strb w3, [x0], #1
    subs x2, x2, #1
    b.ne 3b
4:  ret
wk_fill:                                // To, length.
    subs x1, x1, #16
    b.lo 2f
1:  stp xzr, xzr, [x0], #16
    subs x1, x1, #16
    b.hs 1b
2:  ands x1, x1, #15
    b.eq 4f
3:  strb wzr, [x0], #1
    subs x1, x1, #1
    b.ne 3b
4:  ret
wk_flush:                               // From, to, sizes of the lines for data and for code.
    sub x4, x2, #1
    bic x4, x0, x4
1:  dc cvau, x4
    add x4, x4, x2
    cmp x4, x1
    b.lo 1b
    dsb ish
    sub x4, x3, #1
    bic x4, x0, x4
2:  ic ivau, x4
    add x4, x4, x3
    cmp x4, x1
    b.lo 2b
    dsb ish
    isb
    ret
    .cfi_endproc
wk_access_end:

    // As if called in place of the access; the arguments are there already.
    .balign 16
wk_refused:
    .cfi_startproc
    stp x29, x30, [sp, #-16]!
    .cfi_def_cfa_offset 16
    .cfi_offset x29, -16
    .cfi_offset x30, -8
    bl {refused}
    brk 1
    .cfi_endproc
"#,
    refused = sym crate::guard::refused,
);

unsafe extern "C" {
    pub(super) fn wk_cas8(at: u64, old: u64, new: u64) -> u64;
    fn wk_access();
    fn wk_access_end();
    fn wk_refused();
}

/// Whether the code at `pc` is one of the accesses.
pub fn is_access(pc: u64) -> bool {
    (wk_access as *const () as u64..wk_access_end as *const () as u64).contains(&pc)
}

/// Decodes a load of a general register, other than those that change the base. Others are none.
pub fn load(i: u32) -> Option<Load> {
    // An offset in the instruction, scaled or not, or in a register.
    let plain = i & 0x3F00_0000 == 0x3900_0000 || matches!(i & 0x3F20_0C00, 0x3800_0000 | 0x3820_0800);
    let (size, kind) = (1 << (i >> 30), i >> 22 & 3);
    // A store, a hint, and what does not exist.
    if !plain || kind == 0 || kind > 1 && size == 8 || kind == 3 && size == 4 {
        return None;
    }
    let width = if size == 8 || kind == 2 { 8 } else { 4 };
    Some(Load { to: (i & 31) as usize, size, width, signed: kind > 1, len: 4 })
}

impl Frame {
    /// Ends the access that faulted; its caller is unwound with a status.
    pub fn refuse(&mut self, status: u32, kind: u64, at: u64) {
        self.set_x(0, status.into());
        self.set_x(1, kind);
        self.set_x(2, at);
        self.set_pc(wk_refused as *const () as u64);
    }
}

impl Frame {
    /// Carries out the load that faulted, as if `from` were where it reads.
    pub fn load_from(&mut self, from: u64) -> bool {
        let pc = self.pc();
        let Some(l) = load(unsafe { vm::read(pc) }) else { return false };
        let mut b = [0; 8];
        unsafe { std::ptr::copy_nonoverlapping(from as *const u8, b.as_mut_ptr(), l.size as usize) };
        if l.to != 31 {
            self.set_x(l.to, l.result(u64::from_le_bytes(b), 0));
        }
        self.set_pc(pc + l.len);
        true
    }
}

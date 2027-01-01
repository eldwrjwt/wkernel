//! Accesses to memory that may not be there. They are functions that touch nothing but their
//! arguments' registers, so that a fault in one can be made into a call to `wk_refused` from
//! where the function was called; and since they are called, the compiler has made provision for
//! being unwound there.
use super::super::Load;
use super::{Context, Frame};
use crate::vm;
use libc::*;
use std::arch::global_asm;

global_asm!(
    r#"
    .text
    .globl wk_get1, wk_get2, wk_get4, wk_get8, wk_put1, wk_put2, wk_put4, wk_put8, wk_swap8, wk_touch, wk_copy, wk_fill
    .hidden wk_get1, wk_get2, wk_get4, wk_get8, wk_put1, wk_put2, wk_put4, wk_put8, wk_swap8, wk_touch, wk_copy, wk_fill
    .globl wk_access, wk_access_end, wk_refused
    .hidden wk_access, wk_access_end, wk_refused
    .balign 64
wk_access:
    .cfi_startproc
wk_get1:
    movzx eax, byte ptr [rdi]
    ret
    .balign 8
wk_get2:
    movzx eax, word ptr [rdi]
    ret
    .balign 8
wk_get4:
    mov eax, [rdi]
    ret
    .balign 8
wk_get8:
    mov rax, [rdi]
    ret
    .balign 8
wk_put1:
    mov [rdi], sil
    ret
    .balign 8
wk_put2:
    mov [rdi], si
    ret
    .balign 8
wk_put4:
    mov [rdi], esi
    ret
    .balign 8
wk_put8:
    mov [rdi], rsi
    ret
    .balign 8
wk_swap8:
    mov rax, rsi
    xchg [rdi], rax
    ret
    .balign 8
wk_touch:                               // Writes what is there, whoever else writes.
    lock or byte ptr [rdi], 0
    ret
    // To, from, length. Strings of bytes only pay from some length on.
    .balign 16
wk_copy:
    mov rcx, rdx
    cmp rdx, 256
    jae 5f
    shr rcx, 3
    jz 2f
1:  mov rax, [rsi]
    mov [rdi], rax
    add rsi, 8
    add rdi, 8
    dec rcx
    jnz 1b
2:  and edx, 7
    jz 4f
3:  mov al, [rsi]
    mov [rdi], al
    inc rsi
    inc rdi
    dec edx
    jnz 3b
4:  ret
5:  rep movsb
    ret
    // To, length.
    .balign 16
wk_fill:
    mov rcx, rsi
    xor eax, eax
    rep stosb
    ret
    .cfi_endproc
wk_access_end:

    // As if called in place of the access; the arguments are there already.
    .balign 16
wk_refused:
    .cfi_startproc
    sub rsp, 8
    .cfi_adjust_cfa_offset 8
    call {refused}
    ud2
    .cfi_endproc
"#,
    refused = sym crate::guard::refused,
);

unsafe extern "C" {
    fn wk_access();
    fn wk_access_end();
    fn wk_refused();
}

/// Whether the code at `pc` is one of the accesses.
pub fn is_access(pc: u64) -> bool {
    (wk_access as *const () as u64..wk_access_end as *const () as u64).contains(&pc)
}

impl Frame {
    /// Ends the access that faulted; its caller is unwound with a status.
    pub fn refuse(&mut self, status: u32, kind: u64, at: u64) {
        self.set_reg(REG_RDI, status.into());
        self.set_reg(REG_RSI, kind);
        self.set_reg(REG_RDX, at);
        self.set_reg(REG_RIP, wk_refused as *const () as u64);
    }
}

/// Decodes a load of a general register. Others are none.
pub fn load(code: &[u8; 15]) -> Option<Load> {
    let short = code[0] == 0x66;
    let mut p = usize::from(short);
    let rex = if code[p] & 0xF0 == 0x40 { code[p] } else { 0 };
    p += usize::from(rex != 0);
    let full = if rex & 8 != 0 { 8 } else if short { 2 } else { 4 };
    let (size, width, signed) = match code[p..p + 2] {
        // To the accumulator, from an address in the instruction.
        [0xA0, _] => return Some(Load { to: 0, size: 1, width: 1, signed: false, len: p as u64 + 9 }),
        [0xA1, _] => return Some(Load { to: 0, size: full, width: full, signed: false, len: p as u64 + 9 }),
        [0x8A, _] => (1, 1, false),
        [0x8B, _] => (full, full, false),
        [0x63, _] => (4, full, true),
        [0x0F, 0xB6] => (1, full, false),
        [0x0F, 0xB7] => (2, full, false),
        [0x0F, 0xBE] => (1, full, true),
        [0x0F, 0xBF] => (2, full, true),
        _ => return None,
    };
    p += if code[p] == 0x0F { 2 } else { 1 };
    let (form, mut base) = (code[p] >> 6, code[p] & 7);
    let to = usize::from(code[p] >> 3 & 7 | (rex & 4) << 1);
    // ah, ch, dh and bh are no registers of their own.
    if form == 3 || width == 1 && rex == 0 && to >= 4 {
        return None;
    }
    p += 1;
    if base == 4 {
        base = code[p] & 7;
        p += 1;
    }
    p += match form {
        1 => 1,
        2 => 4,
        _ if base == 5 => 4,
        _ => 0,
    };
    Some(Load { to, size, width, signed, len: p as u64 })
}

impl Frame {
    /// Carries out the load that faulted, as if `from` were where it reads.
    pub fn load_from(&mut self, from: u64) -> bool {
        // gregs by the processor's numbers of the registers
        const NUMBERS: [i32; 16] = [
            REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RSP, REG_RBP, REG_RSI, REG_RDI, REG_R8, REG_R9, REG_R10, REG_R11, REG_R12, REG_R13,
            REG_R14, REG_R15,
        ];
        let pc = self.pc();
        let Some(l) = load(&unsafe { vm::read(pc) }) else { return false };
        let mut b = [0; 8];
        unsafe { std::ptr::copy_nonoverlapping(from as *const u8, b.as_mut_ptr(), l.size as usize) };
        let v = l.result(u64::from_le_bytes(b), self.reg(NUMBERS[l.to]));
        self.set_reg(NUMBERS[l.to], v);
        self.set_pc(pc + l.len);
        true
    }
}

/// The state in which a driver called a function of ours, from what an unwinder knows:
/// registers by their number in debug information. Those for floating point that a function keeps
/// are not among them.
pub fn caller(pc: u64, sp: u64, register: impl Fn(i32) -> u64) -> Context {
    let mut c = Context::zero();
    // rbx, rbp, rsi, rdi, r12-r15
    for (at, r) in [(0x90, 3), (0xA0, 6), (0xA8, 4), (0xB0, 5), (0xD8, 12), (0xE0, 13), (0xE8, 14), (0xF0, 15)] {
        c.set(at, register(r));
    }
    c.set(super::CTX_FLAGS, 0x10_000B | 0x1F80 << 32);
    c.set(0x40, 0x202 << 32);
    c.set(0x98, sp);
    c.set_pc(pc);
    c.0[super::CTX_FLTSAVE..][..2].copy_from_slice(&0x27Fu16.to_le_bytes());
    c.0[super::CTX_FLTSAVE + 24..][..4].copy_from_slice(&0x1F80u32.to_le_bytes());
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads() {
        let decode = |b: &[u8]| {
            let mut c = [0xCC; 15];
            c[..b.len()].copy_from_slice(b);
            load(&c).map(|l| (l.to, l.size, l.width, l.signed, l.len as usize == b.len()))
        };
        // mov rax, [rax]; mov rcx, [rbx]; mov r9d, [rsp+8]; mov r8, [r13+0]; mov ax, [rcx+disp32]
        assert_eq!(decode(&[0x48, 0x8B, 0x00]), Some((0, 8, 8, false, true)));
        assert_eq!(decode(&[0x48, 0x8B, 0x0B]), Some((1, 8, 8, false, true)));
        assert_eq!(decode(&[0x44, 0x8B, 0x4C, 0x24, 8]), Some((9, 4, 4, false, true)));
        assert_eq!(decode(&[0x4D, 0x8B, 0x45, 0]), Some((8, 8, 8, false, true)));
        assert_eq!(decode(&[0x66, 0x8B, 0x81, 1, 2, 3, 4]), Some((0, 2, 2, false, true)));
        // mov rax, [address]; mov al, [address]
        assert_eq!(decode(&[0x48, 0xA1, 0x20, 3, 0, 0, 0x80, 0xF7, 0xFF, 0xFF]), Some((0, 8, 8, false, true)));
        assert_eq!(decode(&[0xA0, 0xD4, 2, 0, 0, 0x80, 0xF7, 0xFF, 0xFF]), Some((0, 1, 1, false, true)));
        // movzx eax, word [rdx+4]; movsx rsi, byte [rdi]; movsxd rax, [rax+rcx*4+disp32]; mov ecx, [rcx*4+disp32]
        assert_eq!(decode(&[0x0F, 0xB7, 0x42, 4]), Some((0, 2, 4, false, true)));
        assert_eq!(decode(&[0x48, 0x0F, 0xBE, 0x37]), Some((6, 1, 8, true, true)));
        assert_eq!(decode(&[0x48, 0x63, 0x84, 0x88, 1, 2, 3, 4]), Some((0, 4, 8, true, true)));
        assert_eq!(decode(&[0x8B, 0x0C, 0x8D, 1, 2, 3, 4]), Some((1, 4, 4, false, true)));
        // mov ah, [rax]; mov [rax], rax; mov rax, rcx; cmp [rax], rcx
        assert_eq!(decode(&[0x8A, 0x20]), None);
        assert_eq!(decode(&[0x48, 0x89, 0x00]), None);
        assert_eq!(decode(&[0x48, 0x8B, 0xC1]), None);
        assert_eq!(decode(&[0x48, 0x39, 0x08]), None);
    }

    /// As a driver's fault has it done: the registers and the next instruction.
    #[test]
    fn carried_out() {
        let mut u: ucontext_t = unsafe { std::mem::zeroed() };
        let mut code = [0xCCu8; 24];
        code[..4].copy_from_slice(&[0x4C, 0x8B, 0x48, 0x20]);
        let page = 0x1234_5678_9ABC_DEF0u64;
        u.uc_mcontext.gregs[REG_RIP as usize] = code.as_ptr() as i64;
        let mut f = unsafe { Frame::new((&raw mut u).cast()) };
        assert!(f.load_from(&raw const page as u64));
        assert_eq!((f.reg(REG_R9), f.pc()), (page, code.as_ptr() as u64 + 4));
        assert!(!f.load_from(&raw const page as u64));
    }

    #[test]
    fn extended() {
        let l = |size, width, signed| Load { to: 0, size, width, signed, len: 0 };
        let (v, old) = (0x1122_3344_5566_77F8, u64::MAX);
        assert_eq!(l(8, 8, false).result(v, old), v);
        assert_eq!(l(4, 4, false).result(v, old), 0x5566_77F8);
        assert_eq!(l(1, 1, false).result(v, old), 0xFFFF_FFFF_FFFF_FFF8);
        assert_eq!(l(1, 4, false).result(v, old), 0xF8);
        assert_eq!(l(1, 8, true).result(v, old), 0xFFFF_FFFF_FFFF_FFF8);
        assert_eq!(l(1, 4, true).result(v, old), 0xFFFF_FFF8);
        assert_eq!(l(2, 2, false).result(v, 0), 0x77F8);
    }
}

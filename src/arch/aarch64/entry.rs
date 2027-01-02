//! The fast way into the kernel, as on x86-64: a rewritten stub jumps to `wk_entry`, which
//! switches to the thread's kernel stack. No signal and no host system call happens.
//!
//! A stub is `svc #n; ret`, and zeros up to the next 16 bytes. It becomes `adr x17, .; b door;
//! svc #n; ret`, where `door`, one for a section, leads to the kernel. So the guest is where a
//! trap would have it, behind an `svc`, and the number is read from there.
use super::{Frame, kmode::Entry};
use std::{
    arch::{asm, global_asm},
    mem::offset_of,
    sync::atomic::{AtomicUsize, Ordering::Release},
};

/// Holds the address of `wk_entry`; see the x86-64 one.
pub const ENTRY_SLOT: u64 = 0x7FFE_0FF8;

// Everything from wk_back to wk_left may be interrupted by a poke and is then started again by
// way of wk_again: it only reads the Entry, which stays intact. Without that, a thread could
// miss that it is to stop.
//
// Android's C library keeps return addresses on a second stack, and its place in x18, where the
// guest has its TEB. So x18 is set to `wk_ours` on every way from the guest or a driver to our
// code. Between functions of the library it is always the same for a host thread.
//
// The kernel is compiled for the same calling convention as the guest, so x19-x29 and d8-d15
// are the guest's again when it is done. They are stored for those who look at them. x9-x17 do
// not survive the call of a stub.
global_asm!(
    r#"
    .section .tbss.wk,"awT",@nobits
    .balign 32                          // All in one page.
    .globl wk_stack, wk_poked, wk_ours
    .hidden wk_stack, wk_poked, wk_ours
    .type wk_stack, @object
    .type wk_poked, @object
    .type wk_ours, @object
wk_stack: .zero 8
wk_poked: .zero 8
wk_ours: .zero 8

    .macro wk_our_x18
    mrs x18, tpidr_el0
    add x18, x18, #:tprel_hi12:wk_ours, lsl #12
    ldr x18, [x18, #:tprel_lo12_nc:wk_ours]
    .endm

    .text
    .globl wk_entry, wk_back, wk_left, wk_again
    .hidden wk_entry, wk_back, wk_left, wk_again
    .balign 64
wk_entry:                               // x17 is the address of the stub.
    .cfi_startproc
    .cfi_undefined x30
    mrs x16, tpidr_el0
    add x16, x16, #:tprel_hi12:wk_stack, lsl #12
    ldr x13, [x16, #:tprel_lo12_nc:wk_ours]
    ldr x16, [x16, #:tprel_lo12_nc:wk_stack]
    ldr w9, [x17, #8]
    mov x10, sp
    mov sp, x16
    ubfx w9, w9, #5, #16
    add x17, x17, #12
    mov w11, #1
    str x9, [sp, {number}]
    str x11, [sp, {fast}]
    add x16, sp, {machine}
    stp x0, x1, [x16, #8]
    stp x2, x3, [x16, #24]
    stp x4, x5, [x16, #40]
    stp x6, x7, [x16, #56]
    stp x18, x19, [x16, #152]
    mov x18, x13
    stp x20, x21, [x16, #168]
    stp x22, x23, [x16, #184]
    stp x24, x25, [x16, #200]
    stp x26, x27, [x16, #216]
    stp x28, x29, [x16, #232]
    stp x30, x10, [x16, #248]
    str x17, [x16, #264]
    stp q8, q9, [x16, {v8}]
    stp q10, q11, [x16, {v8} + 32]
    stp q12, q13, [x16, {v8} + 64]
    stp q14, q15, [x16, {v8} + 96]
    mrs x12, fpcr
    str w12, [sp, {fpcr}]
    cbnz x12, 5f
2:  mov x0, sp
    bl {call}

    .balign 16
wk_back:
    mrs x16, tpidr_el0
    add x16, x16, #:tprel_hi12:wk_poked, lsl #12
    ldrb w9, [x16, #:tprel_lo12_nc:wk_poked]
    cbnz w9, wk_again
    ldr x9, [sp, {fast}]
    cbz x9, 6f
    ldr w9, [sp, {fpcr}]
    cbnz w9, 7f
3:  add x16, sp, {machine}
    ldp x0, x1, [x16, #8]
    ldp x2, x3, [x16, #24]              // These may change, but the guest finds what it
    ldp x4, x5, [x16, #40]              // would find after a trap.
    ldp x6, x7, [x16, #56]
    ldr x18, [x16, #152]
    ldp x30, x10, [x16, #248]
    ldr x17, [x16, #264]
    mov sp, x10
    br x17
7:  msr fpcr, x9
    b 3b
wk_left:

6:  b wk_leave                          // The host loads everything.
5:  msr fpcr, xzr
    b 2b

wk_again:
    wk_our_x18
    msr fpcr, xzr
    mrs x16, tpidr_el0
    add x16, x16, #:tprel_hi12:wk_poked, lsl #12
    strb wzr, [x16, #:tprel_lo12_nc:wk_poked]
    mov x0, sp
    bl {again}
    b wk_back
    .cfi_endproc

    // Where the host lets a signal begin. What it interrupts may be the library, which is then
    // somewhere further up on its second stack, of 8 KiB.
    .globl wk_signal
    .hidden wk_signal
    .balign 16
wk_signal:
    mrs x9, tpidr_el0
    add x9, x9, #:tprel_hi12:wk_ours, lsl #12
    ldr x10, [x9, #:tprel_lo12_nc:wk_ours]
    cbz x10, 1f
    sub x11, x18, x10
    cmp x11, #0x2000
    csel x18, x18, x10, lo
1:  adrp x9, {handlers}
    add x9, x9, :lo12:{handlers}
    ldr x9, [x9, w0, uxtw #3]
    br x9

    .globl wk_get_stack, wk_set_stack, wk_set_poked, wk_get_ours, wk_keep_ours
    .hidden wk_get_stack, wk_set_stack, wk_set_poked, wk_get_ours, wk_keep_ours
wk_get_ours:
    mrs x9, tpidr_el0
    add x9, x9, #:tprel_hi12:wk_ours, lsl #12
    ldr x0, [x9, #:tprel_lo12_nc:wk_ours]
    ret
wk_keep_ours:
    mrs x9, tpidr_el0
    add x9, x9, #:tprel_hi12:wk_ours, lsl #12
    str x18, [x9, #:tprel_lo12_nc:wk_ours]
    ret
wk_get_stack:
    mrs x9, tpidr_el0
    add x9, x9, #:tprel_hi12:wk_stack, lsl #12
    ldr x0, [x9, #:tprel_lo12_nc:wk_stack]
    ret
wk_set_stack:
    mrs x9, tpidr_el0
    add x9, x9, #:tprel_hi12:wk_stack, lsl #12
    str x0, [x9, #:tprel_lo12_nc:wk_stack]
    ret
wk_set_poked:
    mrs x9, tpidr_el0
    add x9, x9, #:tprel_hi12:wk_poked, lsl #12
    mov w10, #1
    strb w10, [x9, #:tprel_lo12_nc:wk_poked]
    ret
"#,
    number = const offset_of!(Entry, number),
    fast = const offset_of!(Entry, fast),
    machine = const offset_of!(Entry, m),
    fpcr = const offset_of!(Entry, fp.fpcr),
    v8 = const offset_of!(Entry, fp.v) - offset_of!(Entry, m) + 128,
    call = sym call,
    again = sym again,
    handlers = sym HANDLERS,
);

unsafe extern "C" {
    fn wk_entry();
    fn wk_back();
    fn wk_left();
    fn wk_again();
    fn wk_get_stack() -> *mut Entry;
    fn wk_set_stack(e: *mut Entry);
    fn wk_set_poked();
    fn wk_signal();
    fn wk_get_ours() -> u64;
    fn wk_keep_ours();
}

/// The handlers of signals, by number.
static HANDLERS: [AtomicUsize; 65] = [const { AtomicUsize::new(0) }; 65];
/// What the host is to call for a signal that `f` handles.
pub fn handler(signal: i32, f: usize) -> usize {
    HANDLERS[signal as usize].store(f, Release);
    wk_signal as *const () as usize
}

/// The guest finds its TEB in x18, and drivers do not look for it. What the host has there is
/// noted, before this thread first runs code of either.
pub fn set_teb(_: u64) {
    unsafe { wk_keep_ours() }
}
/// What x18 is in our code.
pub(super) fn ours() -> u64 {
    unsafe { wk_get_ours() }
}

fn at(f: unsafe extern "C" fn()) -> u64 {
    f as usize as u64
}

extern "C" fn call(e: *mut Entry) {
    crate::nt::dispatch(&mut unsafe { Frame::entered(e) });
}

extern "C" fn again(e: *mut Entry) {
    crate::nt::thread::check(&mut unsafe { Frame::entered(e) });
}

impl Entry {
    /// Fills in what the fast entry did not store, before it is looked at or replaced. From
    /// then on the host loads it.
    #[cold]
    pub fn complete(&mut self) {
        self.reset();
        self.m.x[8..18].fill(0);
        self.m.pstate = 0;
        let (fpcr, kept) = (self.fp.fpcr, self.fp.v);
        self.fp.fill();
        self.fp.fpcr = fpcr;
        self.fp.v[8..16].copy_from_slice(&kept[8..16]);
        let fpsr: u64;
        unsafe { asm!("mrs {}, fpsr", out(reg) fpsr, options(nomem, nostack)) };
        self.fp.fpsr = fpsr as u32;
        self.fast = 0;
    }
}

/// Where the Entry of a system call goes on the kernel stack.
pub fn stack() -> *mut Entry {
    unsafe { wk_get_stack() }
}
/// Gives the calling thread its kernel stack, which ends at `top`.
pub fn set_stack(top: usize) {
    restore_stack(((top - size_of::<Entry>()) & !0xF) as *mut Entry)
}
/// Goes back to what `stack` returned.
pub(super) fn restore_stack(e: *mut Entry) {
    unsafe { wk_set_stack(e) }
}

/// What `ENTRY_SLOT` is to hold.
pub fn entry() -> u64 {
    at(wk_entry)
}

const RET: u32 = 0xD65F_03C0;
/// `adr x17, .`
const HERE: u32 = 0x1000_0011;
/// `mov w16, ENTRY_SLOT & ~0xFFFF; ldr x16, [x16, ENTRY_SLOT & 0xFFFF]; br x16`
const DOOR: [u32; 3] = [
    0x52A0_0010 | (ENTRY_SLOT as u32 >> 16) << 5,
    0xF940_0210 | ((ENTRY_SLOT as u32 & 0xFFFF) / 8) << 10,
    0xD61F_0200,
];
const _: () = assert!(ENTRY_SLOT & 0xFFFF < 1 << 15);

fn number(svc: u32) -> Option<u32> {
    (svc & 0xFFE0_001F == 0xD400_0001).then_some(svc >> 5 & 0xFFFF)
}

/// The system call number of a stub, rewritten or not.
pub fn decode_stub(code: &[u8]) -> Option<u32> {
    let word = |i: usize| Some(u32::from_le_bytes(code.get(4 * i..4 * i + 4)?.try_into().ok()?));
    number(if word(0)? == HERE { word(2)? } else { word(0)? })
}

/// Makes the system call stubs in a code section jump into the kernel. `rest` is what follows
/// up to the end of the section's last page. Compilers align functions to 16 bytes, and what is
/// not found here still works through seccomp.
pub fn rewrite(code: &mut [u8], rest: &mut [u8]) -> bool {
    let door = code.len().next_multiple_of(4);
    let skip = door - code.len();
    let Some(free) = rest.get_mut(skip..skip + 12).filter(|r| r.iter().all(|b| *b == 0)) else { return false };
    let mut found = false;
    for (i, stub) in code.as_chunks_mut::<16>().0.iter_mut().enumerate() {
        let old = u128::from_le_bytes(*stub);
        let far = (door - 16 * i - 4) / 4;
        // A branch reaches 128 MB.
        if old >> 32 != u128::from(RET) || number(old as u32).is_none() || far >= 1 << 25 {
            continue;
        }
        let jump = u128::from(HERE) | u128::from(0x1400_0000 | far as u32) << 32;
        *stub = (jump | old << 64).to_le_bytes();
        found = true;
    }
    if found {
        for (to, i) in free.as_chunks_mut::<4>().0.iter_mut().zip(DOOR) {
            *to = i.to_le_bytes();
        }
    }
    found
}

impl Frame {
    /// Tells a thread that was poked in the kernel to look at its flags on the way out.
    pub fn poked(&mut self) {
        if (at(wk_back)..at(wk_left)).contains(&self.pc()) {
            self.redirect(at(wk_again), stack() as u64);
        } else {
            unsafe { wk_set_poked() };
        }
    }

    /// No instruction of the kernel's fails on account of the guest.
    pub fn back_out(&mut self, _: i32) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_poke_on_the_way_out_starts_it_again() {
        let mut uc: libc::ucontext_t = unsafe { std::mem::zeroed() };
        let mut f = unsafe { Frame::new((&raw mut uc).cast()) };
        for (pc, to) in [(at(wk_back), at(wk_again)), (at(wk_left) - 4, at(wk_again)), (at(wk_left), at(wk_left))] {
            f.redirect(pc, 1);
            f.poked();
            assert_eq!([f.pc(), f.sp()], [to, if pc == to { 1 } else { stack() as u64 }]);
        }
    }

    /// Keeps x18 in x0's place and returns.
    #[unsafe(naked)]
    extern "C" fn look(_: i32, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
        std::arch::naked_asm!("adrp x9, {s}", "str x18, [x9, :lo12:{s}]", "ret", s = sym SEEN)
    }
    static SEEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    #[test]
    fn signals_find_our_x18() {
        let signal = libc::SIGRTMAX();
        let send = |x18: u64| unsafe {
            // The signal comes before the call returns.
            asm!("mov {own}, x18", "mov x18, {x}", "svc #0", "mov x18, {own}", x = in(reg) x18, own = out(reg) _, in("x8") libc::SYS_tgkill,
                 inout("x0") u64::from(std::process::id()) => _, in("x1") libc::gettid(), in("x2") signal);
            SEEN.load(std::sync::atomic::Ordering::Relaxed)
        };
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handler(signal, look as *const () as usize);
            assert_eq!(libc::sigaction(signal, &sa, std::ptr::null_mut()), 0);
            // As long as there is none of ours it stays.
            assert_eq!([ours(), send(0x7000)], [0, 0x7000]);
            asm!("mov {own}, x18", "mov x18, {}", "bl {}", "mov x18, {own}", in(reg) 0x50_0000u64, sym wk_keep_ours, own = out(reg) _,
                 out("x9") _, out("x30") _);
        }
        assert_eq!(ours(), 0x50_0000);
        // From the guest, from the library, from behind its stack and from before it.
        assert_eq!([0x7FF0_0000, 0x50_0010, 0x50_2000, 0x4F_FFF8].map(send), [0x50_0000, 0x50_0010, 0x50_0000, 0x50_0000]);
    }

    #[test]
    fn stubs_lead_to_the_door() {
        let words = |w: &[u32]| w.iter().flat_map(|i| i.to_le_bytes()).collect::<Vec<u8>>();
        let (svc, nop) = (0xD400_0001 | 0x55 << 5, 0xD503_201F);
        // A stub, one that is not alone in its place, and the end of the section.
        let mut code = words(&[svc, RET, 0, 0, svc, RET, nop, 0, nop]);
        code.extend([1, 2]);
        let (old, mut rest) = (code.clone(), [0; 20]);
        rewrite(&mut code, &mut rest);
        assert_eq!(code[..16], words(&[HERE, 0x1400_0000 + (36 + 4 - 4) / 4, svc, RET]));
        assert_eq!(code[16..], old[16..]);
        assert_eq!(rest[2..14], words(&DOOR));
        assert_eq!([decode_stub(&old), decode_stub(&code), decode_stub(&code[4..])], [Some(0x55), Some(0x55), None]);
        // Without room for the door nothing changes.
        let mut code = old.clone();
        rewrite(&mut code, &mut [0; 13]);
        assert_eq!(code, old);
    }
}

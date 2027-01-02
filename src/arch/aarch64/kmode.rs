//! How drivers of Windows run in the kernel, and guest code in the middle of a system call.
//! Microsoft's calling convention is ours as long as the number of arguments is fixed, except
//! that x18 belongs to the system: drivers and the functions of the Windows kernel find the
//! processor's block there. Our code is compiled without regard for that, so it is set again
//! on every way into theirs, and to what the host's libraries may want on every way back.
use super::super::Part;
use super::{CONTEXT_FULL, CONTEXT_SIZE, CTX_PC, CTX_SP, CTX_V, CTX_X0, FPSIMD_MAGIC, Frame, Machine, RECORDS, entry::*};
use crate::vm;
use libc::*;
use std::{
    arch::{asm, global_asm},
    cell::RefCell,
    collections::HashSet,
    mem::{offset_of, zeroed},
};

/// A CONTEXT record.
#[repr(C, align(16))]
#[derive(Clone)]
pub struct Context(pub [u8; CONTEXT_SIZE]);

/// Set if the pc is where a call will return to, and not at an instruction that is running.
const UNWOUND_TO_CALL: u32 = 0x2000_0000;

/// What to put in place of code to have it trap: `brk 0xF000`.
pub const BREAKPOINT: Code = 0xD43E_0000;
pub type Code = u32;
/// Fields of a thread and a process that drivers and the Windows kernel look for themselves.
pub const THREAD_PROCESS: u64 = 0xB0;
pub const THREAD_MODE: u64 = 0x252;
pub const PROCESS_PEB: u64 = 0x2D0;
/// How far the pc is behind a breakpoint that was reached.
pub const PAST_BREAKPOINT: u64 = 0;
/// `mov xN, #0x7FFF_FFFF_0000`, the end of what belongs to user mode.
const USER_END: u32 = 0xB270_7BE0;
/// `mov xN, #1 << bit`, as the guest's end is.
const fn mov_bit(bit: u32) -> u32 {
    0xB240_03E0 | (64 - bit) << 16
}
/// Puts the guest's end into code that has it in an instruction, except where code is not to be changed.
pub fn lower_immediates(code: &mut [u8], fixed: impl Fn(usize) -> bool) {
    let (from, to) = (USER_END, mov_bit(vm::guest_end().ilog2()));
    for (i, c) in code.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let old = u32::from_le_bytes(*c);
        if old & !31 == from && !fixed(4 * i) {
            *c = (to | old & 31).to_le_bytes();
        }
    }
}
/// Whether a thread can be made to trap after each instruction.
pub const CAN_STEP: bool = false;
/// The size of the instruction for `Trap::Assert`.
pub const ASSERT_SIZE: u64 = 4;
/// The functions of the Windows kernel do not check where they call to until they are given a
/// map of what is allowed.
pub const GUARDED: bool = false;

/// x19 to x28, the frame pointer, and d8 to d15: what a function keeps for its caller. Filters
/// and termination handlers find variables of their function there.
pub type Registers = [u64; 19];

/// The end of a signal frame as the host makes it, so that the host can load it: the argument
/// for the handler, a ucontext, and a record with the floating point registers.
#[repr(C, align(16))]
pub struct Entry {
    info: [u8; 128],
    flags: u64,
    link: u64,
    /// If empty, the host leaves the signal stack as it is.
    stack: [u64; 3],
    mask: [u64; 16],
    pad: u64,
    pub(super) m: Machine,
    pub(super) fp: Fp,
    end: [u64; 2],
    pub(super) number: u64,
    /// Only what a call preserves was stored, and only that is to be loaded.
    pub(super) fast: u64,
}
#[repr(C, align(16))]
pub(super) struct Fp {
    magic: u32,
    size: u32,
    pub(super) fpsr: u32,
    pub(super) fpcr: u32,
    pub(super) v: [u128; 32],
}
const MACHINE: usize = offset_of!(Entry, m);
const _: () = assert!(
    offset_of!(Entry, m) - offset_of!(Entry, flags) == offset_of!(ucontext_t, uc_mcontext)
        && offset_of!(Entry, mask) - offset_of!(Entry, flags) == offset_of!(ucontext_t, uc_sigmask)
        && offset_of!(Entry, fp) - MACHINE == RECORDS
);

impl Context {
    pub fn zero() -> Self {
        Context([0; CONTEXT_SIZE])
    }
    fn get(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.0[at..at + 8].try_into().unwrap())
    }
    fn set(&mut self, at: usize, v: u64) {
        self.0[at..at + 8].copy_from_slice(&v.to_le_bytes())
    }
    fn x(&self, i: usize) -> u64 {
        self.get(CTX_X0 + 8 * i)
    }
    fn flags(&self) -> u32 {
        self.get(0) as u32
    }
    pub fn dump(&self) -> String {
        let x: String = (0..31).map(|i| format!("x{i}={:x} ", self.x(i))).collect();
        format!("{x}sp={:x} pc={:x}", self.sp(), self.pc())
    }
    pub fn pc(&self) -> u64 {
        self.get(CTX_PC)
    }
    pub fn set_pc(&mut self, v: u64) {
        self.set(CTX_PC, v)
    }
    pub fn sp(&self) -> u64 {
        self.get(CTX_SP)
    }
    pub fn set_ret(&mut self, v: u64) {
        self.set(CTX_X0, v)
    }
    /// Whether the pc comes from a call. The function that made it may end there.
    pub fn is_unwound(&self) -> bool {
        self.flags() & UNWOUND_TO_CALL != 0
    }
    pub fn set_unwound(&mut self) {
        self.0[3] |= (UNWOUND_TO_CALL >> 24) as u8;
    }
    /// Leaves a function that has no unwind data: it has neither moved the stack pointer nor
    /// changed registers that belong to its caller. False if it has no caller.
    pub fn pop_leaf(&mut self) -> bool {
        // After a call x30 leads back to where we are.
        if self.is_unwound() {
            return false;
        }
        self.set_pc(self.x(30));
        self.set_unwound();
        true
    }
    pub fn registers(&self) -> Registers {
        std::array::from_fn(|i| if i < 11 { self.x(19 + i) } else { self.get(CTX_V + 16 * (i - 3)) })
    }
    /// The number that a stub was made with.
    pub fn number(&self) -> u32 {
        self.x(16) as u32
    }
    /// Arguments of the function that was called with this context.
    pub fn args(&self) -> [u64; 4] {
        [0, 1, 2, 3].map(|i| self.x(i))
    }
    /// The fifth.
    pub fn arg4(&self) -> u64 {
        self.x(4)
    }
}

global_asm!(
    r#"
    // The block of a processor, as far as somebody reads it: one for each thread, which
    // cannot tell.
    .section .tbss.wk,"awT",@nobits
    .balign 16
    .globl wk_pcr
    .hidden wk_pcr
    .type wk_pcr, @object
wk_pcr: .zero {pcr_size}

    .macro wk_x18
    mrs x18, tpidr_el0
    add x18, x18, #:tprel_hi12:wk_pcr, lsl #12
    add x18, x18, #:tprel_lo12_nc:wk_pcr
    .endm
    // What is there in our code.
    .macro wk_x18_back
    mrs x18, tpidr_el0
    add x18, x18, #:tprel_hi12:wk_ours, lsl #12
    ldr x18, [x18, #:tprel_lo12_nc:wk_ours]
    .endm
    .macro wk_push
    sub sp, sp, #160
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    stp x29, x30, [sp, #80]
    stp d8, d9, [sp, #96]
    stp d10, d11, [sp, #112]
    stp d12, d13, [sp, #128]
    stp d14, d15, [sp, #144]
    .endm
    .macro wk_pop
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp x25, x26, [sp, #48]
    ldp x27, x28, [sp, #64]
    ldp x29, x30, [sp, #80]
    ldp d8, d9, [sp, #96]
    ldp d10, d11, [sp, #112]
    ldp d12, d13, [sp, #128]
    ldp d14, d15, [sp, #144]
    add sp, sp, #160
    .endm
    // x0-x30 to a table at \r, which is x17 or sp.
    .macro wk_store r, at
    stp x0, x1, [\r, #\at]
    stp x2, x3, [\r, #\at + 16]
    stp x4, x5, [\r, #\at + 32]
    stp x6, x7, [\r, #\at + 48]
    stp x8, x9, [\r, #\at + 64]
    stp x10, x11, [\r, #\at + 80]
    stp x12, x13, [\r, #\at + 96]
    stp x14, x15, [\r, #\at + 112]
    stp x16, x17, [\r, #\at + 128]
    stp x18, x19, [\r, #\at + 144]
    stp x20, x21, [\r, #\at + 160]
    stp x22, x23, [\r, #\at + 176]
    stp x24, x25, [\r, #\at + 192]
    stp x26, x27, [\r, #\at + 208]
    stp x28, x29, [\r, #\at + 224]
    str x30, [\r, #\at + 240]
    .endm

    .text
    .globl wk_export, wk_call, wk_funclet, wk_zw, wk_capture, wk_callout, wk_callout_return, wk_slow, wk_leave, wk_return, wk_switch, wk_get_pcr
    .hidden wk_export, wk_call, wk_funclet, wk_zw, wk_capture, wk_callout, wk_callout_return, wk_slow, wk_leave, wk_return, wk_switch, wk_get_pcr

    // The ways of drivers into our code. Each puts d8-d15 right below the driver's stack
    // pointer, for `caller`; the unwinder finds the rest.
    .macro wk_keep size
    add x9, sp, \size
    stp d8, d9, [x9, #-64]
    stp d10, d11, [x9, #-48]
    stp d12, d13, [x9, #-32]
    stp d14, d15, [x9, #-16]
    .endm

    // A driver calls our function in x16. Up to 16 arguments are passed on, whether there are
    // as many or not.
    .balign 16
wk_export:
    .cfi_startproc
    sub sp, sp, #144
    .cfi_def_cfa_offset 144
    stp x29, x30, [sp, #64]
    .cfi_offset x29, -80
    .cfi_offset x30, -72
    add x29, sp, #64
    wk_keep 144
    ldp x9, x10, [sp, #144]
    ldp x11, x12, [sp, #160]
    ldp x13, x14, [sp, #176]
    ldp x15, x17, [sp, #192]
    stp x9, x10, [sp]
    stp x11, x12, [sp, #16]
    stp x13, x14, [sp, #32]
    stp x15, x17, [sp, #48]
    wk_x18_back
    blr x16
    ldp x29, x30, [sp, #64]
    add sp, sp, #144
    .cfi_def_cfa_offset 0
    .cfi_restore x29
    .cfi_restore x30
    wk_x18
    ret
    .cfi_endproc

    // Calls the driver's function x0 with the x2 arguments at x1, where there is room for 8.
    .balign 16
wk_call:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    mov x16, x0
    mov x17, x1
    subs x9, x2, #8
    b.ls 2f
    add x10, x9, #1
    and x10, x10, #~1
    sub sp, sp, x10, lsl #3
    add x11, x17, #64
    mov x12, sp
1:  ldr x13, [x11], #8
    str x13, [x12], #8
    subs x9, x9, #1
    b.ne 1b
2:  ldp x0, x1, [x17]
    ldp x2, x3, [x17, #16]
    ldp x4, x5, [x17, #32]
    ldp x6, x7, [x17, #48]
    wk_x18
    blr x16
    wk_x18_back
    mov sp, x29
    ldp x29, x30, [sp], #16
    ret

    // Calls x0, a part of a driver's function, with the argument x1 and the registers that
    // the function had, which are at x2.
    .balign 16
wk_funclet:
    wk_push
    mov x16, x0
    mov x0, x1
    ldp x19, x20, [x2]
    ldp x21, x22, [x2, #16]
    ldp x23, x24, [x2, #32]
    ldp x25, x26, [x2, #48]
    ldp x27, x28, [x2, #64]
    ldp d8, d9, [x2, #88]
    ldp d10, d11, [x2, #104]
    ldp d12, d13, [x2, #120]
    ldp d14, d15, [x2, #136]
    ldr x1, [x2, #80]
    wk_x18
    blr x16
    wk_x18_back
    wk_pop
    ret

    // A system call made by a driver: w16 is the number, the arguments are those of a
    // function. Looks like one made by the guest, but without floating point registers.
    .balign 16
wk_zw:
    .cfi_startproc
    sub sp, sp, {size} + 64
    .cfi_def_cfa_offset {size} + 64
    add x17, sp, {machine}
    wk_store x17, 8
    .cfi_offset x30, {machine} + 248 - ({size} + 64)
    wk_keep "{size} + 64"
    stp x9, x30, [x17, #256]
    str xzr, [x17, #272]
    str xzr, [sp, {fp}]
    str x16, [sp, {number}]
    str xzr, [sp, {fast}]
    wk_x18_back
    mov x0, sp
    bl {zw}
    add x17, sp, {machine}
    ldr x0, [x17, #8]
    ldr x30, [x17, #248]
    add sp, sp, {size} + 64
    .cfi_def_cfa_offset 0
    .cfi_restore x30
    wk_x18
    ret
    .cfi_endproc

    // Calls the function in x15 with the caller's CONTEXT.
    .balign 16
wk_capture:
    .cfi_startproc
    sub sp, sp, {ctx} + 64
    .cfi_def_cfa_offset {ctx} + 64
    wk_store sp, 8
    .cfi_offset x30, 0xF8 - ({ctx} + 64)
    wk_keep "{ctx} + 64"
    stp x9, x30, [sp, #0x100]
    mov w9, {flags_low}
    movk w9, {flags_high}, lsl #16
    str x9, [sp]
    add x17, sp, #0x110
    stp q0, q1, [x17]
    stp q2, q3, [x17, #32]
    stp q4, q5, [x17, #64]
    stp q6, q7, [x17, #96]
    stp q8, q9, [x17, #128]
    stp q10, q11, [x17, #160]
    stp q12, q13, [x17, #192]
    stp q14, q15, [x17, #224]
    stp q16, q17, [x17, #256]
    stp q18, q19, [x17, #288]
    stp q20, q21, [x17, #320]
    stp q22, q23, [x17, #352]
    stp q24, q25, [x17, #384]
    stp q26, q27, [x17, #416]
    stp q28, q29, [x17, #448]
    stp q30, q31, [x17, #480]
    mrs x9, fpcr
    mrs x10, fpsr
    str w9, [sp, #0x310]
    str w10, [sp, #0x314]
    wk_x18_back
    mov x0, sp
    blr x15
    ldr x30, [sp, #0xF8]
    add sp, sp, {ctx} + 64
    .cfi_def_cfa_offset 0
    .cfi_restore x30
    wk_x18
    ret
    .cfi_endproc

    // Lets the guest run with the registers of the Entry at x1, which is below this stack.
    // Returns when wk_callout_return is given what is stored at x0.
    .balign 16
wk_callout:
    wk_push
    mov x9, sp
    str x9, [x0]
    mov sp, x1
    b wk_leave

    .balign 16
wk_switch:
    wk_push
    mov x9, sp
    str x9, [x0]
    mov x0, x1
wk_callout_return:
    mov sp, x0
    mov x0, x1
    wk_pop
    ret

    // Where a system call goes on that came as a signal; its Entry is at sp.
    .balign 16
wk_slow:
    wk_x18_back
    mov x0, sp
    bl {slow}
wk_leave:
    mov x0, sp
    bl {leave}
    mov x0, sp
wk_return:
    mov sp, x0
    mov x8, {sigreturn}
    svc #0
    brk #1

wk_get_pcr:
    mov x9, x18
    wk_x18
    mov x0, x18
    mov x18, x9
    ret
"#,
    pcr_size = const PCR_SIZE,
    size = const size_of::<Entry>(),
    machine = const MACHINE,
    fp = const offset_of!(Entry, fp),
    number = const offset_of!(Entry, number),
    fast = const offset_of!(Entry, fast),
    ctx = const CONTEXT_SIZE,
    flags_low = const CONTEXT_FULL & 0xFFFF,
    flags_high = const (CONTEXT_FULL | UNWOUND_TO_CALL) >> 16,
    sigreturn = const SYS_rt_sigreturn,
    zw = sym zw,
    slow = sym slow,
    leave = sym leave,
);

const PCR_SIZE: usize = 0x1000;
/// Where the processor's block has the running thread. The level at 0x38 and the number of the
/// processor at 0x9A4 are zero.
const PCR_THREAD: u64 = 0x988;

unsafe extern "C-unwind" {
    fn wk_flush(at: u64, end: u64, data: u64, code: u64);
}
unsafe extern "C" {
    fn wk_export();
    fn wk_call(f: u64, args: *const u64, n: usize) -> u64;
    fn wk_funclet(f: u64, a: u64, r: *const Registers) -> u64;
    fn wk_zw();
    fn wk_capture();
    fn wk_callout(save: *mut u64, e: *mut Entry) -> u64;
    fn wk_callout_return(save: u64, value: u64) -> !;
    fn wk_slow();
    fn wk_return(e: *const Entry) -> !;
    fn wk_switch(save: *mut u64, to: u64);
    fn wk_get_pcr() -> u64;
}

/// Tells drivers that run in this host thread which of their threads it is.
pub fn set_current_thread(_teb: u64, thread: u64) {
    unsafe { ((wk_get_pcr() + PCR_THREAD) as *mut u64).write(thread) }
}

/// Whether the processor has to be told of code that was written.
pub const CODE_IS_SEPARATE: bool = true;
/// Makes the processor see code that was written. To be called where it will run, or before
/// others know of it. As with other accesses of `vm`, nothing may be there.
pub fn flush_code(at: u64, len: u64) {
    if len == 0 {
        return;
    }
    unsafe {
        let sizes: u64;
        asm!("mrs {}, ctr_el0", out(reg) sizes, options(nomem, nostack));
        wk_flush(at, at.saturating_add(len), 4 << (sizes >> 16 & 15), 4 << (sizes & 15));
    }
}

/// Writes a number that no other processor finds half written, and not before what was written
/// earlier. `at` may be in the middle of 16 bytes, as the time of day in the shared page is: before
/// ARMv8.4 a plain write there may come in parts, in any order, and who reads the parts one by one
/// would take a new high half with an old low one for a time. The 16 bytes as a whole, which are
/// written as they are around the number, go at once on all processors.
///
/// # Safety
/// The 16 bytes are there, and no one else writes to them.
pub unsafe fn write_at_once(at: u64, v: u64) {
    if at % 8 == 0 {
        return unsafe { vm::write(at, v) };
    }
    assert!(at % 16 == 4);
    unsafe {
        asm!(
            "2: ldxp {a}, {b}, [{p}]",
            "bfi {a}, {v}, #32, #32",
            "bfxil {b}, {v}, #32, #32",
            "stlxp {failed:w}, {a}, {b}, [{p}]",
            "cbnz {failed:w}, 2b",
            p = in(reg) at - 4, v = in(reg) v, a = out(reg) _, b = out(reg) _, failed = out(reg) _,
            options(nostack)
        );
    }
}

/// Calls a function of a driver.
///
/// # Safety
/// `f` takes these arguments.
pub unsafe fn call<const N: usize>(f: u64, args: [u64; N]) -> u64 {
    if N >= 8 {
        return unsafe { wk_call(f, args.as_ptr(), N) };
    }
    let mut a = [0; 8];
    a[..N].copy_from_slice(&args);
    unsafe { wk_call(f, a.as_ptr(), N) }
}

/// Calls a filter or termination handler, for a function with this frame and these registers.
///
/// # Safety
/// `f` comes from the function's table of handlers.
pub unsafe fn funclet(f: u64, a: u64, _frame: u64, r: &Registers) -> u64 {
    unsafe { wk_funclet(f, a, r) }
}

/// The function of a table with an offset in the image, and what the unwinder wants of it.
pub fn function(base: u64, (rva, size): (u32, u32), at: u32) -> Option<u64> {
    let table = unsafe { std::slice::from_raw_parts((base + u64::from(rva)) as *const [u32; 2], size as usize / 8) };
    let i = table.partition_point(|f| f[0] <= at).checked_sub(1)?;
    let [start, data] = table[i];
    // The length is in units of instructions, in the entry itself or at the start of what
    // it leads to.
    let len = match data & 3 {
        0 => unsafe { ((base + u64::from(data)) as *const u32).read() & 0x3_FFFF },
        _ => data >> 2 & 0x7FF,
    };
    (at - start < 4 * len).then_some(&raw const table[i] as u64)
}

/// The first function that the code at an address calls.
pub fn first_call(code: &[u8], at: u64) -> Option<u64> {
    let (i, c) = instructions(code).enumerate().find(|(_, c)| c >> 26 == 0x25)?;
    Some((at + 4 * i as u64).wrapping_add_signed(((c << 6) as i32 >> 4).into()))
}
/// The first address of a variable that the code at an address takes.
pub fn first_variable(code: &[u8], at: u64) -> Option<u64> {
    // adrp xN and add xM, xN, x
    let mut all = instructions(code).enumerate().skip_while(|(_, c)| c & 0x9F00_0000 != 0x9000_0000);
    let (i, c) = all.next()?;
    let add = all.next()?.1;
    if add & 0xFFC0_0000 != 0x9100_0000 || add >> 5 & 31 != c & 31 {
        return None;
    }
    let pages = ((c >> 5 & 0x7_FFFF) << 2 | c >> 29 & 3) << 11;
    let page = (at + 4 * i as u64 & !0xFFF).wrapping_add_signed(i64::from(pages as i32 >> 11) << 12);
    Some(page + u64::from(add >> 10 & 0xFFF))
}
/// Whether code loads a register from a field of what a function has returned.
pub fn loads_field(code: &[u8], field: u32) -> bool {
    // ldr xN, [x0, x]
    instructions(code).any(|c| c & !31 == 0xF940_0000 | field / 8 << 10)
}
fn instructions(code: &[u8]) -> impl Iterator<Item = u32> {
    code.as_chunks().0.iter().map(|c| u32::from_le_bytes(*c))
}

/// The functions in an image's table of them.
pub fn functions(m: &[u8], (rva, size): (u32, u32)) -> Vec<Part> {
    let word = |at: u32| m.get(at as usize..at as usize + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
    let parts = (rva..rva + size).step_by(8).filter_map(|at| {
        let (start, data) = (word(at), word(at + 4));
        // See `function`. Entries of the last kind are for a few instructions that lead to the
        // function of another entry.
        let len = match data & 3 {
            0 => word(data) & 0x3_FFFF,
            3 => return None,
            _ => data >> 2 & 0x7FF,
        };
        Some(Part { start, end: start + 4 * len, function: start })
    });
    parts.filter(|p| p.start < p.end && p.end as usize <= m.len()).collect()
}
/// The function that has most to do with others that have a number in their code, and with how
/// many. Here each has it once at most, behind its instructions; so it is who calls most of them.
pub fn centre(m: &[u8], parts: &[Part], tag: [u8; 4]) -> Option<(u32, usize)> {
    let code = |p: &Part| &m[p.start as usize..p.end as usize];
    let tagged: Vec<&Part> = parts.iter().filter(|p| code(p).as_chunks().0.contains(&tag)).collect();
    let calls = |p: &Part| {
        let bl = instructions(code(p)).enumerate().filter(|(_, c)| c >> 26 == 0x25);
        let to: HashSet<u32> = bl.map(|(i, c)| (p.start + 4 * i as u32).wrapping_add_signed((c << 6) as i32 >> 4)).collect();
        tagged.iter().filter(|t| t.start != p.start && to.contains(&t.start)).count()
    };
    tagged.iter().map(|p| (p.start, calls(p))).max_by_key(|c| c.1)
}
/// Where a function stores the address of one thing and, 24 bytes further on, what is in another.
/// All are offsets in the image, as is where the function is.
pub fn stored_together(code: &[u8], at: u32, thing: u32, variable: u32) -> Option<u32> {
    #[derive(Clone, Copy, PartialEq)]
    enum Known {
        Address(u32),
        Contents(u32),
    }
    use Known::*;
    let (mut x, mut stored) = ([None; 32], vec![]);
    for (i, c) in instructions(code).enumerate() {
        let (d, n, second) = (c as usize & 31, c as usize >> 5 & 31, c as usize >> 10 & 31);
        let plus = |by: u32| match x[n] {
            Some(Address(a)) => Some(a.wrapping_add(by)),
            _ => None,
        };
        let scaled = 8 * (c >> 10 & 0xFFF);
        x[d] = match c {
            // adrp; add xD, xN, #; ldr xD, [xN, #]
            _ if c & 0x9F00_0000 == 0x9000_0000 => {
                let pages = ((c >> 5 & 0x7_FFFF) << 2 | c >> 29 & 3) << 11;
                Some(Address((at + 4 * i as u32 & !0xFFF).wrapping_add_signed((pages as i32 >> 11) << 12)))
            }
            _ if c & 0xFFC0_0000 == 0x9100_0000 => plus(c >> 10 & 0xFFF).map(Address),
            _ if c & 0xFFC0_0000 == 0xF940_0000 => plus(scaled).map(Contents),
            // str xD, [xN, #]; stp xD, xS, [xN, #]
            _ if c & 0xFFC0_0000 == 0xF900_0000 => {
                stored.extend(plus(scaled).map(|a| (a, x[d])));
                x[d]
            }
            _ if c & 0xFFC0_0000 == 0xA900_0000 => {
                let a = plus(((c << 10) as i32 >> 25 << 3) as u32);
                stored.extend(a.into_iter().flat_map(|a| [(a, x[d]), (a.wrapping_add(8), x[second])]));
                x[d]
            }
            // blr and bl: nothing is known of what comes back.
            _ if c & !0x3E0 == 0xD63F_0000 || c >> 26 == 0x25 => {
                x = [None; 32];
                None
            }
            _ => None,
        };
    }
    let first = stored.iter().find(|s| s.1 == Some(Address(thing)))?.0;
    stored.contains(&(first.wrapping_add(0x18), Some(Contents(variable)))).then_some(first)
}

/// The state in which a driver called a function of ours, from what an unwinder knows:
/// registers by their number in debug information.
pub fn caller(pc: u64, sp: u64, register: impl Fn(i32) -> u64) -> Context {
    let mut c = Context::zero();
    c.set(0, CONTEXT_FULL.into());
    c.set_unwound();
    for i in 19..30 {
        c.set(CTX_X0 + 8 * i, register(i as i32));
    }
    // Not all unwinders know those for floating point.
    for i in 0..8 {
        c.set(CTX_V + 16 * (8 + i), unsafe { (sp as *const u64).sub(8 - i).read() });
    }
    c.set(CTX_SP, sp);
    c.set_pc(pc);
    c
}

extern "C" fn zw(e: *mut Entry) {
    crate::km::call(&mut unsafe { Frame::entered(e) });
}

/// Leaves this stack, noting at `save` where, and goes on with the one that was left at `to`.
///
/// # Safety
/// `to` comes from here or from `coroutine`, and nobody has gone on with it yet. Whoever
/// comes back may be another host thread.
pub unsafe fn switch(save: *mut u64, to: u64) {
    unsafe { wk_switch(save, to) }
}

/// What to switch to so that `f` starts on the stack that ends at `top`.
pub fn coroutine(top: usize, f: extern "C" fn() -> !) -> u64 {
    // What `wk_pop` takes, with no frame above and the address to return to in x30.
    let sp = top - 160;
    unsafe { ((sp + 80) as *mut [u64; 2]).write([0, f as *const () as u64]) };
    sp as u64
}

extern "C" fn slow(e: *mut Entry) {
    crate::nt::dispatch(&mut unsafe { Frame::entered(e) });
}

/// The last look at a thread's flags before its Entry is loaded. Pokes are held back from here
/// on until the host puts the signal mask back; the handler then finds the guest's pc.
extern "C" fn leave(e: *mut Entry) {
    unsafe {
        let mut set: sigset_t = zeroed();
        sigaddset(&mut set, crate::kernel::SIG_POKE);
        pthread_sigmask(SIG_BLOCK, &set, (&raw mut (*e).mask).cast());
        crate::nt::thread::check(&mut Frame::entered(e));
    }
}

/// Moves a system call from the signal stack to the kernel stack, where guest code can run
/// in the middle of it.
///
/// # Safety
/// `uc` is the context argument of a signal handler; to be followed by its return.
pub unsafe fn move_call(uc: *mut c_void) {
    unsafe {
        let f = Frame::new(uc);
        let e = stack();
        std::ptr::write_bytes(e, 0, 1);
        (*e).number = f.syscall_number().into();
        (&raw mut (*e).m).copy_from_nonoverlapping(f.m, 1);
        if let Some(p) = f.record(FPSIMD_MAGIC) {
            (&raw mut (*e).fp).copy_from_nonoverlapping(p.cast(), 1);
        }
        (*f.m).sp = e as u64;
        (*f.m).pc = wk_slow as *const () as u64;
    }
}

/// What to put at `at` to have it continue at `to`. Some functions of the Windows kernel are
/// two instructions long, and another one follows.
pub fn redirect(at: u64, to: u64) -> Vec<u8> {
    let far = to.wrapping_sub(at) as i64;
    assert!(far.abs() < 1 << 27, "a stub is out of reach");
    code(&[0x1400_0000 | (far >> 2) as u32 & 0x3FF_FFFF])
}
/// Code that jumps to an address and changes no register that matters at a function's entry.
pub fn jump(to: u64) -> Vec<u8> {
    // ldr x17, .+8; br x17
    let mut c = code(&[0x5800_0051, 0xD61F_0220]);
    c.extend(to.to_le_bytes());
    c
}
fn code(c: &[u32]) -> Vec<u8> {
    c.iter().flat_map(|i| i.to_le_bytes()).collect()
}
/// `mov w16, n`
fn number(n: u32) -> Vec<u8> {
    code(&[0x5280_0010 | (n & 0xFFFF) << 5, 0x72A0_0010 | (n >> 16) << 5])
}
/// `ldr`, with a register that no argument is in, of an address that follows; then `jump`.
fn with(register: u32, v: u64, to: u64) -> Vec<u8> {
    // ldr xN, .+16; ldr x17, .+20; br x17; nop
    let mut c = code(&[0x5800_0080 | register, 0x5800_00B1, 0xD61F_0220, 0xD503_201F]);
    c.extend(v.to_le_bytes());
    c.extend(to.to_le_bytes());
    c
}
/// What a function becomes that checks where a call goes: see `GUARDED`.
pub fn unguarded(_: &[u8; 16]) -> Option<&'static [u8]> {
    None
}
/// What drivers are to call in place of a function of ours.
pub fn export_stub(f: u64) -> Option<Vec<u8>> {
    Some(with(16, f, wk_export as *const () as u64))
}
/// A function that makes system call `n` for the kernel.
pub fn call_stub(n: u32) -> Vec<u8> {
    let mut c = number(n);
    c.extend(jump(wk_zw as *const () as u64));
    c
}

/// A function that drivers call and that gets its caller's CONTEXT.
pub type Captured = extern "C" fn(ctx: &mut Context) -> u64;

pub fn capture_stub(f: Captured) -> Vec<u8> {
    with(15, f as *const () as u64, wk_capture as *const () as u64)
}
/// The same with a number that `f` finds with `Context::number`.
pub fn numbered_stub(n: u32, f: Captured) -> Vec<u8> {
    let mut c = number(n);
    c.extend(capture_stub(f));
    c
}

/// # Safety
/// Nothing between here and the frame that `c` belongs to has to be dropped.
pub unsafe fn restore(c: &Context) -> ! {
    unsafe {
        let mut e: Entry = zeroed();
        pthread_sigmask(SIG_BLOCK, std::ptr::null(), (&raw mut e.mask).cast());
        e.fp.fill();
        let teb = c.x(18);
        let mut f = Frame::entered(&mut e);
        f.load_context(c.0.as_ptr());
        f.set_x(18, teb);
        wk_return(&e)
    }
}

impl Fp {
    /// Makes it a record the host accepts, with the registers zero.
    pub(super) fn fill(&mut self) {
        *self = Fp { magic: FPSIMD_MAGIC, size: size_of::<Fp>() as u32, fpsr: 0, fpcr: 0, v: [0; 32] };
    }
}

impl Entry {
    /// Leaves nothing of an older frame in what the host looks at.
    pub(super) fn reset(&mut self) {
        (self.flags, self.link, self.stack, self.end) = (0, 0, [0; 3], [0; 2]);
    }
}

impl Frame {
    /// # Safety
    /// `e` is what the calling thread entered the kernel with.
    pub unsafe fn entered(e: *mut Entry) -> Self {
        unsafe { Frame { m: &raw mut (*e).m, number: Some((*e).number as u32), entry: e } }
    }

    /// Carries out an instruction that only means something to a processor's kernel mode:
    /// there is no interrupt request level here, and interrupts are not ours to hold.
    pub fn privileged(&mut self, sig: i32) -> bool {
        if sig != SIGILL || self.pc() & 3 != 0 {
            return false;
        }
        let i = unsafe { (self.pc() as *const u32).read() };
        let register = (i & 31) as usize;
        let v = match i & !31 {
            // msr daifset and daifclr, with any immediate
            i if i & 0xFFFF_F0C0 == 0xD503_40C0 => None,
            // msr daif, msr icc_pmr_el1
            0xD51B_4220 | 0xD518_4600 => None,
            // mrs daif, mrs icc_pmr_el1
            0xD53B_4220 | 0xD538_4600 => Some(0),
            // mrs tpidr_el1
            0xD538_D080 => Some(unsafe { wk_get_pcr() }),
            _ => return false,
        };
        if let Some(v) = v
            && register != 31
        {
            self.set_x(register, v);
        }
        self.set_pc(self.pc() + 4);
        true
    }

    /// Goes on with a function that gets the state at the fault, on the same stack.
    pub fn divert(&mut self, f: extern "C" fn(&mut Context, u64) -> !, record: &[u64]) {
        let size = CONTEXT_SIZE + 0x100;
        let at = ((self.sp() - size as u64) & !0xF) as *mut u8;
        unsafe {
            std::ptr::write_bytes(at, 0, size);
            self.save_context(at);
            let r = at.add(CONTEXT_SIZE);
            std::ptr::copy_nonoverlapping(record.as_ptr(), r.cast(), record.len());
            self.set_x(0, at as u64);
            self.set_x(1, r as u64);
            self.set_x(18, ours());
        }
        self.redirect(f as *const () as u64, at as u64);
    }
}

/// Where a thread was when it let the guest run.
struct Callout {
    save: u64,
    entry: *mut Entry,
}
thread_local! {
    static CALLOUTS: RefCell<Vec<Callout>> = const { RefCell::new(vec![]) };
}

/// The guest's stack pointer when it entered the kernel.
pub fn guest_sp() -> u64 {
    unsafe { (*stack()).m.sp }
}

/// Runs guest code at `pc` until `end_callout`, whose value this returns.
pub fn callout(pc: u64, sp: u64) -> u64 {
    let old = stack();
    let mut save = 0u64;
    let here = &raw mut save;
    CALLOUTS.with_borrow_mut(|c| c.push(Callout { save: here as u64, entry: old }));
    // The registers that are pushed fit in between.
    set_stack(here as usize - 1024);
    let e = stack();
    unsafe {
        std::ptr::write_bytes(e, 0, 1);
        (*e).fp.magic = FPSIMD_MAGIC;
        (*e).fp.size = size_of::<Fp>() as u32;
        (*e).m.pc = pc;
        (*e).m.sp = sp;
        (*e).m.x[18] = (*old).m.x[18];
        wk_callout(here, e)
    }
}

/// Ends the innermost `callout`. Returns only if there is none.
pub fn end_callout(value: u64) {
    let Some(c) = CALLOUTS.with_borrow_mut(Vec::pop) else { return };
    unsafe {
        let save = (c.save as *const u64).read();
        restore_stack(c.entry);
        wk_callout_return(save, value)
    }
}

/// Lays out what KiUserCallbackDispatcher expects on the guest's stack.
pub fn callback_frame(number: u32, input: &[u8]) -> u64 {
    let old = guest_sp();
    let buffer = (old - 0x10 - input.len() as u64) & !0xF;
    let sp = buffer - 0x30;
    crate::nt::thread::reach_stack(old, sp);
    unsafe {
        vm::store(buffer, input);
        let m = &(*stack()).m;
        // Then x30, and the stack pointer and pc to unwind to.
        let words = [buffer, input.len() as u64 | u64::from(number) << 32, 0, m.x[30], old, m.pc];
        vm::write(sp, words);
    }
    sp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_end_of_user_mode_is_the_guests() {
        unsafe {
            let (theirs, narrow, wide): (u64, u64, u64);
            std::arch::asm!(".inst {}", ".inst {}", ".inst {}", const USER_END | 3, const mov_bit(38) | 4, const mov_bit(46) | 5,
                out("x3") theirs, out("x4") narrow, out("x5") wide);
            assert_eq!([theirs, narrow, wide], [0x7FFF_FFFF_0000, 1 << 38, 1 << 46]);
            assert!((narrow..=wide).contains(&vm::guest_end()));
        }
        let mut code = [USER_END | 9, USER_END | 8, 0xD65F_03C0].map(u32::to_le_bytes).concat();
        lower_immediates(&mut code, |at| at == 4);
        assert_eq!(code, [mov_bit(vm::guest_end().ilog2()) | 9, USER_END | 8, 0xD65F_03C0].map(u32::to_le_bytes).concat());
    }

    #[test]
    fn finds_what_code_refers_to() {
        let (at, back) = (0x14090_2D70, 0x1402E_C788);
        // pacibsp; bl back; cmp w9, #0x61; ldr x10, [x0, #0x4b0]
        let c = code(&[0xD503_237F, 0x97E7_A685, 0x7101_853F, 0xF942_580A]);
        assert_eq!(first_call(&c, at), Some(back));
        assert!(loads_field(&c, 0x4B0) && !loads_field(&c, 0x4B8));
        assert_eq!((first_call(&c[8..], at), first_variable(&c, at)), (None, None));
        // adrp x8, +0xb26 pages; add x0, x8, #0xf80; and backwards
        let c = code(&[0xD503_201F, 0xD000_5928, 0x913E_0100]);
        assert_eq!(first_variable(&c, 0x1402E_C7B4), Some(0x140E1_2F80));
        let c = code(&[0xF0FF_FFE8, 0x913E_0100]);
        assert_eq!(first_variable(&c, 0x1402E_C7B8), Some(0x1402E_BF80));
        assert_eq!(first_variable(&code(&[0xF0FF_FFE8, 0x913E_0120]), 0x1000), None);
    }

    #[test]
    fn finds_what_functions_have_in_common() {
        // Three with the number behind them, of which the first calls the others, and then itself.
        // The fourth calls two as well, and does not have it.
        let bl = |from: u32, to: u32| 0x9400_0000 | to.wrapping_sub(from) >> 2 & 0x3FF_FFFF;
        let tag = u32::from_le_bytes(*b"Tag ");
        let mut m = code(&[bl(0, 0x10), bl(4, 0x18), bl(8, 0), tag, 0xD65F_03C0, tag, bl(0x18, 0x10), tag, bl(0x20, 0), bl(0x24, 0x10)]);
        m.resize(0x40, 0);
        // The lengths in the entries, but for one.
        m.extend(code(&[0, 4 << 2 | 1, 0x10, 2 << 2 | 1, 0x18, 0x60, 0x20, 2 << 2 | 2]));
        m.extend(code(&[2 | 1 << 20, 0]));
        m.extend(code(&[0x10, 3]));
        let parts = functions(&m, (0x40, 0x20));
        assert_eq!(parts.iter().map(|p| (p.start, p.end, p.function)).collect::<Vec<_>>(), [(0, 0x10, 0), (0x10, 0x18, 0x10), (0x18, 0x20, 0x18), (0x20, 0x28, 0x20)]);
        assert!(functions(&m, (0x68, 8)).is_empty());
        assert_eq!(centre(&m, &parts, *b"Tag "), Some((0, 2)));
        assert_eq!(centre(&m, &parts, *b"None"), None);
    }

    #[test]
    fn finds_what_is_stored_together() {
        // adrp x8, 1 page; add x9, x8, #0x760; adrp x8, 2 pages; add x1, x8, #0x2f0; stp x9, x8, [x1, #0x120];
        // adrp x8, 3 pages; ldr x8, [x8, #0xb00]; stp x9, x8, [x1, #0x130]
        let all = [0xB000_0008, 0x911D_8109, 0xD000_0008, 0x910B_C101, 0xA912_2029, 0xF000_0008, 0xF945_8108, 0xA913_2029];
        let find = |c: &[u32]| stored_together(&code(c), 0x5000, 0x6760, 0x8B00);
        assert_eq!(find(&all), Some(0x7410));
        // Not if it is another variable, its address, or if a call comes between.
        assert_eq!(stored_together(&code(&all), 0x5000, 0x6760, 0x8B08), None);
        let mut other = all;
        other[6] = 0x912C_0108;
        assert_eq!(find(&other), None);
        let mut other = all.to_vec();
        other.insert(4, 0xD63F_0100);
        assert_eq!(find(&other), None);
    }
}

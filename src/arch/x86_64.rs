use super::Start;
use crate::{kernel::Apc, vm};
use libc::{ucontext_t, *};
use std::arch::x86_64::{__cpuid, __cpuid_count};

mod access;
mod entry;
mod host;
mod kmode;
pub use access::*;
pub use host::*;
pub use kmode::*;
pub use entry::{
    ENTRY_SLOT, call_on, close_kernel, entry, handler, is_narrow, open_kernel, protect, rewrite, set_stack, sigreturn,
    stack,
};
pub use entry::{narrow_runs, set_narrow};
use entry::{Entry, SEGMENTS};

pub const MACHINE: u16 = 0x8664;
/// The machine of 32-bit programs, which the processor runs as well.
pub const NARROW_MACHINE: Option<u16> = Some(0x14C);
/// GS, FS, ES, DS, CS and SS.
pub const NARROW_SEGMENTS: [u32; 6] = [0x2B, 0x53, 0x2B, 0x2B, 0x23, 0x2B];
/// Of the programs that a translator of the guest's runs.
pub const TRANSLATED_MACHINE: Option<u16> = None;
pub const AUDIT_ARCH: u32 = 0xC000_003E;
/// PROCESSOR_ARCHITECTURE_AMD64
pub const PROCESSOR_ARCHITECTURE: u16 = 9;
/// Among the bits of what the system makes of the processor: pages of data cannot be executed, and
/// in 32-bit programs neither.
pub const NO_EXECUTE: u32 = 0xA000_0000;
/// How far apart data of different processors should lie.
pub const SHARED_ALIGNMENT: u32 = 64;
pub const PROCESSOR_ARCHITECTURE_NAME: &str = "AMD64";

pub const CONTEXT_SIZE: usize = 0x4D0;
const CONTEXT_FULL: u32 = 0x0010_000B;
pub const CONTEXT_FLAGS: usize = 0x30;
const CTX_FLAGS: usize = CONTEXT_FLAGS;
/// What is in a CONTEXT, by the flags for it: for control, integers, segments, the x87 and SSE
/// units, debugging.
pub const CONTEXT_PARTS: &[(u32, std::ops::Range<usize>)] = &[
    (1, 0x38..0x3A), (1, 0x42..0x48), (1, 0x98..0xA0), (1, 0xF8..0x100), (2, 0x78..0x98), (2, 0xA0..0xF8),
    (4, 0x3A..0x42), (8, 0x34..0x38), (8, 0x100..0x300), (0x10, 0x48..0x78),
];
const CTX_FLTSAVE: usize = 0x100;

/// CONTEXT offsets of the integer registers and the matching `gregs` index.
const REGS: [(usize, i32); 17] = [
    (0x78, REG_RAX),
    (0x80, REG_RCX),
    (0x88, REG_RDX),
    (0x90, REG_RBX),
    (0x98, REG_RSP),
    (0xA0, REG_RBP),
    (0xA8, REG_RSI),
    (0xB0, REG_RDI),
    (0xB8, REG_R8),
    (0xC0, REG_R9),
    (0xC8, REG_R10),
    (0xD0, REG_R11),
    (0xD8, REG_R12),
    (0xE0, REG_R13),
    (0xE8, REG_R14),
    (0xF0, REG_R15),
    (0xF8, REG_RIP),
];

/// The code segment of 32-bit code, with Windows as with the host.
const NARROW_CS: u64 = 0x23;
/// What Windows has in FS.
const NT_FS: u16 = 0x53;

/// The length of an instruction that loads FS from a register, otherwise 0.
fn loads_fs(code: &[u8; 3]) -> u64 {
    match *code {
        [0x8E, 0xE0..=0xE7, _] => 2,
        [0x40..=0x4F, 0x8E, 0xE0..=0xE7] => 3,
        _ => 0,
    }
}

/// Whether code is at an instruction that only the kernel may use.
fn privileged(code: &[u8; 4]) -> bool {
    let i = code.iter().position(|b| !matches!(b, 0x40..=0x4F | 0x66 | 0xF2 | 0xF3)).unwrap_or(0);
    match code[i] {
        // hlt, cli, sti, in, out, ins, outs
        0xF4 | 0xFA | 0xFB | 0xE4..=0xE7 | 0xEC..=0xEF | 0x6C..=0x6F => true,
        // lgdt and the like; clts, invd, wbinvd; control and debug registers; model-specific ones
        0x0F => matches!(code.get(i + 1), Some(0x00 | 0x01 | 0x06 | 0x08 | 0x09 | 0x20..=0x23 | 0x30 | 0x32)),
        _ => false,
    }
}

/// The registers of a guest thread that is in the kernel, by a signal or by a call.
pub struct Frame {
    gregs: *mut i64,
    /// An `fxsave` area.
    fp: *mut u8,
    /// Null for a signal.
    entry: *mut Entry,
}

impl Frame {
    /// # Safety
    /// `uc` is the context argument of a signal handler that is still running.
    pub unsafe fn new(uc: *mut c_void) -> Self {
        let m = unsafe { &mut (*uc.cast::<ucontext_t>()).uc_mcontext };
        Frame { gregs: m.gregs.as_mut_ptr(), fp: m.fpregs.cast(), entry: std::ptr::null_mut() }
    }
    /// # Safety
    /// `e` is what the calling thread entered the kernel with.
    pub unsafe fn entered(e: *mut Entry) -> Self {
        unsafe { Frame { gregs: (&raw mut (*e).gregs).cast(), fp: (&raw mut (*e).fp).cast(), entry: e } }
    }
    /// To be called before anything but the arguments and the result is used.
    fn whole(&self) {
        if let Some(e) = unsafe { self.entry.as_mut() }
            && e.whole == 0
        {
            e.complete();
        }
    }
    fn reg(&self, r: i32) -> u64 {
        unsafe { *self.gregs.add(r as usize) as u64 }
    }
    fn set_reg(&mut self, r: i32, v: u64) {
        unsafe { *self.gregs.add(r as usize) = v as i64 }
    }
    pub fn pc(&self) -> u64 {
        self.reg(REG_RIP)
    }
    pub fn set_pc(&mut self, v: u64) {
        self.whole();
        self.set_reg(REG_RIP, v)
    }
    pub fn sp(&self) -> u64 {
        self.reg(REG_RSP)
    }
    /// Only the table and the place in it count. The stubs for 32-bit code have in the upper half
    /// how wow64cpu.dll is to pass the arguments on.
    pub fn syscall_number(&self) -> u32 {
        self.reg(REG_RAX) as u32 & 0x3FFF
    }
    pub fn arg(&self, i: usize) -> u64 {
        match i {
            0 => self.reg(REG_R10),
            1 => self.reg(REG_RDX),
            2 => self.reg(REG_R8),
            3 => self.reg(REG_R9),
            // Return address, then the 32-byte home area, then the fifth argument.
            _ => unsafe { vm::read(self.sp() + 8 * (1 + i as u64)) },
        }
    }
    /// Where an argument is that is not in a register: after the return address and a home
    /// area for the four that are.
    pub fn arg_at(&self, i: usize) -> Option<u64> {
        (i >= 4).then(|| self.sp().wrapping_add(8 * (1 + i as u64)))
    }
    pub fn set_ret(&mut self, v: u64) {
        self.set_reg(REG_RAX, v)
    }
    pub fn ret(&self) -> u64 {
        self.reg(REG_RAX)
    }
    /// The next bytes of the code, and zeros for those on another page.
    fn code<const N: usize>(&self) -> [u8; N] {
        let pc = self.pc();
        std::array::from_fn(|i| if (pc as usize & 0xFFF) + i < 0x1000 { unsafe { vm::read(pc + i as u64) } } else { 0 })
    }
    /// Whether this is 32-bit code.
    pub fn is_narrow(&self) -> bool {
        self.segments() & 0xFFFF == NARROW_CS
    }
    fn segments(&self) -> u64 {
        self.reg(REG_CSGSFS)
    }
    fn set_narrow(&mut self, on: bool) {
        self.set_reg(REG_CSGSFS, SEGMENTS as u64 & !0xFFFF | if on { NARROW_CS } else { SEGMENTS as u64 & 0xFFFF })
    }
    /// For a system call of 32-bit code, which no Windows serves: whether its pc is known, and is now
    /// that of the instruction.
    pub fn back_to_call(&mut self) -> bool {
        // `int 0x80`. For `syscall` the host has its own pc here.
        let known = self.pc() < vm::GUEST_END;
        if known {
            self.set_reg(REG_RIP, self.pc() - 2);
        }
        known
    }
    /// The first arguments of a function that was just entered, for diagnostics.
    pub fn arguments(&self) -> String {
        [REG_RCX, REG_RDX, REG_R8, REG_R9].map(|r| format!("{:x}", self.reg(r))).join(", ")
    }
    /// Programs read counters without our help. But the host has no selector for FS like Windows:
    /// what is loaded there on the way to 32-bit code is there already, and remains.
    pub fn read_processor(&mut self, sig: i32) -> bool {
        if sig != SIGSEGV || !is_narrow() {
            return false;
        }
        if self.reg(REG_TRAPNO) == 13 && self.reg(REG_ERR) == u64::from(NT_FS & !3) {
            let n = loads_fs(&self.code());
            self.set_reg(REG_RIP, self.pc() + n);
            return n != 0;
        }
        self.is_narrow() && entry::lost_fs()
    }
    /// For general protection: whether only the kernel may use the instruction.
    pub fn is_privileged(&self) -> Option<bool> {
        (self.reg(REG_TRAPNO) == 13).then(|| privileged(&self.code()))
    }
    /// Makes the thread trap after each instruction.
    pub fn set_step(&mut self, on: bool) {
        let f = self.reg(REG_EFL) & !0x100;
        self.set_reg(REG_EFL, if on { f | 0x100 } else { f });
        self.whole();
    }
    pub fn next(&self) -> super::Step {
        let b: [u8; 4] = unsafe { vm::read(self.pc()) };
        // A prefix or two may come first.
        let i = b.iter().position(|b| !matches!(b, 0x40..=0x4F | 0xF2 | 0x3E)).unwrap_or(0).min(2);
        match (b[i], b[i + 1] >> 3 & 7) {
            (0xE8, _) | (0xFF, 2) => super::Step::Call,
            (0xFF, 4) => super::Step::Jump,
            (0xC3 | 0xC2, _) => super::Step::Return,
            _ => super::Step::Other,
        }
    }
    /// The return address of the stub, for diagnostics.
    pub fn caller(&self) -> u64 {
        unsafe { vm::read(self.sp()) }
    }
    /// Whether the fault was a write, an instruction fetch or a read, as NT numbers them.
    pub fn fault_kind(&self) -> u64 {
        let err = self.reg(REG_ERR);
        if err & 0x10 != 0 {
            8
        } else {
            (err >> 1) & 1
        }
    }

    /// Reads the software interrupt that faulted. Debug services are stepped over.
    pub fn trap(&mut self) -> Option<super::Trap> {
        let pc = self.pc();
        // General protection: the only fault of an `int` user mode may not use.
        if self.reg(REG_TRAPNO) != 13 || unsafe { vm::read::<u8>(pc) } != 0xCD {
            return None;
        }
        Some(match unsafe { vm::read::<u8>(pc + 1) } {
            0x29 => super::Trap::FailFast(self.reg(REG_RCX)),
            0x2C => super::Trap::Assert,
            0x2D => {
                let (service, text, len) = (self.reg(REG_RAX) as u32, self.reg(REG_RCX), self.reg(REG_RDX) & 0xFFFF);
                let serves = (1..=5).contains(&service);
                // An `int3` follows, which the kernel skips too. If there is no such service, this is
                // a breakpoint, and as after one of a byte, a byte back from where it is reported.
                self.set_reg(REG_RIP, pc + if serves { 3 } else { 1 });
                match service {
                    1 => super::Trap::Print(text, len),
                    _ if serves => super::Trap::Debug,
                    _ => super::Trap::Break(pc + 2),
                }
            }
            _ => return None,
        })
    }

    /// Continues elsewhere with another stack.
    pub fn redirect(&mut self, pc: u64, sp: u64) {
        self.whole();
        self.set_narrow(false);
        self.set_reg(REG_RIP, pc);
        self.set_reg(REG_RSP, sp);
        // Not in single steps, nor with string instructions going down.
        self.set_reg(REG_EFL, self.reg(REG_EFL) & !0x500);
    }

    /// Calls KiUserApcDispatcher, which continues with the present registers afterwards.
    pub fn apc(&mut self, entry: u64, apc: &Apc) {
        const SIZE: usize = 0x560;
        const DATA: usize = 0x510;
        let [routine, a, mut b, c] = apc.call;
        let at = (self.sp() - 0x80 - SIZE as u64) & !0xF;
        let mut f = [0u8; SIZE];
        unsafe { self.save_context(f.as_mut_ptr()) };
        if apc.data {
            // APC_CALLBACK_DATA
            f[DATA..DATA + 8].copy_from_slice(&b.to_le_bytes());
            f[DATA + 8..DATA + 16].copy_from_slice(&at.to_le_bytes());
            b = at + DATA as u64;
        }
        // The home area of the CONTEXT carries the call.
        for (to, v) in f.as_chunks_mut::<8>().0.iter_mut().zip([a, b, c, routine]) {
            to.copy_from_slice(&v.to_le_bytes());
        }
        // KCONTINUE_ARGUMENT: unwind, then test for more APCs if the thread has waited for them,
        // and take those that do not ask for that.
        (f[0x4F0], f[0x4F4]) = (1, if apc.special { 2 } else { 3 });
        self.save_machine(&mut f[0x530..]);
        unsafe { vm::write(at, f) };
        self.redirect(entry, at);
    }

    pub fn start(&mut self, s: &Start) {
        self.whole();
        for (_, r) in REGS {
            self.set_reg(r, 0);
        }
        self.set_reg(REG_RIP, s.pc);
        self.set_reg(REG_RSP, s.sp);
        self.set_reg(REG_RCX, s.args[0]);
        self.set_reg(REG_RDX, s.args[1]);
        self.set_reg(REG_EFL, 0x202);
        unsafe {
            if !self.fp.is_null() {
                (self.fp as *mut u16).write(0x27F);
                (self.fp.add(24) as *mut u32).write(0x1F80);
            }
        }
        set_teb(s.teb);
        if is_narrow() {
            entry::share_fs(s.teb);
        }
    }

    /// # Safety
    /// `ctx` points to `CONTEXT_SIZE` writable bytes.
    pub unsafe fn save_context(&self, ctx: *mut u8) {
        self.whole();
        unsafe {
            let flags = ctx.add(CTX_FLAGS) as *mut u32;
            flags.write_unaligned(CONTEXT_FULL);
            for (off, r) in REGS {
                (ctx.add(off) as *mut u64).write_unaligned(self.reg(r));
            }
            (ctx.add(0x38) as *mut [u16; 6]).write_unaligned([self.segments() as u16, 0x2B, 0x2B, NT_FS, 0x2B, 0x2B]);
            (ctx.add(0x44) as *mut u32).write_unaligned(self.reg(REG_EFL) as u32);
            let fp = self.fp;
            if !fp.is_null() {
                std::ptr::copy_nonoverlapping(fp, ctx.add(CTX_FLTSAVE), 416);
                (ctx.add(0x34) as *mut u32)
                    .write_unaligned((fp.add(24) as *const u32).read_unaligned());
            }
        }
    }

    /// What KiUserExceptionDispatcher finds at its stack pointer, but for the record.
    pub fn save_exception(&self, f: &mut [u8; EXCEPTION_FRAME_SIZE as usize]) {
        unsafe { self.save_context(f.as_mut_ptr()) };
        self.save_machine(&mut f[0x590..]);
    }
    /// MACHINE_FRAME, as the processor leaves one behind: who unwinds goes on from there, not from
    /// the CONTEXT.
    fn save_machine(&self, to: &mut [u8]) {
        let all = [self.reg(REG_RIP), u64::from(self.segments() as u16), self.reg(REG_EFL), self.reg(REG_RSP), 0x2B];
        to.as_chunks_mut::<8>().0.iter_mut().zip(all).for_each(|(to, v)| *to = v.to_le_bytes());
    }

    /// # Safety
    /// `ctx` points to `CONTEXT_SIZE` readable bytes.
    pub unsafe fn load_context(&mut self, ctx: *const u8) {
        self.whole();
        unsafe {
            let flags = (ctx.add(CTX_FLAGS) as *const u32).read_unaligned();
            for (off, r) in REGS {
                let control = matches!(r, REG_RIP | REG_RSP);
                if flags & if control { 1 } else { 2 } != 0 {
                    self.set_reg(r, (ctx.add(off) as *const u64).read_unaligned());
                }
            }
            if flags & 1 != 0 {
                self.set_narrow(is_narrow() && u64::from((ctx.add(0x38) as *const u16).read_unaligned()) == NARROW_CS);
                let fl = (ctx.add(0x44) as *const u32).read_unaligned();
                self.set_reg(REG_EFL, u64::from(fl & 0x0004_0DD5 | 0x202));
            }
            let fp = self.fp;
            if flags & 8 != 0 && !fp.is_null() {
                std::ptr::copy_nonoverlapping(ctx.add(CTX_FLTSAVE), fp, 416);
                // Reserved MXCSR bits would make sigreturn fail.
                let mx = fp.add(24) as *mut u32;
                mx.write_unaligned(mx.read_unaligned() & 0xFFFF);
            }
        }
    }

    pub fn dump(&self) -> String {
        let names = "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15 rip";
        names
            .split(' ')
            .zip(REGS)
            .map(|(n, (_, r))| format!("{n}={:x}", self.reg(r)))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Where guest code and drivers find the TEB.
pub fn set_teb(teb: u64) {
    const ARCH_SET_GS: c_int = 0x1001;
    unsafe { syscall(SYS_arch_prctl, ARCH_SET_GS, teb) };
}
/// Tells drivers that run in this host thread which of their threads it is. They look where
/// the guest has its TEB, in a field that is reserved for debuggers.
pub fn set_current_thread(teb: u64, thread: u64) {
    unsafe { ((teb + 0x188) as *mut u64).write(thread) }
}
/// Processors see by themselves that code was written.
pub fn flush_code(_at: u64, _len: u64) {}

/// Writes a number that no other processor finds half written. All of it is in one line of memory.
///
/// # Safety
/// As for `vm::write`.
pub unsafe fn write_at_once(at: u64, v: u64) {
    unsafe { crate::vm::write(at, v) }
}
/// Whether the processor has to be told of code that was written.
pub const CODE_IS_SEPARATE: bool = false;

/// What the host makes of the trap instructions that NT serves.
pub const TRAP_SIGNAL: i32 = libc::SIGSEGV;

/// The stack pointer at a function's entry, as if it had been called, below `top`.
pub fn entry_sp(top: u64) -> u64 {
    (top & !0xF) - 0x28
}

/// Fills a CONTEXT for a thread that has not run yet.
///
/// # Safety
/// `ctx` points to `CONTEXT_SIZE` writable zeroed bytes.
pub unsafe fn initial_context(ctx: *mut u8, pc: u64, sp: u64, args: [u64; 2]) {
    unsafe {
        let w64 = |off: usize, v: u64| (ctx.add(off) as *mut u64).write_unaligned(v);
        w64(0xF8, pc);
        w64(0x98, sp);
        w64(0x80, args[0]);
        w64(0x88, args[1]);
        (ctx.add(CTX_FLAGS) as *mut u32).write_unaligned(CONTEXT_FULL);
        (ctx.add(0x34) as *mut u32).write_unaligned(0x1F80);
        (ctx.add(0x38) as *mut [u16; 6]).write_unaligned([0x33, 0x2B, 0x2B, NT_FS, 0x2B, 0x2B]);
        (ctx.add(0x44) as *mut u32).write_unaligned(0x202);
        (ctx.add(CTX_FLTSAVE) as *mut u16).write_unaligned(0x27F);
        (ctx.add(CTX_FLTSAVE + 24) as *mut u32).write_unaligned(0x1F80);
        (ctx.add(CTX_FLTSAVE + 28) as *mut u32).write_unaligned(0xFFFF);
    }
}

/// The offset of the EXCEPTION_RECORD from the stack pointer that
/// `KiUserExceptionDispatcher` starts with; the CONTEXT is at the stack pointer.
pub const EXCEPTION_RECORD_OFFSET: u64 = 0x4F0;
pub const EXCEPTION_FRAME_SIZE: u64 = 0x5C0;

/// The system call number of an ntdll stub: `mov r10, rcx; mov eax, imm32`.
pub fn decode_stub(code: &[u8]) -> Option<u32> {
    let n = code.strip_prefix(&[0x4C, 0x8B, 0xD1, 0xB8])?;
    Some(u32::from_le_bytes(n.get(..4)?.try_into().ok()?))
}

/// Where registers are in the CONTEXT of 32 bits, the other one, and how many bytes they have there.
const NARROW: [(usize, usize, usize); 12] = [
    (0x9C, 0xB0, 4), (0xA0, 0xA8, 4), (0xA4, 0x90, 4), (0xA8, 0x88, 4), (0xAC, 0x80, 4), (0xB0, 0x78, 4),
    (0xB4, 0xA0, 4), (0xB8, 0xF8, 4), (0xBC, 0x38, 2), (0xC0, 0x44, 4), (0xC4, 0x98, 4),
    // What `fxsave` writes.
    (0xCC, CTX_FLTSAVE, 512),
];
/// Writes the registers of a thread that is in 32-bit code to a CONTEXT of 32 bits. False if it is
/// in other code.
pub fn narrow_context(ctx: &[u8], narrow: &mut [u8]) -> bool {
    if ctx[0x38..0x3A] != (NARROW_CS as u16).to_le_bytes() {
        return false;
    }
    for (to, from, n) in NARROW {
        narrow[to..to + n].copy_from_slice(&ctx[from..from + n]);
    }
    true
}
/// The other way round. The thread stays in 32-bit code.
pub fn set_narrow_context(ctx: &mut [u8], narrow: &[u8]) {
    for (from, to, n) in NARROW.into_iter().filter(|r| r.1 != 0x38) {
        // The upper halves of registers are not there for such code.
        ctx[to..to + n.next_multiple_of(8).min(if to == 0x44 { 4 } else { 512 })].fill(0);
        ctx[to..to + n].copy_from_slice(&narrow[from..from + n]);
    }
    ctx[0x34..0x38].copy_from_slice(&narrow[0xCC + 24..0xCC + 28]);
    ctx[CTX_FLAGS..CTX_FLAGS + 4].copy_from_slice(&CONTEXT_FULL.to_le_bytes());
}

/// Who made the processor.
pub fn processor_vendor() -> String {
    let v = __cpuid(0);
    String::from_utf8_lossy(&[v.ebx, v.edx, v.ecx].map(u32::to_le_bytes).concat()).into()
}

/// The processor's family, and its model and stepping as Windows has them in one.
pub fn processor_level() -> (u16, u16) {
    signature(__cpuid(1).eax)
}

/// What the tables of a firmware have: leaf 1, its signature and features.
pub fn processor_id() -> u64 {
    let one = __cpuid(1);
    u64::from(one.edx) << 32 | u64::from(one.eax)
}

/// Programs ask the processor itself.
pub fn identity() -> Vec<(u16, u64)> {
    vec![]
}

pub fn processor_identifier() -> String {
    let (level, revision) = processor_level();
    let name = if processor_vendor() == "GenuineIntel" { "Intel64" } else { "AMD64" };
    format!("{name} Family {level} Model {} Stepping {}", revision >> 8, revision & 0xFF)
}

/// Family and revision from leaf 1. The extended parts only count for some families.
fn signature(s: u32) -> (u16, u16) {
    let (family, model) = (s >> 8 & 15, s >> 4 & 15);
    let level = if family == 15 { family + (s >> 20 & 0xFF) } else { family };
    let model = if matches!(family, 6 | 15) { model | (s >> 16 & 15) << 4 } else { model };
    (level as u16, (model << 8 | s & 15) as u16)
}

/// The speed at which the processor counts time, which is its nominal one; this takes a while to measure.
/// None if it counts at another speed when it sleeps or saves power.
pub fn nominal_megahertz() -> Option<u32> {
    const ALWAYS_THE_SAME: u32 = 1 << 8;
    if __cpuid(0x8000_0000).eax < 0x8000_0007 || __cpuid(0x8000_0007).edx & ALWAYS_THE_SAME == 0 {
        return None;
    }
    let ticks = || unsafe { core::arch::x86_64::_rdtsc() };
    let (start, from) = (std::time::Instant::now(), ticks());
    while start.elapsed().as_millis() < 10 {
        std::hint::spin_loop();
    }
    let (time, n) = (start.elapsed().as_nanos() as u64, ticks() - from);
    Some((n * 1000 / time) as u32)
}

/// KUSER_SHARED_DATA.ProcessorFeatures entries that are set.
pub fn processor_features() -> Vec<usize> {
    let (one, ext) = (__cpuid(1), __cpuid(0x8000_0001));
    let seven = if __cpuid(0).eax >= 7 { __cpuid_count(7, 0).ebx } else { 0 };
    features(one.ecx, one.edx, seven, ext.edx)
}

/// Not among them: AVX, since contexts have no extended state here; FSGSBASE, since the
/// kernel's own thread data is at FS; RDPID, since the host's numbers have the node in them.
fn features(c1: u32, d1: u32, b7: u32, dx: u32) -> Vec<usize> {
    let bits = [
        // CMPXCHG8B, MMX, SSE, RDTSC, PAE, SSE2, NX, SSE3, CMPXCHG16B
        (2, d1 >> 8), (3, d1 >> 23), (6, d1 >> 25), (8, d1 >> 4), (9, d1 >> 6), (10, d1 >> 26), (12, dx >> 20), (13, c1),
        (14, c1 >> 13),
        // RDRAND, RDTSCP, SSSE3, SSE4.1, SSE4.2, ERMS
        (28, c1 >> 30), (32, dx >> 27), (36, c1 >> 9), (37, c1 >> 19), (38, c1 >> 20), (42, b7 >> 9),
        // FASTFAIL is the kernel's.
        (23, 1),
    ];
    bits.into_iter().filter(|b| b.1 & 1 != 0).map(|b| b.0).collect()
}

/// A return address as it lies on the stack.
pub fn return_address(word: u64) -> u64 {
    word
}

/// Whether the instruction before `pc` is a call.
pub fn follows_call(pc: u64) -> bool {
    let b = unsafe { std::slice::from_raw_parts((pc - 7) as *const u8, 7) };
    // call rel32; call r/m64 with a register, a displacement of 8 or 32 bits, or an address.
    let rm = |i: usize| b[i] == 0xFF && b[i + 1] >> 3 & 7 == 2;
    b[2] == 0xE8 || rm(5) || rm(4) || rm(3) || rm(1) || rm(0)
}

#[cfg(test)]
mod tests {
    use super::{features, loads_fs, privileged, signature};

    #[test]
    fn families_and_models() {
        // Family 6 and 25 with a model of two digits, 15 without, 5 where the rest does not count.
        assert_eq!(signature(0x0005_0654), (6, 0x5504));
        assert_eq!(signature(0x00A1_0F11), (25, 0x1101));
        assert_eq!(signature(0x0000_0F29), (15, 0x0209));
        assert_eq!(signature(0x00F1_0543), (5, 0x0403));
    }

    #[test]
    fn instructions_by_their_bytes() {
        // mov fs, r8d; mov fs, eax; mov gs, eax; mov fs, [rax]
        assert_eq!([[0x41, 0x8E, 0xE0], [0x8E, 0xE0, 0xF4], [0x8E, 0xE8, 0], [0x8E, 0x20, 0]].map(|c| loads_fs(&c)), [3, 2, 0, 0]);
        // hlt; in ax, dx; mov rax, cr0; mov r8, cr8
        assert!([[0xF4, 0, 0, 0], [0x66, 0xED, 0, 0], [0x0F, 0x20, 0xC0, 0], [0x44, 0x0F, 0x20, 0xC0]].iter().all(privileged));
        // mov eax, [rcx]; int 0x2e; movups xmm0, [rcx]
        assert!(![[0x8B, 0x01, 0, 0], [0xCD, 0x2E, 0, 0], [0x0F, 0x10, 0x01, 0]].iter().any(privileged));
    }

    #[test]
    fn features_by_their_bits() {
        assert_eq!(features(0, 0, 0, 0), [23]);
        assert_eq!(features(1 << 30 | 1 << 20, 1 << 4, 1 << 9, 1 << 20), [8, 12, 28, 38, 42, 23]);
    }
}

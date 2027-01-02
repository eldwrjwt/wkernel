use super::Start;
use crate::{kernel::Apc, vm};
use libc::{c_void, ucontext_t};
use std::{
    arch::asm,
    mem::offset_of,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

mod kmode;
pub use kmode::*;

mod entry;
pub use entry::*;

mod across;

mod ordered;
pub use ordered::told;

mod lrcpc;
pub use lrcpc::tell_host_level;

mod access;
pub use access::*;

mod host;
pub use host::*;

pub const MACHINE: u16 = 0xAA64;
pub const AUDIT_ARCH: u32 = 0xC000_00B7;
/// PROCESSOR_ARCHITECTURE_ARM64
pub const PROCESSOR_ARCHITECTURE: u16 = 12;
/// What these bits are on ARM64 is not known.
pub const NO_EXECUTE: u32 = 0;
/// How far apart data of different processors should lie.
pub const SHARED_ALIGNMENT: u32 = 128;
pub const PROCESSOR_ARCHITECTURE_NAME: &str = "ARM64";
/// Who made the processor.
pub fn processor_vendor() -> String {
    "ARM Limited".into()
}

/// What the tables of a firmware have: the register with maker, part and revision.
pub fn processor_id() -> u64 {
    host_identity().iter().find(|r| r.0 == 0x4000).map_or(0, |r| r.1)
}

/// The processor's part number and revision.
pub fn processor_level() -> (u16, u16) {
    let midr = host_identity().iter().find(|r| r.0 == 0x4000).map_or(0, |r| r.1);
    ((midr >> 4) as u16 & 0xFFF, (midr >> 12) as u16 & 0xF00 | midr as u16 & 0xF)
}

/// The registers that tell what the processor is and can do, as far as the host shows them, by the
/// numbers in the instructions that read them.
fn host_identity() -> Vec<(u16, u64)> {
    macro_rules! read {
        ($($op1:literal $crm:literal $op2:literal),*) => {
            vec![$((0x4000 | $op1 << 11 | $crm << 3 | $op2, {
                let v: u64;
                unsafe { asm!(concat!("mrs {}, s3_", $op1, "_c0_c", $crm, "_", $op2), out(reg) v, options(nomem, nostack)) };
                v
            })),*]
        };
    }
    // The cache type and how much DC ZVA clears: these can always be read.
    let mut all = read!(3 0 1, 3 0 7);
    if unsafe { libc::getauxval(libc::AT_HWCAP) } & libc::HWCAP_CPUID != 0 {
        // MIDR, PFR0 to 2, ZFR0, SMFR0, DFR0 and 1, ISAR0 to 2, MMFR0 to 3.
        all.extend(read!(0 0 0, 0 4 0, 0 4 1, 0 4 2, 0 4 4, 0 4 5, 0 5 0, 0 5 1, 0 6 0, 0 6 1, 0 6 2, 0 7 0, 0 7 1, 0 7 2, 0 7 3));
    }
    all
}
/// What the registry tells programs of them: these instructions are not for programs of Windows.
/// Where the host shows less than there is, programs are not to use it either, and one thing may be
/// told of less, see `lrcpc`. For the first process, as it takes a measurement.
pub fn identity() -> Vec<(u16, u64)> {
    let mut all = host_identity();
    for (_, v) in all.iter_mut().filter(|r| r.0 == lrcpc::REGISTER) {
        *v = lrcpc::shown(*v);
    }
    all
}

pub fn processor_identifier() -> String {
    let (level, revision) = processor_level();
    format!("ARMv8 (64-bit) Family 8 Model {level:X} Revision {revision:X}")
}

pub const CONTEXT_SIZE: usize = 0x390;
const CONTEXT_FULL: u32 = 0x0040_0007;
pub const CONTEXT_FLAGS: usize = 0;
/// What is in a CONTEXT, by the flags for it: for control, integers, the vector unit, debugging.
pub const CONTEXT_PARTS: &[(u32, std::ops::Range<usize>)] =
    &[(1, 0x4..0x8), (1, 0xF0..0x110), (2, 0x8..0xF0), (4, 0x110..0x318), (8, 0x318..0x390)];
const CTX_X0: usize = 0x8;
const CTX_SP: usize = 0x100;
const CTX_PC: usize = 0x108;
const CTX_V: usize = 0x110;
const CTX_FPCR: usize = 0x310;

const FPSIMD_MAGIC: u32 = 0x4650_8001;

/// The part of a signal frame that has the registers; records with more follow.
#[repr(C, align(16))]
pub struct Machine {
    fault: u64,
    x: [u64; 31],
    sp: u64,
    pc: u64,
    pstate: u64,
}
/// Where the records begin.
const RECORDS: usize = size_of::<Machine>();
const _: () = assert!(RECORDS == 288 && offset_of!(Machine, pstate) == 272);

/// The registers of a guest thread that is in the kernel, by a signal or by a call.
///
/// x18 holds the TEB. The frame keeps the guest's value, as our code has another one there.
pub struct Frame {
    m: *mut Machine,
    /// Of a system call that no `svc` made.
    number: Option<u32>,
    /// Null for a signal.
    entry: *mut Entry,
}

impl Frame {
    /// # Safety
    /// `uc` is the context argument of a signal handler that is still running.
    pub unsafe fn new(uc: *mut c_void) -> Self {
        Frame { m: unsafe { &raw mut (*uc.cast::<ucontext_t>()).uc_mcontext }.cast(), number: None, entry: std::ptr::null_mut() }
    }
    /// To be called before anything but the arguments and the result is used.
    fn whole(&self) {
        if let Some(e) = unsafe { self.entry.as_mut() }
            && e.fast != 0
        {
            e.complete();
        }
    }
    fn x(&self, i: usize) -> u64 {
        unsafe { (*self.m).x[i] }
    }
    fn set_x(&mut self, i: usize, v: u64) {
        unsafe { (*self.m).x[i] = v }
    }
    pub fn pc(&self) -> u64 {
        unsafe { (*self.m).pc }
    }
    pub fn set_pc(&mut self, v: u64) {
        self.whole();
        unsafe { (*self.m).pc = v }
    }
    pub fn sp(&self) -> u64 {
        unsafe { (*self.m).sp }
    }
    /// The number is the immediate of the `svc` before the pc.
    pub fn syscall_number(&self) -> u32 {
        if let Some(n) = self.number {
            return n;
        }
        let insn = unsafe { vm::read::<u32>(self.pc() - 4) };
        (insn >> 5) & 0xFFFF
    }
    pub fn arg(&self, i: usize) -> u64 {
        match self.arg_at(i) {
            None => self.x(i),
            Some(p) => unsafe { vm::read(p) },
        }
    }
    /// Where an argument is that is not in a register.
    pub fn arg_at(&self, i: usize) -> Option<u64> {
        // `str x16, [sp]`: the stubs for translated programs put a return address below the arguments,
        // as a call of x64 does.
        const PUSH: u32 = 0xF900_03F0;
        let below = || if (8..vm::guest_end()).contains(&self.pc()) && unsafe { vm::read::<u32>(self.pc() - 8) } == PUSH { 16 } else { 0 };
        i.checked_sub(8).map(|i| self.sp().wrapping_add(8 * i as u64 + below()))
    }
    pub fn set_ret(&mut self, v: u64) {
        self.set_x(0, v)
    }
    pub fn caller(&self) -> u64 {
        self.x(30)
    }
    pub fn ret(&self) -> u64 {
        self.x(0)
    }
    pub fn arguments(&self) -> String {
        [0, 1, 2, 3].map(|r| format!("{:x}", self.x(r))).join(", ")
    }
    /// Whether this is 32-bit code.
    pub fn is_narrow(&self) -> bool {
        false
    }
    pub fn back_to_call(&mut self) -> bool {
        false
    }
    /// For general protection, which other processors have.
    pub fn is_privileged(&self) -> Option<bool> {
        None
    }
    /// Carries out what Windows lets programs read of the processor and Linux does not: the
    /// counter of cycles, here that of the system's timer, which also only ever rises, and the
    /// exception level, which is 0.
    pub fn read_processor(&mut self, sig: i32) -> bool {
        let pc = self.pc();
        if sig != libc::SIGILL || pc & 3 != 0 {
            return false;
        }
        let i = unsafe { vm::read::<u32>(pc) };
        let v: u64 = match i & !31 {
            // mrs xN, pmccntr_el0
            0xD53B_9D00 => unsafe {
                let now;
                asm!("mrs {}, cntvct_el0", out(reg) now, options(nomem, nostack));
                now
            },
            // mrs xN, CurrentEL
            0xD538_4240 => 0,
            _ => return false,
        };
        if i & 31 != 31 {
            self.set_x((i & 31) as usize, v);
        }
        self.set_pc(pc + 4);
        true
    }
    /// Programs cannot make themselves step here.
    pub fn set_step(&mut self, _: bool) {}
    pub fn next(&self) -> super::Step {
        super::Step::Other
    }
    /// Reads the `brk` that trapped. Debug services are stepped over.
    pub fn trap(&mut self) -> Option<super::Trap> {
        let pc = self.pc();
        if pc & 3 != 0 {
            return None;
        }
        let i = unsafe { vm::read::<u32>(pc) };
        if i & 0xFFE0_001F != 0xD420_0000 {
            return None;
        }
        Some(match i >> 5 & 0xFFFF {
            0xF003 => super::Trap::FailFast(self.x(0)),
            0xF001 => super::Trap::Assert,
            0xF002 => {
                self.set_pc(pc + 4);
                if self.x(16) == 1 { super::Trap::Print(self.x(0), self.x(1) & 0xFFFF) } else { super::Trap::Debug }
            }
            0xF000 => return None,
            // The compiler's check before a division.
            0xF004 => super::Trap::Raise(0xC000_0094),
            0xF801..=0xF803 => super::Trap::Change(1 << (i >> 5 & 3)),
            // The others mean nothing to the system. The translator puts one where code was that
            // it has thrown away, and knows it by this.
            _ => super::Trap::Raise(crate::status::ILLEGAL_INSTRUCTION),
        })
    }
    pub fn fault_kind(&self) -> u64 {
        const ESR_MAGIC: u32 = 0x4553_5201;
        let Some(p) = self.record(ESR_MAGIC) else { return 0 };
        let esr = unsafe { (p.add(8) as *const u64).read() };
        match esr >> 26 & 0x3F {
            0x20 => 8,
            0x24 => esr >> 6 & 1,
            _ => 0,
        }
    }
    /// A record of the extension area of the signal frame.
    fn record(&self, magic: u32) -> Option<*mut u8> {
        unsafe {
            let mut p = self.m.cast::<u8>().add(RECORDS);
            loop {
                let [m, size] = (p as *const [u32; 2]).read();
                if m == magic {
                    return Some(p);
                }
                if m == 0 || size == 0 {
                    return None;
                }
                p = p.add(size as usize);
            }
        }
    }

    /// Continues elsewhere with another stack.
    pub fn redirect(&mut self, pc: u64, sp: u64) {
        self.whole();
        unsafe { (*self.m).sp = sp };
        self.set_pc(pc);
    }

    /// Calls KiUserApcDispatcher, which continues with the present registers afterwards.
    pub fn apc(&mut self, entry: u64, apc: &Apc) {
        const DATA: usize = APC_CONTEXT + CONTEXT_SIZE;
        let [routine, a, mut b, c] = apc.call;
        let at = (self.sp() - APC_FRAME) & !0xF;
        let mut f = [0u8; APC_FRAME as usize];
        unsafe { self.save_context(f[APC_CONTEXT..].as_mut_ptr()) };
        if apc.data {
            // APC_CALLBACK_DATA
            f[DATA..DATA + 8].copy_from_slice(&b.to_le_bytes());
            f[DATA + 8..DATA + 16].copy_from_slice(&(at + APC_CONTEXT as u64).to_le_bytes());
            b = at + DATA as u64;
        }
        // Then whether to test for more APCs, and that there is an APC_CALLBACK_DATA: a translated
        // program gets another CONTEXT in it.
        for (to, v) in f.as_chunks_mut::<8>().0.iter_mut().zip([routine, a, b, c, u64::from(!apc.special) | u64::from(apc.data) << 2]) {
            *to = v.to_le_bytes();
        }
        unsafe { vm::write(at, f) };
        self.redirect(entry, at);
    }

    pub fn start(&mut self, s: &Start) {
        self.whole();
        for i in 0..31 {
            self.set_x(i, 0);
        }
        self.set_x(0, s.args[0]);
        self.set_x(1, s.args[1]);
        self.set_x(18, s.teb);
        unsafe {
            (*self.m).sp = s.sp;
            (*self.m).pc = s.pc;
            (*self.m).pstate = 0;
        }
    }

    /// # Safety
    /// `ctx` points to `CONTEXT_SIZE` writable bytes.
    pub unsafe fn save_context(&self, ctx: *mut u8) {
        self.whole();
        unsafe {
            (ctx as *mut u32).write_unaligned(CONTEXT_FULL);
            (ctx.add(4) as *mut u32).write_unaligned((*self.m).pstate as u32);
            for i in 0..31 {
                (ctx.add(CTX_X0 + 8 * i) as *mut u64).write_unaligned(self.x(i));
            }
            (ctx.add(CTX_SP) as *mut u64).write_unaligned(self.sp());
            (ctx.add(CTX_PC) as *mut u64).write_unaligned(self.pc());
            if let Some(p) = self.record(FPSIMD_MAGIC) {
                let [fpsr, fpcr] = (p.add(8) as *const [u32; 2]).read();
                (ctx.add(CTX_FPCR) as *mut [u32; 2]).write_unaligned([fpcr, fpsr]);
                std::ptr::copy_nonoverlapping(p.add(16), ctx.add(CTX_V), 512);
            }
        }
    }

    /// What KiUserExceptionDispatcher finds at its stack pointer, but for the record. Who unwinds
    /// goes on from the CONTEXT.
    pub fn save_exception(&self, f: &mut [u8; EXCEPTION_FRAME_SIZE as usize]) {
        unsafe { self.save_context(f.as_mut_ptr()) };
    }

    /// # Safety
    /// `ctx` points to `CONTEXT_SIZE` readable bytes.
    pub unsafe fn load_context(&mut self, ctx: *const u8) {
        self.whole();
        unsafe {
            let flags = (ctx as *const u32).read_unaligned();
            let r64 = |off: usize| (ctx.add(off) as *const u64).read_unaligned();
            if flags & 2 != 0 {
                for i in 0..29 {
                    // x18 stays the TEB whatever the guest wrote there.
                    if i != 18 {
                        self.set_x(i, r64(CTX_X0 + 8 * i));
                    }
                }
            }
            if flags & 1 != 0 {
                self.set_x(29, r64(CTX_X0 + 8 * 29));
                self.set_x(30, r64(CTX_X0 + 8 * 30));
                (*self.m).sp = r64(CTX_SP);
                (*self.m).pc = r64(CTX_PC);
                let cpsr = (ctx.add(4) as *const u32).read_unaligned();
                (*self.m).pstate = u64::from(cpsr & 0xF000_0000);
            }
            if flags & 4 != 0
                && let Some(p) = self.record(FPSIMD_MAGIC)
            {
                let [fpcr, fpsr] = (ctx.add(CTX_FPCR) as *const [u32; 2]).read_unaligned();
                (p.add(8) as *mut [u32; 2]).write([fpsr, fpcr]);
                std::ptr::copy_nonoverlapping(ctx.add(CTX_V), p.add(16), 512);
            }
        }
    }

    pub fn dump(&self) -> String {
        let mut s = format!("pc={:x} sp={:x}", self.pc(), self.sp());
        for i in 0..31 {
            s += &format!(" x{i}={:x}", self.x(i));
        }
        s
    }
}

/// What the host makes of the trap instructions that NT serves.
pub const TRAP_SIGNAL: i32 = libc::SIGTRAP;

/// The stack pointer at a function's entry below `top`.
pub fn entry_sp(top: u64) -> u64 {
    top & !0xF
}

/// Fills a CONTEXT for a thread that has not run yet.
///
/// # Safety
/// `ctx` points to `CONTEXT_SIZE` writable zeroed bytes.
pub unsafe fn initial_context(ctx: *mut u8, pc: u64, sp: u64, args: [u64; 2]) {
    unsafe {
        (ctx as *mut u32).write_unaligned(CONTEXT_FULL);
        (ctx.add(CTX_X0) as *mut [u64; 2]).write_unaligned(args);
        (ctx.add(CTX_SP) as *mut u64).write_unaligned(sp);
        (ctx.add(CTX_PC) as *mut u64).write_unaligned(pc);
    }
}

const APC_CONTEXT: usize = 0x30;
const APC_FRAME: u64 = 0x480;

/// The offset of the EXCEPTION_RECORD from the stack pointer that
/// `KiUserExceptionDispatcher` starts with; the CONTEXT is at the stack pointer.
pub const EXCEPTION_RECORD_OFFSET: u64 = 0x3B0;
pub const EXCEPTION_FRAME_SIZE: u64 = 0x450;

/// The processor's clock for the time has nothing to do with its speed.
pub fn nominal_megahertz() -> Option<u32> {
    None
}

/// KUSER_SHARED_DATA.ProcessorFeatures entries that are set.
pub fn processor_features() -> Vec<usize> {
    features(unsafe { libc::getauxval(libc::AT_HWCAP) })
}
fn features(caps: u64) -> Vec<usize> {
    use libc::*;
    let has = [
        (30, HWCAP_AES | HWCAP_PMULL | HWCAP_SHA1 | HWCAP_SHA2),
        (31, HWCAP_CRC32),
        // Version 8.1: atomics. 8.2: dot products. 8.3: JavaScript's conversion, LDAPR.
        (34, HWCAP_ATOMICS),
        (43, HWCAP_ASIMDDP),
        (44, HWCAP_JSCVT),
        (45, HWCAP_LRCPC),
    ];
    // All have: NX, ARM VFP32, NEON, FASTFAIL, DIVIDE, 64-bit LDREX/STREX, V8.
    let all = [12, 18, 19, 23, 24, 25, 29];
    all.into_iter().chain(has.into_iter().filter(|h| caps & h.1 == h.1).map(|h| h.0)).collect()
}

/// A return address as it lies on the stack, without the signature that code there may put in its upper bits.
pub fn return_address(word: u64) -> u64 {
    word & ((1 << 47) - 1)
}

/// Whether the instruction before `pc` is a call.
pub fn follows_call(pc: u64) -> bool {
    if pc & 3 != 0 {
        return false;
    }
    let i = unsafe { ((pc - 4) as *const u32).read() };
    // bl, blr
    i >> 26 == 0x25 || i & 0xFFFF_FC1F == 0xD63F_0000
}

/// Goes on with `f` on the stack that ends at `top`.
pub unsafe fn call_on(top: usize, f: extern "C" fn(*mut c_void) -> !, arg: *mut c_void) -> ! {
    unsafe {
        asm!("mov sp, {}", "mov x29, xzr", "blr {}", "brk 1", in(reg) top & !0xF, in(reg) f, in("x0") arg, options(noreturn))
    }
}
/// ARMv8.9 has protection keys, but hardly any device does.
pub fn protect(_: *mut c_void, _: usize) -> bool {
    false
}
pub fn open_kernel() {}
/// There are processors that run 32-bit ARM code, but no such programs that matter. Those for x86
/// are for the guest to translate.
pub const NARROW_MACHINE: Option<u16> = Some(0x14C);
/// GS, FS, ES, DS, CS and SS, as the translator has them: those of a 32-bit system.
pub const NARROW_SEGMENTS: [u32; 6] = [0, 0x3B, 0x23, 0x23, 0x1B, 0x23];
/// Of the programs that a translator of the guest's runs.
pub const TRANSLATED_MACHINE: Option<u16> = Some(0x8664);
pub fn narrow_runs() -> bool {
    true
}
/// The translator has the registers of x86 in a place of its own, and puts them where the kernel
/// looks when it leaves the program.
pub fn narrow_context(_: &[u8], _: &mut [u8]) -> bool {
    false
}
pub fn set_narrow_context(_: &mut [u8], _: &[u8]) {
    unreachable!()
}
static IS_NARROW: AtomicBool = AtomicBool::new(false);
pub fn set_narrow() {
    IS_NARROW.store(true, Relaxed);
}
pub fn is_narrow() -> bool {
    IS_NARROW.load(Relaxed)
}
pub fn close_kernel() {}

/// Returns from a signal handler to the guest, unless the thread is to stop. Pokes are held
/// back from here on until the guest's own signal mask is back; the handler then finds the
/// guest's pc.
///
/// # Safety
/// `uc` is the context argument of the innermost running handler, which returns right away.
pub unsafe fn sigreturn(uc: *mut c_void) {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigaddset(&mut set, crate::kernel::SIG_POKE);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        crate::nt::thread::check(&mut Frame::new(uc));
    }
}

#[cfg(test)]
mod tests {
    use super::features;

    #[test]
    fn features_by_their_bits() {
        let least = [12, 18, 19, 23, 24, 25, 29];
        assert_eq!(features(0), least);
        // Cryptography is all or nothing.
        assert_eq!(features(libc::HWCAP_AES | libc::HWCAP_SHA2), least);
        let new = libc::HWCAP_AES | libc::HWCAP_PMULL | libc::HWCAP_SHA1 | libc::HWCAP_SHA2 | libc::HWCAP_ATOMICS;
        assert_eq!(features(new)[least.len()..], [30, 34]);
    }
}

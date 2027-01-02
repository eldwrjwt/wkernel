//! The fast way into the kernel: a rewritten stub calls `wk_entry`, which switches to the
//! thread's kernel stack, as a coroutine would. No signal and no host system call happens.
//!
//! A stub is `mov r10, rcx; mov eax, N; test byte [7FFE0308], 1; jne; syscall; ret; ...`.
//! The `test` is as long as `call [ENTRY_SLOT]; ret`. The call leaves the guest's return
//! predictor balanced, and shows where the guest is. The first bytes stay for those who read
//! the number from them, and the `syscall` stays for those who jump to it.
//!
//! In a process with 32-bit code, FS is the guest's while the guest runs: such code finds its
//! TEB there, and the 64-bit code around it relies on that. The C library has its thread data
//! at FS as well, so every way in and out of the kernel exchanges the two, signals included.
//! `wk_special` is what other processes pay for it, a test that protection keys need anyway.
use super::{REG_CSGSFS, REG_EFL, REG_R11, REG_RCX, REG_RIP, REG_RSP};
use crate::{trap::STACK, vm::GUEST_END};
use libc::*;
use std::{
    arch::{asm, global_asm},
    mem::offset_of,
    sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed},
};

/// Holds the address of `wk_entry`: the unused end of the page of KUSER_SHARED_DATA. All
/// guest processes are forks, so the kernel is at one address in all of them.
pub const ENTRY_SLOT: u64 = 0x7FFE_0FF8;

/// Offsets in the 64-bit TEB. The first field is the address of the 32-bit TEB, for Windows too;
/// the other is where the host's FS is while guest code runs, in what is reserved for debuggers.
const TEB32: usize = 0;
const HOST_FS: usize = 0x180;
/// The bits of `wk_special`.
const KEYS: u32 = 1;
const NARROW: u32 = 2;

/// What lies at the lowest address of a stack for signals in a process with 32-bit code.
#[repr(C)]
struct Base {
    host_fs: u64,
    teb: u64,
    /// FS when the guest was interrupted last.
    guest_fs: u64,
}

/// The guest's registers at the top of the kernel stack.
#[repr(C, align(16))]
pub struct Entry {
    /// In the order of a ucontext, so that a `Frame` need not know where it comes from.
    pub gregs: [i64; 23],
    /// Everything here is valid and to be loaded, not only what a call preserves.
    pub whole: u64,
    /// What `fxsave` writes. Of this the entry stores only MXCSR and xmm6-15.
    pub fp: [u8; 512],
    pub iret: [u64; 5],
}

/// CS and SS of 64-bit code, as they are in a ucontext.
pub const SEGMENTS: i64 = 0x2B << 48 | 0x33;

impl Entry {
    /// Fills in what the entry did not store, before it is looked at or replaced.
    #[cold]
    pub fn complete(&mut self) {
        #[repr(align(16))]
        struct Area([u8; 512]);
        let mut now = Area([0; 512]);
        // The kernel does not use the x87 unit: the state in it is the guest's.
        unsafe { asm!("fxsave64 [{}]", in(reg) &mut now, options(nostack)) };
        self.fp[..24].copy_from_slice(&now.0[..24]);
        self.fp[28..160].copy_from_slice(&now.0[28..160]);
        // xmm0-5 do not survive a call; now they hold the kernel's values.
        self.fp[160..256].fill(0);
        self.gregs[REG_EFL as usize] = 0x202;
        self.gregs[REG_CSGSFS as usize] = SEGMENTS;
        // As the instruction leaves them.
        self.gregs[REG_RCX as usize] = self.gregs[REG_RIP as usize];
        self.gregs[REG_R11 as usize] = 0x202;
        self.whole = 1;
    }
}

// Everything from wk_leave to wk_left, and from wk_sigleave to wk_sigleft, may be interrupted
// by a poke and is then started again by way of wk_again or wk_sigagain: it only reads the
// Entry (the iret block aside) or the signal frame, which stay intact until the last
// instruction. Without that, a thread could miss that it is to stop.
//
// The kernel is compiled for the System V ABI: it keeps rbx, rbp and r12-r15, but not rsi,
// rdi and xmm6-15, which Windows programs rely on.
global_asm!(
    r#"
    .section .tbss.wk,"awT",@nobits
    .balign 8
    .globl wk_stack, wk_poked
    .hidden wk_stack, wk_poked
    .type wk_stack, @object
    .type wk_poked, @object
wk_stack: .zero 8
wk_poked: .zero 8

    .section .rodata.wk,"a",@progbits
    .balign 4
wk_mxcsr: .long 0x1F80

    // The PKRU values for the kernel and the guest; both 0 without protection keys.
    .section .data.wk,"aw",@progbits
    .balign 8
    .globl wk_open, wk_closed, wk_special, wk_handlers
    .hidden wk_open, wk_closed, wk_special, wk_handlers
wk_open: .long 0
wk_closed: .long 0
    // What is to be done on the ways in and out beside the usual.
wk_special: .long 0
    .balign 8
    // What handles each signal, behind wk_signal.
wk_handlers: .zero 8 * 65

    .text
    .globl wk_entry, wk_leave, wk_ret, wk_left, wk_again, wk_sigreturn, wk_sigleave, wk_sigleft, wk_sigagain
    .hidden wk_entry, wk_leave, wk_ret, wk_left, wk_again, wk_sigreturn, wk_sigleave, wk_sigleft, wk_sigagain
    .globl wk_signal, wk_host_fs
    .hidden wk_signal, wk_host_fs
    .balign 64
wk_entry:
    .cfi_startproc
    .cfi_undefined rip
    cmp dword ptr [rip + wk_special], 0
    jne 8f
1:  mov rcx, rsp
    mov rsp, fs:[wk_stack@tpoff]
    mov [rsp + 8*0], r8
    mov [rsp + 8*1], r9
    mov [rsp + 8*2], r10
    mov [rsp + 8*4], r12
    mov [rsp + 8*5], r13
    mov [rsp + 8*6], r14
    mov [rsp + 8*7], r15
    mov [rsp + 8*8], rdi
    mov [rsp + 8*9], rsi
    mov [rsp + 8*10], rbp
    mov [rsp + 8*11], rbx
    mov [rsp + 8*12], rdx
    mov [rsp + 8*13], rax
    mov r11, [rcx]                      // The return address, 5 bytes before the end
    add rcx, 8                          // of the syscall instruction.
    add r11, 5
    mov [rsp + 8*15], rcx
    mov [rsp + 8*16], r11
    movaps [rsp + {fp} + 256], xmm6
    movaps [rsp + {fp} + 272], xmm7
    movaps [rsp + {fp} + 288], xmm8
    movaps [rsp + {fp} + 304], xmm9
    movaps [rsp + {fp} + 320], xmm10
    movaps [rsp + {fp} + 336], xmm11
    movaps [rsp + {fp} + 352], xmm12
    movaps [rsp + {fp} + 368], xmm13
    movaps [rsp + {fp} + 384], xmm14
    movaps [rsp + {fp} + 400], xmm15
    mov qword ptr [rsp + {whole}], 0
    cld
    stmxcsr [rsp + {fp} + 24]
    mov eax, [rsp + {fp} + 24]
    and eax, 0xFFC0                     // Without the sticky flags.
    cmp eax, 0x1F80
    jne 5f
2:  mov rdi, rsp
    call {call}

    // A cache line of its own shows in the shortest calls.
    .balign 64
wk_leave:
    cmp byte ptr fs:[wk_poked@tpoff], 0
    jne wk_again
    cmp dword ptr [rip + wk_special], 0
    jne 9f
4:  cmp qword ptr [rsp + {whole}], 0
    jne 6f
    mov ecx, [rsp + {fp} + 24]
    and ecx, 0xFFC0
    cmp ecx, 0x1F80
    jne 7f
3:  movaps xmm6, [rsp + {fp} + 256]
    movaps xmm7, [rsp + {fp} + 272]
    movaps xmm8, [rsp + {fp} + 288]
    movaps xmm9, [rsp + {fp} + 304]
    movaps xmm10, [rsp + {fp} + 320]
    movaps xmm11, [rsp + {fp} + 336]
    movaps xmm12, [rsp + {fp} + 352]
    movaps xmm13, [rsp + {fp} + 368]
    movaps xmm14, [rsp + {fp} + 384]
    movaps xmm15, [rsp + {fp} + 400]
    mov r8, [rsp + 8*0]                 // These may change, but nothing of the kernel's
    mov r9, [rsp + 8*1]                 // is left behind, and the guest finds what it would
    mov r10, [rsp + 8*2]                // find after a trap.
    mov rdx, [rsp + 8*12]
    mov rcx, [rsp + 8*16]
    mov rdi, [rsp + 8*8]
    mov rsi, [rsp + 8*9]
    mov rax, [rsp + 8*13]
    mov rsp, [rsp + 8*15]
    sub rsp, 8                          // Where the call left its return address.
wk_ret:
    ret
7:  ldmxcsr [rsp + {fp} + 24]
    jmp 3b
9:  test dword ptr [rip + wk_special], {narrow}
    jz 12f
    mov rcx, gs:[{teb32}]
    wrfsbase rcx                        // From here on without thread data.
12: test dword ptr [rip + wk_special], {keys}
    jz 4b
    mov eax, [rip + wk_closed]
    xor ecx, ecx
    xor edx, edx
    wrpkru
    jmp 4b

6:  fxrstor64 [rsp + {fp}]
    mov rax, [rsp + 8*16]
    mov rcx, [rsp + 8*17]
    mov rdx, [rsp + 8*15]
    mov [rsp + {iret}], rax
    movzx eax, word ptr [rsp + 8*18]    // CS and, last of the four, SS
    mov [rsp + {iret} + 8], rax
    movzx eax, word ptr [rsp + 8*18 + 6]
    mov [rsp + {iret} + 32], rax
    mov [rsp + {iret} + 16], rcx
    mov [rsp + {iret} + 24], rdx
    mov r8, [rsp + 8*0]
    mov r9, [rsp + 8*1]
    mov r10, [rsp + 8*2]
    mov r11, [rsp + 8*3]
    mov r12, [rsp + 8*4]
    mov r13, [rsp + 8*5]
    mov r14, [rsp + 8*6]
    mov r15, [rsp + 8*7]
    mov rdi, [rsp + 8*8]
    mov rsi, [rsp + 8*9]
    mov rbp, [rsp + 8*10]
    mov rbx, [rsp + 8*11]
    mov rdx, [rsp + 8*12]
    mov rax, [rsp + 8*13]
    mov rcx, [rsp + 8*14]
    lea rsp, [rsp + {iret}]
    iretq
wk_left:

5:  ldmxcsr [rip + wk_mxcsr]
    jmp 2b
8:  test dword ptr [rip + wk_special], {keys}
    jz 13f
    movq xmm0, rax                      // Calls do not preserve these.
    movq xmm1, rdx
    mov eax, [rip + wk_open]
    xor ecx, ecx
    xor edx, edx
    wrpkru
    movq rax, xmm0
    movq rdx, xmm1
13: test dword ptr [rip + wk_special], {narrow}
    jz 1b
wk_host_fs:
    mov rcx, gs:[{host_fs}]
    wrfsbase rcx
    jmp 1b

wk_again:
    cmp dword ptr [rip + wk_closed], 0
    je 2f
    mov eax, [rip + wk_open]
    xor ecx, ecx
    xor edx, edx
    wrpkru
2:
    ldmxcsr [rip + wk_mxcsr]
    mov byte ptr fs:[wk_poked@tpoff], 0
    mov rdi, rsp
    call {again}
    jmp wk_leave
    .cfi_endproc

    // Ends a signal handler; rdi is its ucontext, which is where the stack has to point.
    .balign 16
wk_sigreturn:
    .cfi_startproc
    .cfi_undefined rip
    mov rbx, rdi
wk_sigleave:
    cmp byte ptr fs:[wk_poked@tpoff], 0
    jne wk_sigagain
    test dword ptr [rip + wk_special], {narrow}
    jz 1f
    mov rax, gs:[{teb32}]
    wrfsbase rax
1:  mov rsp, rbx
    mov eax, 15
    syscall
wk_sigleft:
    ud2
wk_sigagain:
    mov byte ptr fs:[wk_poked@tpoff], 0
    lea rsp, [rbx - 128]
    and rsp, -16
    mov rdi, rbx
    call {sigagain}
    jmp wk_sigleave
    .cfi_endproc

    // Signals come here first in a process with 32-bit code, and on a stack with a `Base` if
    // they interrupt the guest. Whose FS it is tells its size: the C library's is high. The
    // kernel goes on with the host's wherever it was: on the way in it is about to get it, and on
    // the way out a poke starts again before the exchange.
    .balign 16
wk_signal:
    .cfi_startproc
    push rbx
    .cfi_adjust_cfa_offset 8
    mov rbx, rdx
    rdfsbase rdx
    mov rax, rdx
    shr rax, {guest_bits}
    jnz 1f
    mov rax, rsp
    and rax, {stack}
    mov [rax + {guest_fs}], rdx
    mov rcx, [rax + {own_fs}]
    wrfsbase rcx
    mov rcx, [rax + {teb}]              // Loading GS with a selector, which 32-bit code and
    wrgsbase rcx                        // the way there do, has cleared its base.
1:  mov rdx, rbx
    lea rax, [rip + wk_handlers]
    mov ecx, edi
    call [rax + 8*rcx]
    mov rdi, rbx
    mov rax, [rbx + {pc}]
    shr rax, {guest_bits}
    jz wk_sigreturn
    pop rbx
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
"#,
    fp = const offset_of!(Entry, fp),
    whole = const offset_of!(Entry, whole),
    iret = const offset_of!(Entry, iret),
    call = sym call,
    again = sym again,
    keys = const KEYS,
    narrow = const NARROW,
    teb32 = const TEB32,
    host_fs = const HOST_FS,
    pc = const offset_of!(ucontext_t, uc_mcontext) + offset_of!(mcontext_t, gregs) + 8 * REG_RIP as usize,
    guest_bits = const GUEST_END.ilog2(),
    stack = const -(STACK as i64),
    guest_fs = const offset_of!(Base, guest_fs),
    own_fs = const offset_of!(Base, host_fs),
    teb = const offset_of!(Base, teb),
    sigagain = sym sigagain,
);

unsafe extern "C" {
    static wk_open: AtomicU32;
    static wk_closed: AtomicU32;
    static wk_special: AtomicU32;
    static wk_handlers: [AtomicUsize; 65];
    fn wk_entry();
    fn wk_leave();
    fn wk_ret();
    fn wk_left();
    fn wk_again();
    fn wk_sigreturn(uc: *mut c_void) -> !;
    fn wk_sigleave();
    fn wk_sigleft();
    fn wk_sigagain();
    fn wk_signal();
    fn wk_host_fs();
}

fn at(f: unsafe extern "C" fn()) -> u64 {
    f as usize as u64
}

extern "C" fn call(e: *mut Entry) {
    dispatch(&mut unsafe { super::Frame::entered(e) });
}

extern "C" fn again(e: *mut Entry) {
    check(&mut unsafe { super::Frame::entered(e) });
}

extern "C" fn sigagain(uc: *mut c_void) {
    check(&mut unsafe { super::Frame::new(uc) });
}

#[cfg(not(test))]
use crate::nt::{dispatch, thread::check};
#[cfg(test)]
use tests::{check, dispatch};

/// Returns from a signal handler to the guest, unless the thread is to stop.
///
/// # Safety
/// `uc` is the context argument of the innermost running handler, which holds nothing that
/// has to be dropped.
pub unsafe fn sigreturn(uc: *mut c_void) -> ! {
    check(&mut unsafe { super::Frame::new(uc) });
    unsafe { wk_sigreturn(uc) }
}

pub fn stack() -> *mut Entry {
    let p;
    unsafe { asm!("mov {}, fs:[wk_stack@tpoff]", out(reg) p, options(nostack, readonly)) };
    p
}

/// Goes on with `f` on the stack that ends at `top`.
pub unsafe fn call_on(top: usize, f: extern "C" fn(*mut c_void) -> !, arg: *mut c_void) -> ! {
    unsafe {
        asm!("mov rsp, {}", "xor ebp, ebp", "call {}", "ud2", in(reg) top & !0xF, in(reg) f, in("rdi") arg, options(noreturn))
    }
}

/// Gives the calling thread its kernel stack, which ends at `top`.
pub fn set_stack(top: usize) {
    let e = (top - size_of::<Entry>()) & !0xF;
    unsafe { asm!("mov fs:[wk_stack@tpoff], {}", in(reg) e, options(nostack)) };
}

/// Puts a protection key on memory that only the kernel uses, for all threads made from here
/// on. False if the processor or the host has no keys. This is against stray accesses: code
/// that means to can open the lock as well as the kernel can.
pub fn protect(mem: *mut c_void, size: usize) -> bool {
    unsafe {
        let key = syscall(SYS_pkey_alloc, 0, 0);
        if key < 0 || syscall(SYS_pkey_mprotect, mem, size, PROT_READ | PROT_WRITE, key) != 0 {
            return false;
        }
        let pkru: u32;
        asm!("rdpkru", in("ecx") 0, out("eax") pkru, out("edx") _, options(nostack));
        wk_open.store(pkru, Relaxed);
        wk_closed.store(pkru | 3 << (2 * key), Relaxed);
        wk_special.fetch_or(KEYS, Relaxed);
    }
    true
}

/// Whether the processor and the host let 32-bit code run here. It takes instructions that set the
/// base of FS: the host has no selector for a TEB, and a system call for it with every one of
/// the guest's would be too slow.
pub fn narrow_runs() -> bool {
    // HWCAP2_FSGSBASE
    unsafe { getauxval(AT_HWCAP2) & 2 != 0 }
}
/// Lets this process run 32-bit code as well. To be called before there are signal handlers and
/// threads of the guest's.
pub fn set_narrow() {
    assert!(narrow_runs());
    unsafe { wk_special.fetch_or(NARROW, Relaxed) };
}
pub fn is_narrow() -> bool {
    unsafe { wk_special.load(Relaxed) & NARROW != 0 }
}

/// What the host is to call for a signal that `f` handles.
pub fn handler(signal: i32, f: usize) -> usize {
    if !is_narrow() {
        return f;
    }
    unsafe { wk_handlers[signal as usize].store(f, Relaxed) };
    wk_signal as *const () as usize
}

fn base() -> *mut Base {
    let sp: usize;
    unsafe { asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack)) };
    (sp & !(STACK - 1)) as *mut Base
}

/// Prepares the calling host thread for guest code between which and ours FS changes. To be
/// called on its stack for signals.
pub fn share_fs(teb: u64) {
    unsafe {
        let fs: u64;
        asm!("rdfsbase {}", out(reg) fs, options(nomem, nostack));
        base().write(Base { host_fs: fs, teb, guest_fs: 0 });
        ((teb + HOST_FS as u64) as *mut u64).write(fs);
        // 32-bit code can only use a segment that has a selector, and the host's is 0. This is the
        // one of its flat segment, and the base is nothing that the selector has to know.
        asm!("mov fs, {0:e}", "wrfsbase {1}", in(reg) 0x2B, in(reg) fs, options(nostack));
    }
}

/// Whether the guest ran without its FS: it has loaded the selector, which clears the base.
/// Having been interrupted, it has it again.
pub fn lost_fs() -> bool {
    unsafe {
        let b = &*base();
        b.guest_fs != (b.teb as *const u64).read()
    }
}

fn set_pkru(v: &AtomicU32) {
    let v = v.load(Relaxed);
    if unsafe { wk_closed.load(Relaxed) } != 0 {
        unsafe { asm!("wrpkru", in("eax") v, in("ecx") 0, in("edx") 0, options(nostack)) };
    }
}
/// To be called first in a signal handler: the host starts it without access.
pub fn open_kernel() {
    set_pkru(unsafe { &wk_open });
}
pub fn close_kernel() {
    set_pkru(unsafe { &wk_closed });
}

/// What `ENTRY_SLOT` is to hold.
pub fn entry() -> u64 {
    at(wk_entry)
}

/// Makes the system call stubs in a code section jump into the kernel. Compilers align
/// functions to 16 bytes, and what is not found here still works through seccomp.
pub fn rewrite(code: &mut [u8], _: &mut [u8]) -> bool {
    let mut found = false;
    const TAIL: [u8; 16] = [
        0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01, 0x75, 0x03, 0x0F, 0x05, 0xC3, 0xCD, 0x2E, 0xC3,
    ];
    // The one stub of wow64cpu.dll has the page's address in r11, and other registers from its callers.
    const NARROW_TAIL: [u8; 16] = [
        0x41, 0xF6, 0x83, 0x08, 0x03, 0x00, 0x00, 0x01, 0x75, 0x03, 0x0F, 0x05, 0xC3, 0xCD, 0x2E, 0xC3,
    ];
    let mut call = [0xFF, 0x14, 0x25, 0, 0, 0, 0, 0xC3];
    call[3..7].copy_from_slice(&(ENTRY_SLOT as u32).to_le_bytes());
    for at in (0..code.len().saturating_sub(23)).step_by(16) {
        if code[at..].starts_with(&[0x4C, 0x8B, 0xD1, 0xB8]) && code[at + 8..at + 24] == TAIL {
            code[at + 8..at + 16].copy_from_slice(&call);
            found = true;
        } else if code[at..].starts_with(&[0x4C, 0x8B, 0x1D]) && code[at + 7..at + 23] == NARROW_TAIL {
            code[at + 7..at + 15].copy_from_slice(&call);
            found = true;
        }
    }
    found
}

impl super::Frame {
    /// Tells a thread that was poked in the kernel to look at its flags on the way out.
    pub fn poked(&mut self) {
        let pc = self.pc();
        if (at(wk_leave)..at(wk_left)).contains(&pc) {
            self.set_reg(REG_RSP, stack() as u64);
            self.set_reg(REG_RIP, at(wk_again));
        } else if (at(wk_sigleave)..at(wk_sigleft)).contains(&pc) {
            self.set_reg(REG_RIP, at(wk_sigagain));
        } else {
            unsafe { asm!("mov byte ptr fs:[wk_poked@tpoff], 1", options(nostack)) };
        }
    }

    /// Signals at the two instructions where the guest's state is complete but the pc is
    /// the kernel's belong to the guest. Puts it where it can meet them itself.
    pub fn back_out(&mut self, sig: i32) -> bool {
        let pc = self.pc();
        if sig == SIGTRAP && pc == at(wk_entry) {
            // The guest is single-stepping. It gets the syscall instruction instead.
            let sp = self.sp();
            self.set_reg(REG_RIP, unsafe { (sp as *const u64).read() } + 3);
            self.set_reg(REG_RSP, sp + 8);
        } else if sig == SIGSEGV && pc == at(wk_ret) {
            // The stack went away during the call.
            let e = unsafe { &*stack() };
            self.set_reg(REG_RIP, e.gregs[REG_RIP as usize] as u64);
            self.set_reg(REG_RSP, e.gregs[REG_RSP as usize] as u64);
        } else if sig == SIGSEGV && pc == at(wk_host_fs) {
            // The base of GS was lost. It is back.
        } else {
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::{Frame, Start, handler, set_stack, set_teb};
    use std::{cell::Cell, ptr::null_mut};

    const CODE: usize = 0x1000_0000;
    const TEB: usize = 0x1010_0000;
    const TEB32_AT: usize = TEB + 0x2000;
    const STACK_TOP: usize = 0x1020_0000;
    const LOCKED: usize = 0x1030_0000;

    // To 32-bit code and back in the way of wow64cpu.dll, looking on both sides whether the
    // TEBs are where they should be, and then a system call.
    global_asm!(
        r#"
    .text
    .globl wk_test_code, wk_test_end
    .hidden wk_test_code, wk_test_end
    .balign 16
wk_test_stub:
    .byte 0x4C, 0x8B, 0xD1              // mov r10, rcx
    mov eax, 7
    test byte ptr [0x7FFE0308], 1
    jne 1f
    syscall
    ret
1:  int 0x2E
    ret
wk_test_code:
    mov ecx, 0x2B
    mov ds, ecx
    mov es, ecx
    mov gs, ecx
    mov r8d, 0x53
    mov fs, r8d
    sub rsp, 16
    lea rax, [rip + 2f]
    mov [rsp], eax
    mov dword ptr [rsp + 4], 0x23
    jmp fword ptr [rsp]
    .code32
2:  mov ecx, 30
3:  cmp dword ptr fs:[0x18], {teb32}
    jne 9f
    dec ecx
    jnz 3b
    push fs
    pop fs
    cmp dword ptr fs:[0x18], {teb32}
    jne 9f
    push gs
    pop gs
    push 0x33
    .byte 0x68                          // push
    .long {code} + 4f - wk_test_stub
    retf
    .code64
4:  add rsp, 16
    xor ecx, ecx
    rdpkru
    mov r8d, eax
    call wk_test_stub
    cmp eax, 8
    jne 9f
    cmp qword ptr gs:[0x30], {teb}
    jne 9f
    cmp dword ptr fs:[0x18], {teb32}
    je wk_test_code
9:  ud2
wk_test_end:
"#,
        teb = const TEB,
        teb32 = const TEB32_AT,
        code = const CODE,
    );
    unsafe extern "C" {
        fn wk_test_stub();
        fn wk_test_code();
        fn wk_test_end();
    }

    thread_local! {
        static MARK: Cell<u64> = const { Cell::new(0) };
        static CALLS: Cell<u32> = const { Cell::new(0) };
        static CHECKS: Cell<u32> = const { Cell::new(0) };
        static POKES: Cell<[u32; 2]> = const { Cell::new([0; 2]) };
    }
    const MARKED: u64 = 0x5EC4_E700_1234;

    fn marked(code: i32) {
        // What the lock is on stands for the kernel's heap.
        if MARK.get() != MARKED || unsafe { (LOCKED as *const u64).read_volatile() } != MARKED {
            unsafe { _exit(code) };
        }
    }
    pub fn check(_: &mut Frame) {
        marked(10);
        CHECKS.set(CHECKS.get() + 1);
    }
    /// Stands in for the kernel's, until there was enough of everything.
    pub fn dispatch(f: &mut Frame) {
        marked(11);
        let closed = unsafe { wk_closed.load(Relaxed) };
        if f.syscall_number() != 7 || closed != 0 && f.arg(2) != u64::from(closed) {
            unsafe { _exit(12) };
        }
        CALLS.set(CALLS.get() + 1);
        if CALLS.get() % 2 == 0 {
            // The other way out.
            f.set_pc(f.pc());
        }
        f.set_ret(8);
        let [guest, kernel] = POKES.get();
        if CALLS.get() > 20_000 && guest > 5_000 && kernel > 5_000 && CHECKS.get() > guest {
            unsafe { _exit(0) };
        }
    }
    extern "C" fn on_start(_: c_int, _: *mut siginfo_t, uc: *mut c_void) {
        open_kernel();
        let start = Start {
            pc: (CODE + wk_test_code as *const () as usize - wk_test_stub as *const () as usize) as u64,
            sp: STACK_TOP as u64 - 64,
            args: [0; 2],
            teb: TEB as u64,
        };
        unsafe {
            Frame::new(uc).start(&start);
            sigreturn(uc)
        }
    }
    extern "C" fn on_poke(_: c_int, _: *mut siginfo_t, uc: *mut c_void) {
        open_kernel();
        marked(13);
        let (mut f, [guest, kernel]) = (unsafe { Frame::new(uc) }, POKES.get());
        if f.pc() < GUEST_END {
            POKES.set([guest + 1, kernel]);
            unsafe { sigreturn(uc) }
        }
        POKES.set([guest, kernel + 1]);
        f.poked();
    }
    extern "C" fn on_fault(sig: c_int, _: *mut siginfo_t, uc: *mut c_void) {
        open_kernel();
        marked(14);
        let mut f = unsafe { Frame::new(uc) };
        if f.pc() < GUEST_END && f.read_processor(sig) {
            unsafe { sigreturn(uc) }
        }
        if !f.back_out(sig) {
            unsafe { _exit(15) };
        }
    }

    fn child(keys: bool) -> ! {
        unsafe {
            // It only ends at a signal, so not without who sends them.
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            let map = |at: usize, size: usize| {
                let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE;
                let m = mmap(at as *mut c_void, size, PROT_READ | PROT_WRITE | PROT_EXEC, flags, -1, 0);
                if m as usize != at {
                    _exit(2);
                }
                at as *mut u64
            };
            let code = map(CODE, 4096).cast::<u8>();
            let from = wk_test_stub as *const () as usize;
            let len = wk_test_end as *const () as usize - from;
            std::ptr::copy_nonoverlapping(from as *const u8, code, len);
            if !keys {
                // `rdpkru` is not there on every processor: `xor eax, eax` and `nop`.
                let all = std::slice::from_raw_parts_mut(code, len);
                let at = all.windows(3).position(|w| w == [0x0F, 0x01, 0xEE]).unwrap();
                all[at..at + 3].copy_from_slice(&[0x31, 0xC0, 0x90]);
            }
            if !rewrite(std::slice::from_raw_parts_mut(code, len.next_multiple_of(64)), &mut []) {
                _exit(3);
            }
            map(ENTRY_SLOT as usize & !4095, 4096).add(511).write(entry());
            let teb = map(TEB, 0x4000);
            teb.write(TEB32_AT as u64);
            teb.add(6).write(TEB as u64);
            ((TEB32_AT + 0x18) as *mut u32).write(TEB32_AT as u32);
            map(STACK_TOP - 0x10000, 0x10000);
            map(LOCKED, 4096).write(MARKED);
            MARK.set(MARKED);
            if keys && !protect(LOCKED as *mut c_void, 4096) {
                _exit(0);
            }
            set_narrow();
            let mut sa: sigaction = std::mem::zeroed();
            sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
            let all: [(c_int, extern "C" fn(c_int, *mut siginfo_t, *mut c_void)); 4] =
                [(SIGUSR2, on_start), (SIGUSR1, on_poke), (SIGSEGV, on_fault), (SIGILL, on_fault)];
            for (s, f) in all {
                sa.sa_sigaction = handler(s, f as *const () as usize);
                sigaction(s, &sa, null_mut());
            }
            let ss = stack_t { ss_sp: crate::trap::new_stack(), ss_flags: 0, ss_size: STACK };
            sigaltstack(&ss, null_mut());
            set_stack(crate::trap::new_stack() as usize + STACK);
            set_teb(TEB as u64);
            close_kernel();
            syscall(SYS_tgkill, getpid(), getpid(), SIGUSR2);
            _exit(4)
        }
    }

    #[test]
    fn stubs_call_the_kernel() {
        let stub = [0x4C, 0x8B, 0xD1, 0xB8, 7, 0, 0, 0, 0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01];
        let narrow = [0x4C, 0x8B, 0x1D, 1, 2, 3, 4, 0x41, 0xF6, 0x83, 0x08, 0x03, 0x00, 0x00, 0x01];
        let tail = [0x75, 0x03, 0x0F, 0x05, 0xC3, 0xCD, 0x2E, 0xC3];
        for (stub, at) in [(&stub[..], 8), (&narrow[..], 7)] {
            let mut code = [stub, &tail, &[0xCC; 16]].concat();
            let old = code.clone();
            assert!(rewrite(&mut code, &mut []));
            assert_eq!(code[at..at + 8], [0xFF, 0x14, 0x25, 0xF8, 0x0F, 0xFE, 0x7F, 0xC3]);
            assert_eq!((&code[..at], &code[at + 8..]), (&old[..at], &old[at + 8..]));
            // The kernel takes it that the return address is 5 bytes before the end of `syscall`.
            assert_eq!(code[at + 7 + 5 - 2..at + 7 + 5], [0x0F, 0x05]);
            // Not anywhere else.
            assert!(!rewrite(&mut old[4..].to_vec(), &mut []));
        }
    }

    /// Signals at any time, in 32-bit code, in that of 64 bits around it and in the kernel: each
    /// side always has its own thread data.
    #[test]
    fn both_sides_keep_fs() {
        if !narrow_runs() {
            return;
        }
        for keys in [false, true] {
            let pid = unsafe { fork() };
            if pid == 0 {
                child(keys);
            }
            let (end, mut status) = (std::time::Instant::now() + std::time::Duration::from_secs(100), 0);
            // Until it has its handlers, a signal would end it.
            std::thread::sleep(std::time::Duration::from_millis(200));
            while unsafe { waitpid(pid, &mut status, WNOHANG) } == 0 {
                let late = std::time::Instant::now() > end;
                unsafe { kill(pid, if late { SIGKILL } else { SIGUSR1 }) };
                for _ in 0..500 {
                    std::hint::spin_loop();
                }
            }
            assert_eq!(status, 0, "keys: {keys}");
        }
    }
}

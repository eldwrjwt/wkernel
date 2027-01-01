//! The fast way into the kernel: a rewritten stub calls `wk_entry`, which switches to the
//! thread's kernel stack, as a coroutine would. No signal and no host system call happens.
//!
//! A stub is `mov r10, rcx; mov eax, N; test byte [7FFE0308], 1; jne; syscall; ret; ...`.
//! The `test` is as long as `call [ENTRY_SLOT]; ret`. The call leaves the guest's return
//! predictor balanced, and shows where the guest is. The first bytes stay for those who read
//! the number from them, and the `syscall` stays for those who jump to it.
use super::{REG_EFL, REG_R11, REG_RCX, REG_RIP, REG_RSP};
use libc::*;
use std::{
    arch::{asm, global_asm},
    mem::offset_of,
    sync::atomic::{AtomicU32, Ordering::Relaxed},
};

/// Holds the address of `wk_entry`: the unused end of the page of KUSER_SHARED_DATA. All
/// guest processes are forks, so the kernel is at one address in all of them.
pub const ENTRY_SLOT: u64 = 0x7FFE_0FF8;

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
    .globl wk_open, wk_closed
    .hidden wk_open, wk_closed
wk_open: .long 0
wk_closed: .long 0

    .text
    .globl wk_entry, wk_leave, wk_ret, wk_left, wk_again, wk_sigreturn, wk_sigleave, wk_sigleft, wk_sigagain
    .hidden wk_entry, wk_leave, wk_ret, wk_left, wk_again, wk_sigreturn, wk_sigleave, wk_sigleft, wk_sigagain
    .balign 64
wk_entry:
    .cfi_startproc
    .cfi_undefined rip
    mov rcx, rsp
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
    cmp dword ptr [rip + wk_closed], 0
    jne 8f
1:    stmxcsr [rsp + {fp} + 24]
    mov eax, [rsp + {fp} + 24]
    and eax, 0xFFC0                     // Without the sticky flags.
    cmp eax, 0x1F80
    jne 5f
2:  mov rdi, rsp
    call {call}

    .balign 16
wk_leave:
    cmp byte ptr fs:[wk_poked@tpoff], 0
    jne wk_again
    cmp dword ptr [rip + wk_closed], 0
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
9:  mov eax, [rip + wk_closed]
    xor ecx, ecx
    xor edx, edx
    wrpkru
    jmp 4b

6:  fxrstor64 [rsp + {fp}]
    mov rax, [rsp + 8*16]
    mov rcx, [rsp + 8*17]
    mov rdx, [rsp + 8*15]
    mov [rsp + {iret}], rax
    mov qword ptr [rsp + {iret} + 8], 0x33
    mov [rsp + {iret} + 16], rcx
    mov [rsp + {iret} + 24], rdx
    mov qword ptr [rsp + {iret} + 32], 0x2B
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
8:  mov eax, [rip + wk_open]
    xor ecx, ecx
    xor edx, edx
    wrpkru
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
    mov rsp, rbx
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
"#,
    fp = const offset_of!(Entry, fp),
    whole = const offset_of!(Entry, whole),
    iret = const offset_of!(Entry, iret),
    call = sym call,
    again = sym again,
    sigagain = sym sigagain,
);

unsafe extern "C" {
    static wk_open: AtomicU32;
    static wk_closed: AtomicU32;
    fn wk_entry();
    fn wk_leave();
    fn wk_ret();
    fn wk_left();
    fn wk_again();
    fn wk_sigreturn(uc: *mut c_void) -> !;
    fn wk_sigleave();
    fn wk_sigleft();
    fn wk_sigagain();
}

fn at(f: unsafe extern "C" fn()) -> u64 {
    f as usize as u64
}

extern "C" fn call(e: *mut Entry) {
    crate::nt::dispatch(&mut unsafe { super::Frame::entered(e) });
}

extern "C" fn again(e: *mut Entry) {
    crate::nt::thread::check(&mut unsafe { super::Frame::entered(e) });
}

extern "C" fn sigagain(uc: *mut c_void) {
    crate::nt::thread::check(&mut unsafe { super::Frame::new(uc) });
}

/// Returns from a signal handler to the guest, unless the thread is to stop.
///
/// # Safety
/// `uc` is the context argument of the innermost running handler, which holds nothing that
/// has to be dropped.
pub unsafe fn sigreturn(uc: *mut c_void) -> ! {
    crate::nt::thread::check(&mut unsafe { super::Frame::new(uc) });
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
    }
    true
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
    let mut call = [0xFF, 0x14, 0x25, 0, 0, 0, 0, 0xC3];
    call[3..7].copy_from_slice(&(ENTRY_SLOT as u32).to_le_bytes());
    for at in (0..code.len().saturating_sub(23)).step_by(16) {
        if code[at..].starts_with(&[0x4C, 0x8B, 0xD1, 0xB8]) && code[at + 8..at + 24] == TAIL {
            code[at + 8..at + 16].copy_from_slice(&call);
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
        } else {
            return false;
        }
        true
    }
}

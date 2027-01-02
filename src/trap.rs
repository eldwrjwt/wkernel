//! How guest code gets into the kernel: seccomp turns every system call instruction in the
//! guest's part of the address space into SIGSYS, on every architecture. That is slow, so the
//! stubs in images are rewritten to call the kernel directly where `arch` knows how. Seccomp
//! remains for all other code.
use crate::{arch, arch::Frame, vm::GUEST_END};
use libc::*;
use std::{
    cell::Cell,
    mem::zeroed,
    ptr::null_mut,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

pub const STACK: usize = 1 << 20;
/// Sent by a thread to itself to become a guest thread.
const SIG_ENTER: c_int = SIGUSR2;

thread_local! {
    static START: Cell<Option<arch::Start>> = const { Cell::new(None) };
}

static SLOW: AtomicBool = AtomicBool::new(false);

/// Leaves the stubs as they are, for comparison.
pub fn set_slow() {
    SLOW.store(true, Relaxed)
}

/// Prepares the code of an image that is laid out in memory. Which sections have changed.
pub fn rewrite(pe: &crate::pe::Pe, image: &mut [u8]) -> Vec<usize> {
    let mut changed = vec![];
    // Of an image for translated programs the parts for the processor have such stubs, too.
    if SLOW.load(Relaxed) || pe.machine != arch::MACHINE && pe.native.is_empty() {
        return changed;
    }
    // IMAGE_SCN_MEM_EXECUTE
    for (i, s) in pe.sections.iter().enumerate().filter(|s| s.1.flags & 0x2000_0000 != 0) {
        let len = if s.vsize == 0 { s.raw_size } else { s.vsize } as usize;
        // Its last page is code to the end.
        let end = (s.rva as usize + len).next_multiple_of(4096).min(image.len());
        if let Some((code, rest)) = image.get_mut(s.rva as usize..end).and_then(|i| i.split_at_mut_checked(len)) {
            if arch::rewrite(code, rest) {
                changed.push(i);
            }
        }
    }
    changed
}

/// Allows host system calls and traps guest ones, by where the instruction is.
fn install_filter() {
    const fn stmt(code: u32, k: u32) -> sock_filter {
        sock_filter { code: code as u16, jt: 0, jf: 0, k }
    }
    const fn jump(code: u32, k: u32, jt: u8, jf: u8) -> sock_filter {
        sock_filter { code: code as u16, jt, jf, k }
    }
    const { assert!(GUEST_END.is_multiple_of(1 << 32)) };
    let mut f = [
        // seccomp_data: nr, arch, instruction_pointer (low, high)
        stmt(BPF_LD | BPF_W | BPF_ABS, 4),
        jump(BPF_JMP | BPF_JEQ | BPF_K, arch::AUDIT_ARCH, 0, 3),
        stmt(BPF_LD | BPF_W | BPF_ABS, 12),
        jump(BPF_JMP | BPF_JGE | BPF_K, (GUEST_END >> 32) as u32, 0, 1),
        stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        stmt(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
    ];
    let prog = sock_fprog { len: f.len() as u16, filter: f.as_mut_ptr() };
    unsafe {
        assert_eq!(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        let r = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
        assert_eq!(r, 0, "seccomp: {}", std::io::Error::last_os_error());
    }
}

type Action = extern "C" fn(c_int, *mut siginfo_t, *mut c_void);

fn handle(signals: &[c_int], h: Action) {
    unsafe {
        let mut sa: sigaction = zeroed();
        sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
        for s in signals {
            sa.sa_sigaction = arch::handler(*s, h as *const () as usize);
            assert_eq!(sigaction(*s, &sa, null_mut()), 0);
        }
    }
}
pub fn handle_faults() {
    handle(&[SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP], on_fault);
}

/// Installs the signal handlers and the filter, once per process.
pub fn init() {
    handle(&[crate::kernel::SIG_POKE], on_poke);
    handle(&[SIGSYS], on_syscall);
    handle(&[SIG_ENTER], on_enter);
    handle_faults();
    install_filter();
}

/// A stack with a page below it that ends the process if it is touched. Returns the lowest
/// usable address, which `arch` has to find from any other if there is 32-bit code.
pub fn new_stack() -> *mut c_void {
    unsafe {
        let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
        let more = if arch::is_narrow() { STACK } else { 0 };
        let mut mem = mmap(null_mut(), STACK + 4096 + more, PROT_READ | PROT_WRITE, flags, -1, 0);
        assert_ne!(mem, MAP_FAILED);
        if more != 0 {
            let below = (mem as usize + 4096).next_multiple_of(STACK) - 4096 - mem as usize;
            if below != 0 {
                munmap(mem, below);
            }
            mem = mem.add(below);
            munmap(mem.add(STACK + 4096), more - below);
        }
        assert_eq!(mprotect(mem, 4096, PROT_NONE), 0);
        mem.add(4096)
    }
}

/// Gives the calling host thread a stack for signals. The one that the first thread of a process
/// has from the standard library is too small for a signal during another.
pub fn take_stack() {
    let ss = stack_t { ss_sp: new_stack(), ss_flags: 0, ss_size: STACK };
    assert_eq!(unsafe { sigaltstack(&ss, null_mut()) }, 0);
}

/// Lets the calling host thread run drivers, but no guest code.
pub fn enter_kernel(teb: u64) {
    take_stack();
    arch::set_teb(teb);
}

/// Gives up the stack for signals, before the host thread ends.
pub fn leave() {
    unsafe {
        let mut old: stack_t = zeroed();
        let none = stack_t { ss_sp: null_mut(), ss_flags: SS_DISABLE, ss_size: 0 };
        if sigaltstack(&none, &mut old) == 0 && old.ss_flags & SS_DISABLE == 0 {
            munmap(old.ss_sp.sub(4096), STACK + 4096);
        }
    }
}

/// Turns the calling host thread, which has a stack for signals, into a guest thread. The host
/// stack is left behind; the kernel runs on one stack for direct calls and on the other for
/// signals, which may arrive during a direct call.
pub fn enter(start: arch::Start) -> ! {
    unsafe {
        // What it has done so far on this stack is over.
        arch::set_stack(crate::stack::top().expect("a stack of the kernel's"));
        START.set(Some(start));
        // The guest goes on with what the signal interrupts.
        arch::close_kernel();
        syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), SIG_ENTER);
    }
    unreachable!("the enter signal returned to the host");
}

extern "C" fn on_enter(_: c_int, _: *mut siginfo_t, uc: *mut c_void) {
    arch::open_kernel();
    if let Some(s) = START.take() {
        unsafe {
            Frame::new(uc).start(&s);
            arch::sigreturn(uc);
        }
    }
}

extern "C" fn on_syscall(_: c_int, _: *mut siginfo_t, uc: *mut c_void) {
    arch::open_kernel();
    let mut f = unsafe { Frame::new(uc) };
    if f.is_narrow() {
        crate::nt::exception::refused_call(&mut f);
    } else if crate::gpu::owned::trapped(uc) {
        return;
    } else {
        // The guest may be called back, for which the signal stack is of no use, and others look for
        // the registers of a thread that waits where the fast way leaves them.
        unsafe { arch::move_call(uc) };
        return;
    }
    unsafe { arch::sigreturn(uc) };
}

/// Another thread wants this one to look at its flags. In the kernel they are looked at
/// anyway, on the way out.
extern "C" fn on_poke(_: c_int, _: *mut siginfo_t, uc: *mut c_void) {
    arch::open_kernel();
    let mut f = unsafe { Frame::new(uc) };
    if f.pc() < GUEST_END { unsafe { arch::sigreturn(uc) } } else { f.poked() }
}

extern "C" fn on_fault(sig: c_int, info: *mut siginfo_t, uc: *mut c_void) {
    arch::open_kernel();
    let mut f = unsafe { Frame::new(uc) };
    let addr = unsafe { (*info).si_addr() } as u64;
    let again = crate::nt::exception::watched(&f, sig, addr);
    if !again && crate::gpu::owned::within() {
        crate::gpu::faulted(&f, sig, addr);
    }
    // Drivers can call what is no function, such as 0.
    if f.pc() >= GUEST_END || crate::stack::is_shared(f.sp()) {
        if again {
            return;
        }
        if sig == SIGTRAP && crate::km::debug::walking() && crate::km::debug::trap(&mut f) {
            return;
        }
        if f.back_out(sig) || crate::km::fault(&mut f, sig, unsafe { (*info).si_code }, addr) {
            return;
        }
        if arch::is_access(f.pc()) {
            if let Some(status) = crate::nt::exception::refusal(addr) {
                let kind = f.fault_kind();
                f.refuse(status, kind, addr);
            }
            return;
        }
        say!("wkernel: signal {sig} in the kernel at {:#x}, address {addr:#x}", f.pc());
        // The offset in the executable leads to the line.
        let mut whence: Dl_info = unsafe { zeroed() };
        unsafe { dladdr(f.pc() as *const c_void, &mut whence) };
        say!("  offset {:#x}; {}", f.pc() - whence.dli_fbase as u64, f.dump());
        crate::km::callers(f.sp());
        say!("  {}", std::backtrace::Backtrace::force_capture());
        unsafe { _exit(134) };
    }
    if !again && (sig != SIGTRAP || !crate::km::debug::trap(&mut f)) {
        let code = unsafe { (*info).si_code };
        if let Err(s) = crate::guard::guarded(|| crate::nt::exception::fault(&mut f, sig, code, addr)) {
            say!("wkernel: the stack at {:#x} cannot take an exception", f.sp());
            crate::nt::process::exit(s);
        }
    }
    unsafe { arch::sigreturn(uc) };
}

//! How guest code gets into the kernel: seccomp turns every system call instruction in the
//! guest's part of the address space into SIGSYS, on every architecture. That is slow, so the
//! stubs in images are rewritten to call the kernel directly where `arch` knows how. Seccomp
//! remains for all other code.
use crate::{arch, arch::Frame, vm::guest_end};
use crate::libc::*;
use std::{
    cell::Cell,
    mem::zeroed,
    ptr::null_mut,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

pub const STACK: usize = 1 << 20;
/// What comes with a trap of a filter of ours. The host may have put us under one of its own, as
/// Android does with apps, and that says something else or nothing.
const OURS: u32 = 0x574B;
pub const TRAP: u32 = SECCOMP_RET_TRAP | OURS;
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

const fn stmt(code: u32, k: u32) -> sock_filter {
    sock_filter { code: code as u16, jt: 0, jf: 0, k }
}
const fn jump(code: u32, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter { code: code as u16, jt, jf, k }
}

/// Allows host system calls and traps guest ones, by where the instruction is.
fn install_filter() {
    assert!(guest_end().is_multiple_of(1 << 32));
    let mut f = [
        // seccomp_data: nr, arch, instruction_pointer (low, high)
        stmt(BPF_LD | BPF_W | BPF_ABS, 4),
        jump(BPF_JMP | BPF_JEQ | BPF_K, arch::AUDIT_ARCH, 0, 3),
        stmt(BPF_LD | BPF_W | BPF_ABS, 12),
        jump(BPF_JMP | BPF_JGE | BPF_K, (guest_end() >> 32) as u32, 0, 1),
        stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        stmt(BPF_RET | BPF_K, TRAP),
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

/// Gives up the stack for signals, before the host thread ends. Without one from us it may still have
/// one, as Android's C library gives each thread a small one.
pub fn leave() {
    unsafe {
        let mut old: stack_t = zeroed();
        let none = stack_t { ss_sp: null_mut(), ss_flags: SS_DISABLE, ss_size: 0 };
        if sigaltstack(null_mut(), &mut old) == 0 && old.ss_size == STACK && sigaltstack(&none, null_mut()) == 0 {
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

/// Whether another filter than ours does not let a system call through. It then fails as on a host
/// that does not have it, which everybody has to expect. This makes no calls, as they could be
/// stopped as well.
fn forbidden(info: *mut siginfo_t, uc: *mut c_void) -> bool {
    /// SYS_SECCOMP, in place of which a signal that was sent has another.
    const BY_FILTER: c_int = 1;
    let (code, data) = unsafe { ((*info).si_code, (*info).si_errno) };
    let other = code == BY_FILTER && data != OURS as c_int;
    if other {
        unsafe { arch::HostCall::new(uc) }.set_result(-i64::from(ENOSYS));
    }
    other
}
extern "C" fn on_forbidden(_: c_int, info: *mut siginfo_t, uc: *mut c_void) {
    forbidden(info, uc);
}
/// For programs of the host's that we are before there is a guest. To be called first.
pub fn expect_filters() {
    handle(&[SIGSYS], on_forbidden);
}

extern "C" fn on_syscall(_: c_int, info: *mut siginfo_t, uc: *mut c_void) {
    arch::open_kernel();
    if forbidden(info, uc) {
        return;
    }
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
    if f.pc() < guest_end() { unsafe { arch::sigreturn(uc) } } else { f.poked() }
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
    if f.pc() >= guest_end() || crate::stack::is_shared(f.sp()) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stack_of_somebody_elses_stays() {
        std::thread::spawn(|| unsafe {
            let (mut room, mut before, mut now) = (vec![0u8; 1 << 16], zeroed::<stack_t>(), zeroed::<stack_t>());
            let theirs = stack_t { ss_sp: room.as_mut_ptr().cast(), ss_flags: 0, ss_size: room.len() };
            assert_eq!(sigaltstack(&theirs, &mut before), 0);
            leave();
            assert_eq!(sigaltstack(&before, &mut now), 0);
            assert_eq!((now.ss_sp, now.ss_size), (theirs.ss_sp, theirs.ss_size));
            take_stack();
            leave();
            assert_eq!(sigaltstack(null_mut(), &mut now), 0);
            assert!(now.ss_flags & SS_DISABLE != 0);
        })
        .join()
        .unwrap();
    }

    /// A filter of somebody else's for the calling thread, which stops `nr` and says `data`.
    fn stop(nr: i64, data: u32) {
        let mut f = [
            stmt(BPF_LD | BPF_W | BPF_ABS, 0),
            jump(BPF_JMP | BPF_JEQ | BPF_K, nr as u32, 0, 1),
            stmt(BPF_RET | BPF_K, SECCOMP_RET_TRAP | data),
            stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        ];
        let prog = sock_fprog { len: f.len() as u16, filter: f.as_mut_ptr() };
        unsafe {
            assert_eq!(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
            assert_eq!(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog), 0);
        }
    }

    #[test]
    fn what_others_stop_is_as_if_the_host_did_not_have_it() {
        expect_filters();
        std::thread::spawn(|| {
            let ask = || {
                let r = unsafe { syscall(SYS_getpriority, PRIO_PROCESS, 0) };
                if r < 0 { std::io::Error::last_os_error().raw_os_error().unwrap() } else { 0 }
            };
            assert_eq!(ask(), 0);
            stop(SYS_getpriority, 0);
            assert_eq!(ask(), ENOSYS);
            // Newer filters are asked first, and of two that stop a call the first counts.
            stop(SYS_getpriority, 7);
            assert_eq!(ask(), ENOSYS);
            // A signal that somebody sends changes nothing.
            assert_eq!(unsafe { raise(SIGSYS) }, 0);
        })
        .join()
        .unwrap();
    }
}

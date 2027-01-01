//! System calls of the host, as a filter stops them and as they are made in place of the caller.
use crate::gpu::owned::Kind::{self, *};
use libc::*;
use std::arch::global_asm;

/// What can make descriptors, in no order. Old calls without flags are here too.
pub const HOST_CALLS: &[(i64, Kind)] = &[
    (SYS_open, New(1)),
    (SYS_creat, Bare),
    (SYS_openat, New(2)),
    (SYS_open_by_handle_at, New(2)),
    (SYS_memfd_create, Flag(1, MFD_CLOEXEC)),
    (SYS_dup, Copy),
    (SYS_dup2, CopyTo),
    (SYS_dup3, CopyTo),
    (SYS_fcntl, Fcntl),
    (SYS_ioctl, Ioctl),
    (SYS_pipe, Pair(0, None)),
    (SYS_pipe2, Pair(0, Some(1))),
    (SYS_socketpair, Pair(3, Some(1))),
    (SYS_eventfd, Bare),
    (SYS_eventfd2, New(1)),
    (SYS_epoll_create, Bare),
    (SYS_epoll_create1, New(0)),
    (SYS_timerfd_create, New(1)),
    (SYS_signalfd, Bare),
    (SYS_signalfd4, New(3)),
    (SYS_inotify_init, Bare),
    (SYS_inotify_init1, New(0)),
    (SYS_socket, New(1)),
    (SYS_accept, Bare),
    (SYS_accept4, New(3)),
    (SYS_userfaultfd, New(0)),
    (SYS_recvmsg, Receive),
    (SYS_close_range, CloseRange),
    (SYS_clone, Clone),
    (SYS_fork, Refused),
    (SYS_vfork, Refused),
    (SYS_recvmmsg, Refused),
    (SYS_mq_open, Refused),
    (SYS_fanotify_init, Refused),
    (SYS_bpf, Refused),
    (SYS_perf_event_open, Refused),
    (SYS_pidfd_open, Refused),
    (SYS_pidfd_getfd, Refused),
    (SYS_seccomp, Refused),
    (428, Refused), // open_tree
    (430, Refused), // fsopen
    (432, Refused), // fsmount
    (433, Refused), // fspick
    (444, Refused), // landlock_create_ruleset
    (SYS_clone3, Unknown),
    (SYS_openat2, Unknown),
    (SYS_io_uring_setup, Unknown),
    (447, Unknown), // memfd_secret
];
/// mseal. What later hosts add is not known to be harmless.
pub const LAST_HOST_CALL: u32 = 462;

global_asm!(
    r#"
    .text
    .globl wk_host_call, wk_host_gate
    .hidden wk_host_call, wk_host_gate
wk_host_call:
    .cfi_startproc
    mov rax, rdi
    mov r11, rsi
    mov rdi, [r11]
    mov rsi, [r11 + 8]
    mov rdx, [r11 + 16]
    mov r10, [r11 + 24]
    mov r8, [r11 + 32]
    mov r9, [r11 + 40]
    syscall
wk_host_gate:
    ret
    .cfi_endproc
"#
);
unsafe extern "C" {
    fn wk_host_call(nr: u64, args: *const [u64; 6]) -> i64;
    fn wk_host_gate();
}
/// Makes a system call of the host's from the one place that no filter stops.
///
/// # Safety
/// That of the call.
pub unsafe fn host_call(nr: u64, args: [u64; 6]) -> i64 {
    unsafe { wk_host_call(nr, &args) }
}
/// Where the host sees such a call come from.
pub fn host_gate() -> u64 {
    wk_host_gate as *const () as u64
}

/// The registers of host code whose system call was stopped.
pub struct HostCall(*mut i64);
impl HostCall {
    /// # Safety
    /// `uc` is the context argument of a signal handler that is still running.
    pub unsafe fn new(uc: *mut c_void) -> Self {
        HostCall(unsafe { (*uc.cast::<ucontext_t>()).uc_mcontext.gregs.as_mut_ptr() })
    }
    fn reg(&self, r: i32) -> u64 {
        unsafe { *self.0.add(r as usize) as u64 }
    }
    pub fn pc(&self) -> u64 {
        self.reg(REG_RIP)
    }
    pub fn number(&self) -> i64 {
        self.reg(REG_RAX) as i64
    }
    pub fn args(&self) -> [u64; 6] {
        [REG_RDI, REG_RSI, REG_RDX, REG_R10, REG_R8, REG_R9].map(|r| self.reg(r))
    }
    pub fn set_result(&self, v: i64) {
        unsafe { *self.0.add(REG_RAX as usize) = v }
    }
}

//! The host's C library on Android, where it is another one: what the crate `libc` says of it, and
//! here what that leaves out. The numbers are those of Linux.
pub use ::libc::*;

unsafe extern "C" {
    pub fn dup3(old: c_int, new: c_int, flags: c_int) -> c_int;
    fn clone(run: Option<extern "C" fn(*mut c_void) -> c_int>, stack: *mut c_void, flags: c_int, arg: *mut c_void, ...) -> c_int;
    pub fn mremap(old: *mut c_void, len: size_t, new_len: size_t, flags: c_int, ...) -> *mut c_void;
}
/// As `fork`, with more in common, as `flags` of `clone` say. Not by the system call, as the library
/// keeps the numbers of the process and the thread.
pub unsafe fn fork_with(flags: c_int) -> c_int {
    unsafe { clone(None, std::ptr::null_mut(), flags | SIGCHLD, std::ptr::null_mut()) }
}
/// Android has this function since version 14, and the host since before the first that we run on.
///
/// # Safety
/// That of the call.
pub unsafe fn copy_file_range(from: c_int, at: *mut off64_t, to: c_int, to_at: *mut off64_t, len: size_t, flags: c_uint) -> ssize_t {
    unsafe { syscall(SYS_copy_file_range, from, at, to, to_at, len, flags) as ssize_t }
}
/// It has this one since version 11.
///
/// # Safety
/// That of the call.
pub unsafe fn memfd_create(name: *const c_char, flags: c_uint) -> c_int {
    unsafe { syscall(SYS_memfd_create, name, flags) as c_int }
}

pub const MAP_FIXED_NOREPLACE: c_int = 0x10_0000;
pub const MREMAP_MAYMOVE: c_int = 1;
pub const MREMAP_FIXED: c_int = 2;
pub const RUSAGE_THREAD: c_int = 1;
pub const CLOSE_RANGE_UNSHARE: c_uint = 2;

pub const RTMGRP_LINK: c_int = 1;
pub const RTMGRP_IPV4_IFADDR: c_int = 0x10;
pub const RTMGRP_IPV4_ROUTE: c_int = 0x40;
pub const RTMGRP_IPV6_IFADDR: c_int = 0x100;
pub const RTMGRP_IPV6_ROUTE: c_int = 0x400;

pub const BPF_LD: u32 = 0;
pub const BPF_ALU: u32 = 4;
pub const BPF_JMP: u32 = 5;
pub const BPF_RET: u32 = 6;
pub const BPF_W: u32 = 0;
pub const BPF_ABS: u32 = 0x20;
pub const BPF_K: u32 = 0;
pub const BPF_AND: u32 = 0x50;
pub const BPF_JEQ: u32 = 0x10;
pub const BPF_JGT: u32 = 0x20;
pub const BPF_JGE: u32 = 0x30;

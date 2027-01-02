//! Whose the descriptors are that a library of the host's makes in a guest's process. All
//! processes share one table of descriptors, so nobody closes them when that process is killed.
//!
//! The number tells the owner: each process has a range of numbers, and its end is one
//! `close_range`. Nothing depends on how a library calls the host: a filter stops every system
//! call that can make a descriptor, and the handler makes it in the library's place. A
//! descriptor is born without the flag to be closed on exec, which all the kernel's own have,
//! until it is in the range; so what a process leaves behind that dies in between is known.
//! The rule for the whole kernel is therefore: no descriptor is made without that flag, in the same
//! call, or it may be closed at any time. guest/vulkan/test/run.sh looks for such.
//! Calls that make descriptors in ways of their own are refused, as are those newer than this.
use crate::{
    arch::{self, HostCall},
    kernel::kernel,
    vm::guest_end,
};
use crate::libc::*;
use std::{
    cell::Cell,
    os::fd::{FromRawFd, OwnedFd},
    sync::atomic::{AtomicU32, AtomicU64, Ordering::*},
};

const RANGES: usize = 256;
const EMPTY: Range = Range { host: AtomicU32::new(0), moving: AtomicU32::new(0) };

struct Range {
    /// The host process that has it.
    host: AtomicU32,
    /// How many descriptors are on their way into it.
    moving: AtomicU32,
}

/// What all processes see of it.
pub struct State {
    ranges: [Range; RANGES],
    /// Nobody may make descriptors now.
    still: AtomicU32,
    /// Processes died while they made some.
    lost: AtomicU32,
}
impl Default for State {
    fn default() -> Self {
        State { ranges: [EMPTY; RANGES], still: AtomicU32::new(0), lost: AtomicU32::new(0) }
    }
}
fn state() -> &'static State {
    &kernel().gpu
}

/// The first number of all ranges, and how many there are in each. Set before the first fork.
static FIRST: AtomicU32 = AtomicU32::new(0);
static SIZE: AtomicU32 = AtomicU32::new(0);
/// This process's own: first and end.
static MINE: AtomicU64 = AtomicU64::new(0);
static SLOT: AtomicU32 = AtomicU32::new(u32::MAX);

thread_local! {
    /// A thread of the kernel's. Others in the process are the library's.
    static OURS: Cell<bool> = const { Cell::new(false) };
    /// It runs the library now.
    static WITHIN: Cell<bool> = const { Cell::new(false) };
}

/// To be called by every thread the kernel makes in a guest's process.
pub fn ours() {
    OURS.set(true);
}
pub fn within() -> bool {
    WITHIN.get() || !OURS.get() && MINE.load(Relaxed) != 0
}
pub fn set_within(on: bool) {
    WITHIN.set(on);
}

fn mine() -> (i32, i32) {
    let m = MINE.load(Relaxed);
    (m as u32 as i32, (m >> 32) as i32)
}

/// Before the first fork: where the ranges are. The kernel's own descriptors have the lower half
/// of what the host allows.
pub fn prepare() {
    unsafe {
        let mut l: rlimit = std::mem::zeroed();
        getrlimit(RLIMIT_NOFILE, &mut l);
        l.rlim_cur = l.rlim_max.min(1 << 20);
        setrlimit(RLIMIT_NOFILE, &l);
        let half = l.rlim_cur as u32 / 2;
        FIRST.store(half, Relaxed);
        SIZE.store((half / RANGES as u32).clamp(512, 4096), Relaxed);
        // What we were started with is not to be taken for what a library left.
        each_low(|fd, flags| _ = fcntl(fd, F_SETFD, flags | FD_CLOEXEC));
    }
}

fn each_low(mut f: impl FnMut(i32, i32)) {
    let Ok(all) = std::fs::read_dir("/proc/self/fd") else { return };
    let all: Vec<i32> = all.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect();
    for fd in all.into_iter().filter(|fd| *fd < FIRST.load(Relaxed) as i32) {
        let flags = unsafe { fcntl(fd, F_GETFD) };
        if flags >= 0 {
            f(fd, flags);
        }
    }
}

/// Gives the calling process its range and the filter. False if it cannot have them, and then
/// no library may run in it.
pub fn adopt() -> bool {
    let (first, size) = (FIRST.load(Relaxed), SIZE.load(Relaxed));
    if size == 0 {
        return false;
    }
    let all = state().ranges.len().min((first / size) as usize);
    let host = unsafe { getpid() } as u32;
    // From the upper end: the kernel's own come closest to the lower one.
    let taken = (0..all).rev().find(|i| state().ranges[*i].host.compare_exchange(0, host, AcqRel, Relaxed).is_ok());
    let Some(i) = taken else {
        gap!("too many processes use Vulkan");
        return false;
    };
    let from = first + i as u32 * size;
    SLOT.store(i as u32, Relaxed);
    MINE.store(u64::from(from) | u64::from(from + size) << 32, Release);
    install()
}

/// Whether a host process may run a library.
pub fn has(host: u32) -> bool {
    host != 0 && state().ranges.iter().any(|r| r.host.load(Acquire) == host)
}

/// A host process is gone: closes what it had. For the first process.
pub fn buried(host: u32) {
    if SIZE.load(Relaxed) == 0 {
        return;
    }
    super::share::buried(host);
    for (i, r) in state().ranges.iter().enumerate().filter(|r| r.1.host.load(Acquire) == host) {
        let from = FIRST.load(Relaxed) + i as u32 * SIZE.load(Relaxed);
        close_all(from, from + SIZE.load(Relaxed));
        if r.moving.swap(0, AcqRel) != 0 {
            state().lost.store(1, Release);
        }
        r.host.store(0, Release);
    }
}

/// With the clock, in the first process.
pub fn tick() {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    if SIZE.load(Relaxed) != 0 && state().lost.load(Acquire) != 0 && NEXT.fetch_add(1, Relaxed) % 4 == 0 {
        sweep();
    }
}

fn close_all(from: u32, end: u32) {
    if unsafe { syscall(SYS_close_range, from, end - 1, 0) } != 0 {
        for fd in from..end {
            unsafe { close(fd as i32) };
        }
    }
}

/// Closes what was on its way when its process died: once nobody else has any on the way, that
/// is all in the kernel's half without the flag. If somebody takes too long, later.
fn sweep() {
    let s = state();
    if s.lost.load(Acquire) == 0 {
        return;
    }
    s.still.store(1, SeqCst);
    let quiet = (0..200).any(|_| {
        let none = s.ranges.iter().all(|r| r.host.load(Acquire) == 0 || r.moving.load(SeqCst) == 0);
        if !none {
            std::thread::sleep(std::time::Duration::from_micros(100));
        }
        none
    });
    if quiet {
        s.lost.store(0, Release);
        let mut n = 0;
        each_low(|fd, flags| {
            if flags & FD_CLOEXEC == 0 {
                unsafe { close(fd) };
                n += 1;
            }
        });
        note!("{n} descriptors were on their way");
    }
    s.still.store(0, SeqCst);
    crate::lock::futex_wake(&s.still, i32::MAX);
}

/// Runs `f`, which makes descriptors.
fn moving(f: impl FnOnce() -> i64) -> i64 {
    let (s, me) = (state(), &state().ranges[SLOT.load(Relaxed) as usize].moving);
    loop {
        me.fetch_add(1, SeqCst);
        if s.still.load(SeqCst) == 0 {
            break;
        }
        me.fetch_sub(1, SeqCst);
        crate::lock::futex_wait(&s.still, 1, Some(std::time::Duration::from_millis(1)));
    }
    let r = f();
    me.fetch_sub(1, SeqCst);
    r
}

fn host(nr: i64, a: [u64; 6]) -> i64 {
    unsafe { arch::host_call(nr as u64, a) }
}
/// Another descriptor for what `fd` is, in our range, not below `least`.
fn copy(fd: u64, least: i32) -> i64 {
    let (from, end) = mine();
    let to = host(SYS_fcntl, [fd, F_DUPFD_CLOEXEC as u64, from.max(least) as u64, 0, 0, 0]);
    if to < end.into() {
        return to;
    }
    host(SYS_close, [to as u64, 0, 0, 0, 0, 0]);
    -i64::from(EMFILE)
}
/// Takes a new descriptor to our range.
fn take(fd: i64) -> i64 {
    if fd < 0 {
        return fd;
    }
    let to = copy(fd as u64, 0);
    host(SYS_close, [fd as u64, 0, 0, 0, 0, 0]);
    to
}

/// The kernel's own of what a library has made for it, which is then closed.
pub fn keep(fd: i32) -> Option<OwnedFd> {
    let to = host(SYS_fcntl, [fd as u64, F_DUPFD_CLOEXEC as u64, 0, 0, 0, 0]);
    host(SYS_close, [fd as u64, 0, 0, 0, 0, 0]);
    (to >= 0).then(|| unsafe { OwnedFd::from_raw_fd(to as i32) })
}
/// One of the kernel's for the library of this process. Negative if it has too many.
pub fn lend(fd: i32) -> i32 {
    copy(fd as u64, 0) as i32
}

/// What a call that the filter stops does about descriptors.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    /// Returns one; an argument has the flag for exec, the same as for `open`.
    New(u8),
    /// The same, with a flag of its own.
    Flag(u8, u32),
    /// Returns one and has no flags.
    Bare,
    /// Writes two to where an argument points; flags are in another, if it has any.
    Pair(u8, Option<u8>),
    Copy,
    /// To a number of the caller's choice.
    CopyTo,
    Fcntl,
    Ioctl,
    Receive,
    CloseRange,
    /// Threads are made with it, and processes, which would keep all that is open.
    Clone,
    /// Fails as if it were not allowed.
    Refused,
    /// Fails as on a host that does not have it, which the C library knows how to do without.
    /// `clone3` has its flags where the filter cannot see them.
    Unknown,
}

/// Where an `ioctl` puts a descriptor.
#[derive(Clone, Copy)]
enum Place {
    /// So far into its structure.
    In(usize),
    /// Where a pointer leads that is so far into it, if it begins with this number.
    Behind(usize, u32),
}
use Place::*;

/// An `ioctl` that returns a descriptor: its number without the size, and where the result and, in
/// its structure, the flags are. Drivers have others.
const IOCTLS: [(u32, Place, Option<usize>); 7] = [
    // DRM_IOCTL_PRIME_HANDLE_TO_FD: handle, flags, fd
    (0x642D, In(8), Some(4)),
    // DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD: handle, flags, fd
    (0x64C1, In(8), None),
    // DMA_BUF_IOCTL_EXPORT_SYNC_FILE: flags, fd
    (0x6202, In(4), None),
    // SYNC_IOC_MERGE: name, fd2, fence, flags
    (0x3E03, In(36), None),
    // DMA_HEAP_IOCTL_ALLOC: length, fd, fd_flags
    (0x4800, In(8), Some(12)),
    // IOCTL_KGSL_TIMESTAMP_EVENT: type, timestamp, context_id, priv, len. For events of type
    // KGSL_TIMESTAMP_EVENT_FENCE `priv` is where the descriptor goes.
    (0x0933, Behind(16, 2), None),
    // IOCTL_KGSL_SYNCSOURCE_CREATE_FENCE: id, fence_fd
    (0x0942, In(4), None),
];
const fn ioctl_key(n: u32) -> u32 {
    n & 0xFFFF
}

/// Serves a call that the filter has stopped. True if it was one of the host's.
pub fn trapped(uc: *mut c_void) -> bool {
    let c = unsafe { HostCall::new(uc) };
    if c.pc() < guest_end() {
        return false;
    }
    let (nr, a) = (c.number(), c.args());
    let r = if within() { serve(nr, a) } else { host(nr, a) };
    c.set_result(r);
    true
}

fn kind(nr: i64) -> Kind {
    arch::HOST_CALLS.iter().find(|k| k.0 == nr).map_or(Kind::Unknown, |k| k.1)
}

fn serve(nr: i64, mut a: [u64; 6]) -> i64 {
    match kind(nr) {
        k @ (Kind::New(_) | Kind::Flag(..) | Kind::Bare) => moving(|| {
            if let Kind::New(i) = k {
                a[i as usize] &= !(O_CLOEXEC as u64);
            }
            if let Kind::Flag(i, flag) = k {
                a[i as usize] &= !u64::from(flag);
            }
            take(host(nr, a))
        }),
        Kind::Pair(at, flags) => moving(|| {
            if let Some(i) = flags {
                a[i as usize] &= !(O_CLOEXEC as u64);
            }
            let (to, mut two) = (a[at as usize] as *mut [i32; 2], [0i32; 2]);
            a[at as usize] = (&raw mut two) as u64;
            let r = host(nr, a);
            if r >= 0 {
                let all = two.map(|fd| take(fd.into()));
                if let Some(e) = all.iter().find(|fd| **fd < 0) {
                    all.iter().filter(|fd| **fd >= 0).for_each(|fd| _ = host(SYS_close, [*fd as u64, 0, 0, 0, 0, 0]));
                    return *e;
                }
                unsafe { to.write(all.map(|fd| fd as i32)) };
            }
            r
        }),
        Kind::Copy => copy(a[0], 0),
        Kind::CopyTo => {
            let (from, end) = mine();
            if !(from..end).contains(&(a[1] as i32)) {
                return -i64::from(EBADF);
            }
            host(SYS_dup3, [a[0], a[1], O_CLOEXEC as u64, 0, 0, 0])
        }
        Kind::Fcntl => match a[1] as i32 {
            F_DUPFD | F_DUPFD_CLOEXEC => copy(a[0], a[2] as i32),
            _ => host(nr, a),
        },
        Kind::Ioctl => match IOCTLS.iter().find(|i| i.0 == ioctl_key(a[1] as u32)) {
            None => host(nr, a),
            Some((_, place, flags)) => moving(|| unsafe { given(a[2] as usize, *place, *flags, || host(nr, a), take) }),
        },
        Kind::Receive => moving(|| {
            a[2] &= !(MSG_CMSG_CLOEXEC as u64);
            let r = host(nr, a);
            if r >= 0 {
                unsafe { received(a[1] as *const msghdr) };
            }
            r
        }),
        Kind::CloseRange => {
            let (from, end) = mine();
            let (low, high) = (a[0].max(from as u64), (a[1] as u32 as u64).min(end as u64 - 1));
            if low <= high {
                host(nr, [low, high, a[2] & !u64::from(CLOSE_RANGE_UNSHARE), 0, 0, 0])
            } else {
                0
            }
        }
        // The filter has decided these.
        Kind::Clone | Kind::Refused | Kind::Unknown => -i64::from(ENOSYS),
    }
}

/// Has `make` put a descriptor at `place` of the structure at `at`, and what `take` makes of it
/// there instead.
unsafe fn given(at: usize, place: Place, flags: Option<usize>, make: impl FnOnce() -> i64, take: impl FnOnce(i64) -> i64) -> i64 {
    unsafe {
        if let Some(f) = flags {
            *((at + f) as *mut u32) &= !(O_CLOEXEC as u32);
        }
        let r = make();
        let fd = match place {
            _ if r < 0 => return r,
            In(offset) => (at + offset) as *mut i32,
            Behind(offset, kind) if *(at as *const u32) == kind => *((at + offset) as *const *mut i32),
            Behind(..) => return r,
        };
        let to = take(fd.read().into());
        fd.write(to as i32);
        if to < 0 { to } else { r }
    }
}

/// Descriptors that came with a message.
unsafe fn received(m: *const msghdr) {
    unsafe {
        let mut c = CMSG_FIRSTHDR(m);
        while !c.is_null() {
            if ((*c).cmsg_level, (*c).cmsg_type) == (SOL_SOCKET, SCM_RIGHTS) {
                let n = ((*c).cmsg_len as usize - CMSG_LEN(0) as usize) / 4;
                let at = CMSG_DATA(c).cast::<i32>();
                for i in 0..n {
                    at.add(i).write_unaligned(take(at.add(i).read_unaligned().into()) as i32);
                }
            }
            c = CMSG_NXTHDR(m, c);
        }
    }
}

const fn stmt(code: u32, k: u32) -> sock_filter {
    sock_filter { code: code as u16, jt: 0, jf: 0, k }
}
const fn jump(code: u32, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter { code: (BPF_JMP | BPF_K | code) as u16, jt, jf, k }
}
const ALLOW: sock_filter = stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
const TRAP: sock_filter = stmt(BPF_RET | BPF_K, crate::trap::TRAP);
/// The call fails. That needs no signal: the C library blocks them all while it makes a thread.
const fn fail(e: i32) -> sock_filter {
    stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | e as u32)
}
/// The low word of an argument.
const fn argument(i: u32) -> sock_filter {
    stmt(BPF_LD | BPF_W | BPF_ABS, 16 + 8 * i)
}

/// What decides about one call, once it is known which it is.
fn leaf(k: Kind) -> Vec<sock_filter> {
    match k {
        Kind::Fcntl => vec![
            argument(1),
            jump(BPF_JEQ, F_DUPFD as u32, 1, 0),
            jump(BPF_JEQ, F_DUPFD_CLOEXEC as u32, 0, 1),
            TRAP,
            ALLOW,
        ],
        Kind::Ioctl => {
            let n = IOCTLS.len() as u8;
            let mut v = vec![argument(1), stmt(BPF_ALU | BPF_AND | BPF_K, 0xFFFF)];
            v.extend(IOCTLS.iter().zip(0..).map(|(i, at)| jump(BPF_JEQ, i.0, n - at, 0)));
            v.extend([ALLOW, TRAP]);
            v
        }
        Kind::Clone => vec![
            argument(0),
            stmt(BPF_ALU | BPF_AND | BPF_K, (CLONE_THREAD | CLONE_PIDFD) as u32),
            jump(BPF_JEQ, CLONE_THREAD as u32, 0, 1),
            ALLOW,
            fail(EPERM),
        ],
        Kind::Refused => vec![fail(EPERM)],
        Kind::Unknown => vec![fail(ENOSYS)],
        _ => vec![TRAP],
    }
}
/// Finds the number, which is loaded, among those of `all`, which are in order.
fn tree(all: &[(i64, Kind)]) -> Vec<sock_filter> {
    if let [(nr, k)] = all {
        let mut v = leaf(*k);
        v.insert(0, jump(BPF_JEQ, *nr as u32, 0, v.len() as u8));
        v.push(ALLOW);
        return v;
    }
    let (low, high) = all.split_at(all.len() / 2);
    let mut v = tree(low);
    v.insert(0, jump(BPF_JGE, high[0].0 as u32, v.len() as u8, 0));
    v.extend(tree(high));
    v
}
fn program() -> Vec<sock_filter> {
    let mut all = arch::HOST_CALLS.to_vec();
    all.sort_by_key(|k| k.0);
    let gate = arch::host_gate();
    let mut v = vec![
        // seccomp_data: nr, arch, instruction_pointer (low, high), args. Guest code has a filter of
        // its own, and the handler's calls pass.
        stmt(BPF_LD | BPF_W | BPF_ABS, 12),
        jump(BPF_JGE, (guest_end() >> 32) as u32, 1, 0),
        ALLOW,
        jump(BPF_JEQ, (gate >> 32) as u32, 0, 3),
        stmt(BPF_LD | BPF_W | BPF_ABS, 8),
        jump(BPF_JEQ, gate as u32, 0, 1),
        ALLOW,
        stmt(BPF_LD | BPF_W | BPF_ABS, 0),
        // What is newer than this program.
        jump(BPF_JGT, arch::LAST_HOST_CALL, 0, 1),
        fail(ENOSYS),
    ];
    v.extend(tree(&all));
    v
}

/// Installs the filter in all threads of the process. Those to come inherit it.
fn install() -> bool {
    let mut f = program();
    let prog = sock_fprog { len: f.len() as u16, filter: f.as_mut_ptr() };
    let r = unsafe { syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog) };
    if r != 0 {
        gap!("no filter for descriptors: {}", std::io::Error::last_os_error());
    }
    r == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the host makes of a call.
    fn verdict(p: &[sock_filter], nr: i64, pc: u64, args: [u64; 6]) -> u32 {
        let mut data = [0u8; 64];
        data[..4].copy_from_slice(&(nr as u32).to_le_bytes());
        data[8..16].copy_from_slice(&pc.to_le_bytes());
        args.iter().enumerate().for_each(|(i, a)| data[16 + 8 * i..24 + 8 * i].copy_from_slice(&a.to_le_bytes()));
        let (mut at, mut a) = (0, 0u32);
        loop {
            let i = p[at];
            at += 1;
            let code = u32::from(i.code);
            if code == BPF_LD | BPF_W | BPF_ABS {
                a = u32::from_le_bytes(data[i.k as usize..i.k as usize + 4].try_into().unwrap());
            } else if code == BPF_ALU | BPF_AND | BPF_K {
                a &= i.k;
            } else if code == BPF_RET | BPF_K {
                return i.k;
            } else {
                let yes = match code & 0xF0 {
                    BPF_JEQ => a == i.k,
                    BPF_JGE => a >= i.k,
                    BPF_JGT => a > i.k,
                    _ => panic!("{code:#x}"),
                };
                at += usize::from(if yes { i.jt } else { i.jf });
            }
        }
    }

    #[test]
    fn the_filter_stops_what_makes_descriptors() {
        let p = program();
        let at = guest_end() + 0x1234;
        let of = |nr, a0, a1| verdict(&p, nr, at, [a0, a1, 0, 0, 0, 0]);
        for (nr, k) in arch::HOST_CALLS {
            let want = match k {
                Kind::Fcntl | Kind::Ioctl => SECCOMP_RET_ALLOW,
                Kind::Refused | Kind::Clone => SECCOMP_RET_ERRNO | EPERM as u32,
                Kind::Unknown => SECCOMP_RET_ERRNO | ENOSYS as u32,
                _ => crate::trap::TRAP,
            };
            assert_eq!(of(*nr, 0, 0x4010_0000_0005), want, "{nr} {k:?}");
            assert_eq!(verdict(&p, *nr, arch::host_gate(), [0; 6]), SECCOMP_RET_ALLOW);
            assert_eq!(verdict(&p, *nr, guest_end() - 1, [0; 6]), SECCOMP_RET_ALLOW);
        }
        for nr in [SYS_read, SYS_write, SYS_close, SYS_mmap, SYS_futex, SYS_exit_group] {
            assert_eq!(of(nr, 1, 2), SECCOMP_RET_ALLOW);
        }
        assert_eq!(of(SYS_fcntl, 3, F_DUPFD as u64), crate::trap::TRAP);
        assert_eq!(of(SYS_fcntl, 3, F_DUPFD_CLOEXEC as u64), crate::trap::TRAP);
        for n in [0xC00C_642D, 0xC020_0933, 0xC018_0942] {
            assert_eq!(of(SYS_ioctl, 3, n), crate::trap::TRAP);
        }
        assert_eq!(of(SYS_clone, 0x3D_0F00, 0), SECCOMP_RET_ALLOW);
        assert_eq!(of(SYS_clone, 0x3D_1F00, 0), SECCOMP_RET_ERRNO | EPERM as u32);
        assert_eq!(of(arch::LAST_HOST_CALL as i64 + 1, 0, 0), SECCOMP_RET_ERRNO | ENOSYS as u32);
    }

    /// As the public header of KGSL has it.
    #[repr(C)]
    struct TimestampEvent {
        kind: u32,
        timestamp: u32,
        context: u32,
        private: *mut i32,
        len: usize,
    }

    #[test]
    fn a_descriptor_behind_a_pointer_is_taken() {
        let (_, place, flags) = *IOCTLS.iter().find(|i| i.0 == ioctl_key(0xC020_0933)).unwrap();
        // What the driver answers, what becomes of its descriptor, and the result.
        let ask = |kind, answer: i64, room: i64| {
            let mut fd = -7;
            let mut e = TimestampEvent { kind, timestamp: 5, context: 1, private: &mut fd, len: 4 };
            let (to, mut taken) = (e.private, None);
            let make = || {
                if answer >= 0 && kind == 2 {
                    unsafe { to.write(40) };
                }
                answer
            };
            let take = |fd| {
                taken = Some(fd);
                room
            };
            let r = unsafe { given((&raw mut e) as usize, place, flags, make, take) };
            (r, taken, fd)
        };
        assert_eq!(ask(2, 0, 600), (0, Some(40), 600));
        assert_eq!(ask(2, 0, -24), (-24, Some(40), -24));
        assert_eq!(ask(2, -22, 600), (-22, None, -7));
        // Another kind of event gives none, whatever it points to.
        assert_eq!(ask(1, 0, 600), (0, None, -7));
    }
}

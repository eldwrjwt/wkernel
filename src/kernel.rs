//! What all processes share, and how host processes and threads carry guest ones.
//!
//! The first host process never runs guest code. It forks every guest process from its own
//! clean address space, keeps time, and cleans up after the dead. All processes share the
//! heap (see `heap`) and one table of file descriptors.
use crate::{
    arch,
    guard::guarded,
    libc,
    lock::{Bell, Doorbell, Guard, Mutex, Shared, forget_tid},
    ob::{ObjId, Object, Tables, tables},
    pe::Pe,
    status::*,
    vm::{PAGE, Vm},
};
use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap, VecDeque},
    ptr::null_mut,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU32, AtomicU64, Ordering::*, fence},
    },
    time::Instant,
};

pub const RUNNING: u64 = u64::MAX;
/// Interrupts a guest thread so that it looks at its flags.
pub const SIG_POKE: i32 = libc::SIGUSR1;

type Call = Box<dyn FnOnce() + Send>;

pub struct Kernel {
    pub ob: Mutex<Tables>,
    pub registry: Shared<Option<wk_registry::Registry>>,
    pub app_hives: Mutex<Vec<crate::nt::apphive::AppHive>>,
    /// Hives that are to go with the last open key, and whether there are any.
    pub hives_leaving: Mutex<Vec<crate::nt::unload::Leaving>>,
    pub hives_wait: AtomicBool,
    /// Set when one of all these may have no user any more.
    pub hive_left: Arc<AtomicBool>,
    pub key_watches: Mutex<Vec<crate::nt::keywatch::Watch>>,
    /// What processes that are gone have transferred, and how many exceptions programs have got.
    pub transferred: crate::nt::usage::Transfers,
    pub exceptions: AtomicU32,
    /// Who offers counter sets.
    pub providers: Mutex<Vec<Arc<crate::nt::counterset::Provider>>>,
    pub trace: Mutex<crate::nt::etw::State>,
    /// Uptime at which a buffer of a trace session is to be passed on.
    pub trace_due: AtomicU64,
    pub variables: Mutex<crate::nt::firmware::Variables>,
    pub wnf: Mutex<crate::nt::wnf::Wnf>,
    pub uuids: Mutex<crate::nt::uuid::State>,
    /// The app packages that tokens were made for, each with objects it holds. The number of a
    /// package is its place, from one.
    pub packages: Mutex<Vec<(crate::nt::token::Sid, Vec<ObjId>)>>,
    pub logons: Mutex<Vec<crate::nt::token::Linked>>,
    /// The process that is the local security authority, or 0.
    pub authority: AtomicU32,
    pub names: Mutex<crate::fs::Names>,
    pub descriptors: crate::nt::file_security::Seen,
    pub images: Mutex<crate::nt::section::Images>,
    pub shares: crate::nt::file::Shares,
    pub file_locks: Arc<crate::nt::file::FileLocks>,
    /// Images are placed from here down, at one address for all processes.
    pub next_image: AtomicU64,
    /// The same for images that are to have 32-bit addresses.
    pub next_narrow: AtomicU64,
    /// Uptime at which the next timer is due.
    pub next_timer: AtomicU64,
    pub ticker: crate::tick::Ticker,
    /// What is between the time since the start and the time of day. Held by whoever writes the
    /// clocks in the shared page.
    pub clocks: Mutex<u64>,
    next_id: AtomicU32,
    pub next_message: AtomicU32,
    pub next_session: AtomicU32,
    /// Ends of connections to the kernel itself, to keep them.
    pub ports: Mutex<Vec<Arc<crate::nt::alpc::Port>>>,
    pub pipes: Mutex<crate::nt::pipe::Names>,
    pub watchers: crate::nt::watch::Watchers,
    /// Processes that are connected to a console.
    pub consoles: Mutex<HashMap<u32, Arc<crate::nt::condrv::Client>>>,
    pub net: crate::nt::afd::Net,
    pub filters: crate::nt::wfp::Filters,
    pub network: crate::nt::nsi::State,
    /// Network interfaces that were seen in the registry, in the order of their numbers.
    pub interfaces: Mutex<Vec<u64>>,
    pub news: crate::nt::news::News,
    pub echoes: crate::nt::echo::Echoes,
    pub input: crate::nt::input::Input,
    pub km: crate::km::State,
    pub atoms: crate::nt::atom::Table,
    /// Work for the first process.
    calls: Mutex<VecDeque<Call>>,
    bell: Bell,
    /// The page of KUSER_SHARED_DATA: descriptor and the kernel's mapping.
    pub shared: OnceLock<(std::os::fd::OwnedFd, u64)>,
    /// Files that every process maps.
    pub tables: crate::boot::Tables,
    /// The memory of the screen, or -1 if there is none yet.
    pub screen: AtomicI32,
    pub screen_size: crate::screen::Size,
    pub gpu: crate::gpu::owned::State,
    pub gpu_shares: crate::gpu::share::State,
    pub gpu_time: crate::gpu::time::State,
    /// Windows has asked for the end of the system.
    halting: AtomicBool,
}

static KERNEL: AtomicPtr<Kernel> = AtomicPtr::new(null_mut());

pub fn kernel() -> &'static Kernel {
    unsafe { &*KERNEL.load(Relaxed) }
}

/// Process and thread ids come from one sequence of multiples of four.
pub fn new_id() -> u32 {
    kernel().next_id.fetch_add(4, Relaxed)
}

/// What the clock of the host was when this kernel started; the same in every process.
static BEGAN: AtomicU64 = AtomicU64::new(0);

/// 100 ns units since the start.
pub fn uptime() -> u64 {
    host_time() - BEGAN.load(Relaxed)
}
/// The same for a time of the host's monotonic clock, in ns.
pub fn uptime_at(ns: u64) -> u64 {
    (ns / 100).saturating_sub(BEGAN.load(Relaxed))
}
fn host_time() -> u64 {
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    t.tv_sec as u64 * 10_000_000 + t.tv_nsec as u64 / 100
}

pub struct Process {
    pub pid: u32,
    /// From whom it inherits, which its creator can choose.
    pub parent: u32,
    /// Whoever created it, until it connects to a console: then that one's host.
    pub owner: AtomicU32,
    pub id: OnceLock<ObjId>,
    /// The innermost job it is in, which it holds.
    pub job: Mutex<Option<ObjId>>,
    pub vm: Mutex<Vm>,
    /// ProcessBreakOnTermination: Windows cannot be without it.
    pub critical: AtomicBool,
    /// How many of its jobs are frozen. Changed with the tables locked.
    pub frozen: AtomicU32,
    /// It has asked for memory whose writes are watched, which few do.
    pub watches: AtomicBool,
    pub exe: Arc<Pe>,
    /// The file it was started from.
    pub file: Option<crate::nt::section::Key>,
    /// `\??\C:\...`
    pub path: String,
    pub peb: AtomicU64,
    pub image: AtomicU64,
    pub ntdll: AtomicU64,
    /// Where the ntdll for 32 bits is, if the program is one.
    pub narrow: AtomicU64,
    /// Where the bitmap of pages with code for the processor is, if the program is translated.
    pub native_code: AtomicU64,
    pub session: AtomicU32,
    /// PS_PROTECTION: type in bits 0-2, signer in bits 4-7.
    pub protection: u8,
    /// Where the security authority may read and write in it all the same: start and end.
    pub answers: Mutex<Vec<(u64, u64)>>,
    /// The port for its errors, which also gets to know of each of its threads that ends.
    pub errors: Mutex<Option<Arc<crate::nt::alpc::Port>>>,
    pub token: Mutex<Arc<crate::nt::token::Token>>,
    pub host: AtomicU32,
    /// Threads that have not ended.
    pub live: AtomicU32,
    /// The exit code, or RUNNING.
    pub exit: AtomicU64,
    /// The exit code for a process that is to end, or RUNNING.
    pub ending: AtomicU64,
    /// The same of its threads but the one that ends them and goes on: no others follow.
    pub closing: AtomicU64,
    pub started: u64,
    /// When it ended, and the time it had used in the kernel and outside.
    pub used: Mutex<[u64; 3]>,
    /// The clock of its processor time when the times of its threads were last listed, and its own.
    pub counted: Mutex<(u64, crate::nt::usage::Usage, crate::nt::usage::Resident)>,
    pub transfers: crate::nt::usage::Transfers,
    /// Has made calls to win32k.
    pub graphical: AtomicU32,
    pub policies: crate::nt::policy::Policies,
    /// How often it wants the clocks to move on, or 0.
    pub resolution: AtomicU32,
    /// Held while win32k gets to know the process.
    pub starting: Mutex<()>,
    /// Input and output that has not ended.
    pub io: Mutex<BTreeMap<usize, Arc<crate::nt::io::Request>>>,
    calls: Mutex<VecDeque<Call>>,
    bell: Bell,
    /// Threads of other processes that work in its memory.
    pub visits: crate::km::visit::Visits,
    /// What `me()` and the `thread()` of its host threads refer to. It is here so that it can be
    /// freed when they are gone without having ended in order.
    myself: AtomicPtr<Arc<Process>>,
    carried: Mutex<Vec<Carried>>,
}

/// An asynchronous procedure call in user mode.
#[derive(Clone, Copy)]
pub struct Apc {
    /// Routine and three arguments.
    pub call: [u64; 4],
    /// It does not wait for an alertable wait, but only until the thread is in user mode.
    pub special: bool,
    /// Instead of the second argument the routine gets an APC_CALLBACK_DATA with that and the
    /// registers that the thread goes on with.
    pub data: bool,
}
impl From<[u64; 4]> for Apc {
    fn from(call: [u64; 4]) -> Apc {
        Apc { call, special: false, data: false }
    }
}

#[derive(Default)]
pub struct Thread {
    pub tid: u32,
    pub pid: u32,
    pub id: OnceLock<ObjId>,
    pub teb: u64,
    pub entry: u64,
    pub host: AtomicU32,
    /// Rung whenever the thread should look again at what it waits for.
    pub bell: Doorbell,
    pub exit: AtomicU64,
    dying: AtomicU32,
    /// The code to end with when dying.
    pub exit_code: AtomicU32,
    pub suspended: AtomicU32,
    pub alerted: AtomicU32,
    /// An event it waits for was pulsed: its id and one.
    pub pulsed: AtomicU32,
    /// Base priority, relative to that of the process.
    pub priority: AtomicI32,
    pub name: Mutex<String>,
    pub started: u64,
    /// When it ended, and the time it had used in the kernel and outside.
    pub used: Mutex<[u64; 3]>,
    /// The time in the kernel and outside when they were last listed.
    pub counted: Mutex<Option<[u64; 2]>>,
    /// The special ones come first.
    pub apcs: Mutex<VecDeque<Apc>>,
    /// How many of them are special.
    pub special: AtomicU32,
    /// Calls for it from drivers, by their address, and how many there are.
    pub calls: Mutex<VecDeque<u64>>,
    pub called: AtomicU32,
    /// It takes no more of them.
    pub sealed: AtomicU32,
    /// Its end was told to the port for errors.
    pub told: AtomicBool,
    /// A wait has ended for a user APC, to be run on the way back to the guest.
    pub apc_due: AtomicBool,
    /// Registers of a thread that is stopped, and whether they were changed.
    pub context: Mutex<Option<(Vec<u8>, bool)>>,
    pub token: Mutex<Option<Arc<crate::nt::token::Token>>>,
    /// Has made calls to win32k.
    pub graphical: AtomicU32,
    /// The policy of its process about new code is not for it.
    pub makes_code: AtomicBool,
    /// Which scopes of the network compartment its questions are about: 0 its own, -1 all.
    pub scope: AtomicU32,
    /// Locks of drivers that it has.
    pub held: crate::km::Held,
    /// Whether it runs a library of the host's.
    pub outside: AtomicU32,
    /// Its stack is in use by a thread of another process.
    pub away: AtomicU32,
    /// ThreadBreakOnTermination: Windows cannot be without it.
    pub critical: AtomicBool,
}

static ME: AtomicPtr<Arc<Process>> = AtomicPtr::new(null_mut());
thread_local! {
    static THREAD: Cell<*const Arc<Thread>> = const { Cell::new(std::ptr::null()) };
}

/// Which guest thread a host thread carries.
#[derive(Clone, PartialEq)]
pub struct Carried(*const Arc<Thread>);
impl Default for Carried {
    fn default() -> Self {
        Carried(std::ptr::null())
    }
}
unsafe impl Send for Carried {}
unsafe impl Sync for Carried {}
/// The one that the calling host thread carries.
pub fn carried() -> Carried {
    Carried(THREAD.get())
}
/// Makes the calling host thread carry another one; the one before.
pub fn carry(t: Carried) -> Carried {
    Carried(THREAD.replace(t.0))
}

/// The guest process the caller runs in.
pub fn me() -> &'static Arc<Process> {
    let p = ME.load(Relaxed);
    assert!(!p.is_null(), "not in a guest process");
    unsafe { &*p }
}
pub fn in_guest() -> bool {
    !ME.load(Relaxed).is_null()
}
pub fn thread() -> &'static Arc<Thread> {
    let t = THREAD.get();
    assert!(!t.is_null(), "not a guest thread");
    unsafe { &*t }
}
pub fn any_thread() -> Option<&'static Arc<Thread>> {
    unsafe { THREAD.get().as_ref() }
}
pub fn tid() -> u32 {
    any_thread().map_or(0, |t| t.tid)
}
pub fn vm() -> Guard<'static, Vm> {
    me().vm.lock()
}

impl Thread {
    /// Whether it is to give up what it does and end.
    pub fn dying(&self) -> bool {
        self.dying.load(Acquire) == 1
    }
    /// Whether it is to end, or is doing that.
    pub fn terminating(&self) -> bool {
        self.dying.load(Acquire) != 0 || self.exit.load(Relaxed) != RUNNING
    }
    /// It ends now. What it has to do for that is not interrupted any more.
    pub fn ends(&self) {
        self.dying.store(2, Release);
    }
    pub fn has_apc(&self) -> bool {
        !self.apcs.lock().is_empty()
    }
    /// Whether an alertable wait has to end for a user APC. It then runs when the system call
    /// returns to the guest, whoever has waited in it.
    pub fn alerted_by_apc(&self) -> bool {
        let has = self.has_apc();
        if has {
            self.apc_due.store(true, Relaxed);
        }
        has
    }
    /// A wait in a system call.
    pub fn sleep(&self, count: u32, until: Option<Instant>) -> bool {
        let waits = until.is_some_and(|u| u > Instant::now());
        let rung = self.bell.sleep(count, until);
        if waits && !rung {
            // The time is up by the clocks that the guest reads, too.
            crate::boot::tick();
        }
        if self.suspended.load(Relaxed) != 0 {
            crate::nt::thread::show();
        }
        rung
    }
    /// Makes the thread notice a changed flag, wherever it is.
    pub fn poke(&self) {
        self.poke_in(self.host_process());
    }
    /// The same with the host's process known, for who has the tables locked.
    pub fn poke_in(&self, pid: u32) {
        self.bell.ring();
        // Either this finds the host's thread or that one, which has just begun, the flag.
        fence(SeqCst);
        let tid = self.host.load(Acquire);
        if tid != 0 && pid != 0 {
            unsafe { libc::syscall(libc::SYS_tgkill, pid, tid, SIG_POKE) };
        }
    }
    fn host_process(&self) -> u32 {
        let t = tables();
        t.processes.get(&self.pid).map_or(0, |p| p.host.load(Acquire))
    }
    /// Has the thread act for somebody else, as far as its process may, or for its process again.
    pub fn impersonate(&self, token: Option<Arc<crate::nt::token::Token>>) {
        /// IsImpersonating in the TEB, which libraries read instead of asking.
        const FLAG: u64 = 0x179C;
        let flag = u32::from(token.is_some());
        let other = if me().pid == self.pid { None } else { tables().processes.get(&self.pid).cloned() };
        let own = other.as_deref().unwrap_or(me()).token.lock().clone();
        *self.token.lock() = token.map(|t| t.lent(&own));
        if self.teb == 0 {
            return;
        }
        let at = self.teb + FLAG;
        if me().pid == self.pid {
            unsafe { crate::vm::write(at, flag) };
        } else if let Some(p) = other {
            p.later(move || unsafe { crate::vm::write(at, flag) });
        }
    }
    pub fn kill(&self, code: u32) {
        let _ = self.exit_code.compare_exchange(0, code, AcqRel, Relaxed);
        let _ = self.dying.compare_exchange(0, 1, AcqRel, Relaxed);
        self.poke();
    }
    /// Queues a user APC. A special one interrupts what the thread does in user mode, and as any
    /// other an alertable wait; a system call comes to its end before.
    pub fn queue(&self, apc: Apc) {
        let mut all = self.apcs.lock();
        if !apc.special {
            all.push_back(apc);
            drop(all);
            return self.bell.ring();
        }
        let n = self.special.fetch_add(1, AcqRel);
        all.insert(n as usize, apc);
        drop(all);
        if self.tid != tid() {
            self.poke();
        }
    }
    /// The next one to deliver. Of the special ones, which all are delivered before the thread
    /// goes on, that is the last: the one delivered after it interrupts it before it begins.
    pub fn next_apc(&self, special: bool) -> Option<Apc> {
        let mut all = self.apcs.lock();
        let n = self.special.load(Relaxed);
        if !special {
            return all.remove(n as usize);
        }
        self.special.store(n.checked_sub(1)?, Release);
        all.remove(n as usize - 1)
    }
    /// Whether the thread has something to do before it may run guest code again.
    pub fn flagged(&self) -> bool {
        self.must_stop() | (self.special.load(Relaxed) != 0)
    }
    /// Whether it may not run guest code for now, or not any more.
    pub fn must_stop(&self) -> bool {
        self.dying.load(Relaxed) | self.suspended.load(Relaxed) != 0
    }
}

/// A value another process fills in.
struct Reply<R> {
    value: Mutex<Option<R>>,
    bell: Bell,
}

/// Runs a function on the first process's main thread and waits for the result.
pub fn in_first<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
    let k = kernel();
    match ask(&k.calls, &k.bell, f, || true) {
        Some(Ok(r)) => r,
        r => panic!("the first process fails: {:#x}", r.map_or(0, |r| r.err().unwrap_or(0))),
    }
}

fn ask<R: Send + 'static>(
    calls: &Mutex<VecDeque<Call>>,
    bell: &Bell,
    f: impl FnOnce() -> R + Send + 'static,
    alive: impl Fn() -> bool,
) -> Option<Result<R>> {
    let reply = Arc::new(Reply { value: Mutex::new(None), bell: Bell::default() });
    let to = reply.clone();
    calls.lock().push_back(Box::new(move || {
        let r = guarded(f);
        *to.value.lock() = Some(r);
        to.bell.ring();
    }));
    bell.ring();
    loop {
        let n = reply.bell.count();
        if let Some(r) = reply.value.lock().take() {
            return Some(r);
        }
        if !alive() {
            return None;
        }
        reply.bell.sleep(n, Some(Instant::now() + std::time::Duration::from_millis(500)));
    }
}

fn serve(calls: &Mutex<VecDeque<Call>>, bell: &Bell) -> ! {
    loop {
        let n = bell.count();
        // The lock must not be held while the call runs.
        let next = calls.lock().pop_front();
        match next {
            Some(f) => _ = guarded(f),
            None => drop(bell.sleep(n, None)),
        }
    }
}

impl Process {
    pub fn is_me(&self) -> bool {
        in_guest() && me().pid == self.pid
    }
    /// Copies from places here to places in its memory, one after the other; how many bytes.
    pub fn write(&self, from: &[libc::iovec], to: &[libc::iovec]) -> usize {
        let pid = self.host.load(Acquire) as i32;
        let size = |v: &[libc::iovec]| v.iter().map(|p| p.iov_len).sum::<usize>();
        let n = unsafe { libc::process_vm_writev(pid, from.as_ptr(), from.len() as _, to.as_ptr(), to.len() as _, 0) };
        let (n, all) = (n.max(0) as usize, size(from).min(size(to)));
        if n == all { n } else { n + self.write_watched(pid, from, to, n, all) }
    }
    /// Whether writes to an address of this process, the calling one, are watched. The host refuses
    /// to write there by itself.
    pub fn is_watched(&self, addr: u64) -> bool {
        self.watches.load(Acquire) && self.vm.lock().is_watched(addr)
    }
    /// The bytes from `done` to `all`, where the host may refuse to write because writes are
    /// watched. It does write if a debugger asks, which is what this file is for.
    fn write_watched(&self, pid: i32, from: &[libc::iovec], to: &[libc::iovec], done: usize, all: usize) -> usize {
        use std::os::unix::fs::FileExt;
        let Ok(mem) = std::fs::File::options().write(true).open(format!("/proc/{pid}/mem")) else { return 0 };
        let place = |v: &[libc::iovec], mut n: usize| {
            v.iter().find_map(|p| {
                let here = (n < p.iov_len).then(|| (p.iov_base as u64 + n as u64, p.iov_len - n));
                n = n.saturating_sub(p.iov_len);
                here
            })
        };
        let mut at = done;
        while at < all
            && let (Some((f, left)), Some((t, room))) = (place(from, at), place(to, at))
        {
            let n = left.min(room).min((PAGE - t % PAGE) as usize);
            // Under the lock, so that nobody asks between the mark and the data.
            let mut vm = self.vm.lock();
            if !vm.mark(t) || mem.write_all_at(unsafe { std::slice::from_raw_parts(f as *const u8, n) }, t).is_err() {
                break;
            }
            at += n;
        }
        at - done
    }
    pub fn alive(&self) -> bool {
        self.exit.load(Acquire) == RUNNING
    }
    /// Frees what a host thread of this process carried. Nothing if that was done already.
    pub fn forget(&self, t: &Carried) {
        let mut all = self.carried.lock();
        let Some(i) = all.iter().position(|c| c == t) else { return };
        let t = all.swap_remove(i);
        drop(all);
        drop(unsafe { Box::from_raw(t.0.cast_mut()) });
    }
    /// The same for all its host threads, which are gone, and for the process itself. What works
    /// in another process still is left to that one.
    fn forget_all(&self) {
        let away = |t: &Carried| unsafe { &*t.0 }.away.load(SeqCst) != 0;
        let all: Vec<_> = self.carried.lock().extract_if(.., |t| !away(t)).collect();
        for t in all {
            drop(unsafe { Box::from_raw(t.0.cast_mut()) });
        }
        let myself = self.myself.swap(null_mut(), AcqRel);
        if !myself.is_null() {
            drop(unsafe { Box::from_raw(myself) });
        }
    }
    /// Runs a function inside this process, which `me()` then is.
    pub fn run<R: Send + 'static>(&self, f: impl FnOnce() -> R + Send + 'static) -> Result<R> {
        if self.is_me() {
            return Ok(f());
        }
        ask(&self.calls, &self.bell, f, || self.alive()).ok_or(PROCESS_IS_TERMINATING)?
    }
    /// The same without waiting for it.
    pub fn later(&self, f: impl FnOnce() + Send + 'static) {
        self.calls.lock().push_back(Box::new(f));
        self.bell.ring();
    }
    pub fn threads(&self) -> Vec<Arc<Thread>> {
        tables().threads.values().filter(|t| t.pid == self.pid).cloned().collect()
    }
}

/// What a new guest process is made of.
pub struct Plan {
    pub host: crate::fs::Host,
    pub path: String,
    pub exe: Arc<Pe>,
    pub file: Option<crate::nt::section::Key>,
    pub parent: Option<Arc<Process>>,
    pub inherit: bool,
    /// Has only threads of the kernel.
    pub system: bool,
    pub suspended: bool,
    pub session: u32,
    pub protection: u8,
    pub token: Arc<crate::nt::token::Token>,
    pub policies: crate::nt::policy::Policies,
    /// Builds the process parameters in the new process.
    pub params: Box<dyn FnOnce() -> Result<u64> + Send>,
}

/// Makes a process with its first thread, which waits to be resumed if so planned. The caller gets
/// a reference to the object of each, as both may be gone before it has made a handle.
pub fn spawn(mut plan: Plan) -> Result<(Arc<Process>, Arc<Thread>)> {
    let p = Arc::new(Process {
        pid: if plan.system { 4 } else { new_id() },
        parent: plan.parent.as_ref().map_or(0, |p| p.pid),
        owner: plan.parent.as_ref().map_or(0, |_| me().pid).into(),
        id: OnceLock::new(),
        job: Mutex::default(),
        vm: Mutex::default(),
        critical: AtomicBool::new(plan.system),
        frozen: AtomicU32::new(0),
        watches: AtomicBool::new(false),
        exe: plan.exe.clone(),
        file: plan.file,
        path: plan.path.clone(),
        peb: AtomicU64::new(0),
        image: AtomicU64::new(0),
        ntdll: AtomicU64::new(0),
        narrow: AtomicU64::new(0),
        native_code: AtomicU64::new(0),
        session: AtomicU32::new(plan.session),
        protection: plan.protection,
        answers: Mutex::default(),
        errors: Mutex::default(),
        token: Mutex::new(plan.token.clone()),
        host: AtomicU32::new(0),
        // The first, which is still to be made.
        live: AtomicU32::new(1),
        exit: AtomicU64::new(RUNNING),
        ending: AtomicU64::new(RUNNING),
        closing: AtomicU64::new(RUNNING),
        graphical: AtomicU32::new(0),
        policies: std::mem::take(&mut plan.policies),
        resolution: AtomicU32::new(0),
        starting: Mutex::default(),
        started: crate::fs::nt_time(std::time::SystemTime::now()),
        used: Mutex::default(),
        counted: Mutex::default(),
        transfers: Default::default(),
        io: Mutex::default(),
        calls: Mutex::default(),
        bell: Bell::default(),
        visits: Default::default(),
        myself: Default::default(),
        carried: Mutex::default(),
    });
    {
        // This reference is the running process's own; the first process drops it.
        let mut t = tables();
        let id = t.add(Object::Process(p.clone()), None);
        let level = plan.token.state.lock().integrity();
        *t.security(id) = Some(crate::nt::security::of_subject("Process", 0, &plan.token, level));
        t.hold(id);
        let _ = p.id.set(id);
        t.processes.insert(p.pid, p.clone());
    }
    if plan.inherit && let Some(from) = &plan.parent {
        crate::ob::inherit(from.pid, p.pid);
    }
    let ready = Arc::new(Reply { value: Mutex::new(None), bell: Bell::default() });
    let (child, tell) = (p.clone(), ready.clone());
    let begin = move || -> Result<()> {
        let done = move |r| {
            *tell.value.lock() = Some(r);
            tell.bell.ring();
        };
        let host = fork(move || {
            let child = Box::into_raw(Box::new(child));
            ME.store(child, Release);
            me().myself.store(child, Release);
            me().host.store(unsafe { libc::getpid() } as u32, Release);
            let (suspended, system) = (plan.suspended, plan.system);
            match crate::boot::populate(plan) {
                Ok((start, entry)) => {
                    crate::trap::init();
                    let t = register(start, entry, suspended);
                    tables().hold(*t.id.get().unwrap());
                    done(Ok(t.clone()));
                    host_thread(1 << 20, || { serve(&me().calls, &me().bell); });
                    if system {
                        crate::nt::thread::run_kernel(t, start.teb, crate::km::work::main)
                    } else {
                        guest_thread(t, start)
                    }
                    unreachable!("the first thread stays")
                }
                Err(e) => {
                    done(Err(e));
                    unsafe { libc::_exit(1) }
                }
            }
        })?;
        note!("host process {host}");
        Ok(())
    };
    let made = || {
        // Other threads of the first process are not the one that may fork either.
        let here = !in_guest() && unsafe { libc::gettid() == libc::getpid() };
        if here { begin()? } else { in_first(begin)? }
        loop {
            let n = ready.bell.count();
            if let Some(r) = ready.value.lock().take() {
                return r;
            }
            if !p.alive() {
                return Err(UNSUCCESSFUL);
            }
            ready.bell.sleep(n, Some(Instant::now() + std::time::Duration::from_millis(100)));
        }
    };
    match made() {
        Ok(t) => Ok((p, t)),
        Err(e) => {
            tables().unref(*p.id.get().unwrap());
            Err(e)
        }
    }
}

/// Registers a further thread of this process, unless the last one is ending.
pub fn new_thread(start: arch::Start, entry: u64, suspended: bool) -> Result<Arc<Thread>> {
    match me().live.try_update(AcqRel, Relaxed, |n| (n != 0).then_some(n + 1)) {
        Ok(_) => Ok(register(start, entry, suspended)),
        Err(_) => Err(PROCESS_IS_TERMINATING),
    }
}

/// Registers a thread of this process. Its host thread has yet to call `guest_thread`.
fn register(start: arch::Start, entry: u64, suspended: bool) -> Arc<Thread> {
    let teb = start.teb;
    let tid = unsafe { crate::vm::read::<u64>(teb + 0x48) } as u32;
    let t = Arc::new(Thread {
        tid,
        pid: me().pid,
        teb,
        entry,
        exit: AtomicU64::new(RUNNING),
        suspended: AtomicU32::new(suspended.into()),
        started: crate::fs::nt_time(std::time::SystemTime::now()),
        ..Default::default()
    });
    let token = me().token.lock().clone();
    let level = token.state.lock().integrity();
    let descriptor = crate::nt::security::of_subject("Thread", 0, &token, level);
    let mut g = tables();
    t.suspended.fetch_add(me().frozen.load(Acquire) * crate::nt::thread::FROZEN, AcqRel);
    let id = g.add(Object::Thread(t.clone()), None);
    *g.security(id) = Some(descriptor);
    let _ = t.id.set(id);
    g.threads.insert(tid, t.clone());
    drop(g);
    // Who ends the process has told only the threads that were there.
    match me().ending.load(Acquire) {
        RUNNING => {}
        code => t.kill(code as u32),
    }
    t
}

/// Starts a host thread that nobody waits for. Not one of the standard library: that keeps a
/// list of its threads, whose root each process has a copy of while the list itself would be on
/// the shared heap.
pub fn host_thread(stack: usize, f: impl FnOnce() + Send + 'static) -> bool {
    type Main = Box<dyn FnOnce() + Send>;
    extern "C" fn main(p: *mut libc::c_void) -> *mut libc::c_void {
        crate::gpu::owned::ours();
        unsafe { Box::from_raw(p.cast::<Main>())() };
        // If it has carried a thread.
        crate::trap::leave();
        let t = carry(Carried::default());
        if t != Carried::default() {
            me().forget(&t);
        }
        null_mut()
    }
    let p = Box::into_raw(Box::new(Box::new(f) as Main));
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        libc::pthread_attr_init(&mut attr);
        libc::pthread_attr_setstacksize(&mut attr, stack);
        libc::pthread_attr_setdetachstate(&mut attr, libc::PTHREAD_CREATE_DETACHED);
        let mut t = std::mem::zeroed();
        let made = libc::pthread_create(&mut t, &attr, main, p.cast()) == 0;
        libc::pthread_attr_destroy(&mut attr);
        if !made {
            drop(Box::from_raw(p));
        }
        made
    }
}

/// Makes the calling host thread the one that carries `t`.
pub fn become_thread(t: Arc<Thread>) {
    t.host.store(crate::lock::host_tid(), Release);
    // See `Thread::poke`.
    fence(SeqCst);
    let t = Carried(Box::into_raw(Box::new(t)));
    me().carried.lock().push(t.clone());
    carry(t);
}

/// Turns the calling host thread into a guest thread, until that ends.
pub fn guest_thread(t: Arc<Thread>, start: arch::Start) {
    crate::stack::run(move || begin(t, start))
}
fn begin(t: Arc<Thread>, start: arch::Start) -> ! {
    crate::trap::take_stack();
    become_thread(t);
    let t = thread();
    // Drivers hear of its end, even if it ends before the guest sees it.
    arch::set_teb(start.teb);
    crate::km::adopt();
    while t.suspended.load(Acquire) != 0 && !t.dying() {
        let n = t.bell.count();
        crate::nt::thread::show_first(&start);
        if t.suspended.load(Acquire) != 0 {
            t.bell.sleep(n, None);
        }
    }
    if t.dying() {
        crate::nt::thread::exit(t.exit_code.load(Acquire));
    }
    crate::nt::thread::take_first(&start);
    // Drivers may have been loaded meanwhile.
    crate::km::adopt();
    crate::nt::section::before_running();
    crate::trap::enter(start)
}

/// Forks with shared descriptors. Only for the main thread of the first process: nothing
/// there can hold a lock of the C library at this moment.
fn fork(child: impl FnOnce() -> std::convert::Infallible) -> Result<u32> {
    let parent = unsafe { libc::getpid() };
    match unsafe { libc::fork_with(libc::CLONE_FILES) } {
        0 => {
            forget_tid();
            crate::gpu::owned::ours();
            crate::lock::will_fence_threads();
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                // Let sibling guest processes copy directly between each other's memory under Yama.
                libc::prctl(libc::PR_SET_PTRACER, parent as libc::c_ulong);
                // The first process answers this for the whole system, and the others go with it.
                libc::signal(libc::SIGTERM, libc::SIG_IGN);
                if libc::getppid() != parent {
                    libc::_exit(1);
                }
            }
            match child() {}
        }
        n if n > 0 => {
            // What it has captured is on the shared heap and now the child's.
            std::mem::forget(child);
            Ok(n as u32)
        }
        _ => Err(host_error()),
    }
}

/// Whether a process was ended by somebody else: our own do not kill each other, except in `leave`.
fn killed(wait_status: i32) -> bool {
    libc::WIFSIGNALED(wait_status) && libc::WTERMSIG(wait_status) == libc::SIGKILL
}

/// Frees what a process that is gone from the host had. The result is the exit code of the system if that
/// cannot go on.
fn bury(host: u32, wait_status: i32, used: &libc::rusage) -> Option<i32> {
    crate::stack::reclaim(host);
    crate::nt::section::process_gone(host);
    let mut t = tables();
    let Some(p) = t.processes.values().find(|p| p.host.load(Acquire) == host).cloned() else { return None };
    if killed(wait_status) {
        say!(
            "wkernel: process {:x} {} got SIGKILL, and not from wkernel: the host may be out of memory, or let an app have only so many processes, as Android does",
            p.pid, p.path
        );
    } else if libc::WIFSIGNALED(wait_status) {
        gap!("process {} {} died of host signal {}", p.pid, p.path, libc::WTERMSIG(wait_status));
    }
    let host_code = if libc::WIFEXITED(wait_status) { libc::WEXITSTATUS(wait_status) } else { 255 };
    let code = match p.ending.load(Acquire) {
        RUNNING => host_code as u32,
        c => c as u32,
    };
    crate::clock::tell(|| {
        let s = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
        format!(
            "process {:x} ends with {code:#x}: {:.2} s user, {:.2} s system, {} page faults",
            p.pid, s(used.ru_utime), s(used.ru_stime), used.ru_minflt + used.ru_majflt
        )
    });
    // Usually that is the last one, if any: a process that ends in order has closed its handles.
    let gone: Vec<_> = t.threads.values().filter(|t| t.pid == p.pid).cloned().collect();
    let gone: Vec<_> = gone.into_iter().map(|th| (t.body(*th.id.get().unwrap()), th)).collect();
    let id = *p.id.get().unwrap();
    t.behalf = Some(id);
    for (_, th) in &gone {
        crate::km::thread_lost(th);
        crate::nt::alpc::thread_ends(&mut t, &p, th);
        end_thread(&mut t, th, code);
    }
    // The host may give the number to another process.
    p.host.store(0, Release);
    crate::nt::io::process_gone(&mut t, &p);
    crate::nt::condrv::exited(&mut t, p.pid);
    t.close_all(p.pid);
    *p.used.lock() = crate::nt::usage::at_end(used);
    crate::nt::job::left(&mut t, &p, code);
    crate::nt::wnf::forget(&mut t, p.pid);
    // Without the service nobody would hear of any echo.
    let all = kernel().news.forget(p.pid);
    crate::nt::echo::forget((!all).then_some(p.pid));
    if let Some(e) = crate::nt::etw::forget(p.pid) {
        t.unref(e);
    }
    t.behalf = None;
    p.exit.store(code.into(), SeqCst);
    // A thread that had its stack elsewhere may have got it back in the meantime.
    crate::stack::reclaim(host);
    // What it had mapped may be written to now.
    p.vm.lock().end();
    p.visits.free();
    for (body, th) in gone.iter().filter(|g| g.1.away.load(SeqCst) == 0) {
        th.held.release(th.tid, *body);
    }
    p.forget_all();
    t.processes.remove(&p.pid);
    kernel().transferred.add(p.transfers.now());
    if p.resolution.load(Acquire) != 0 {
        kernel().ticker.settle(&t);
    }
    t.changed(id);
    t.unref(id);
    drop(t);
    crate::nt::apphive::settle();
    let critical = p.critical.load(Acquire) || gone.iter().any(|g| g.1.critical.load(Acquire));
    if !critical || kernel().halting.load(Acquire) {
        return None;
    }
    say!("wkernel: Windows cannot go on without process {:x} {}, which ended with {code:#x}", p.pid, p.path);
    Some(if killed(wait_status) { KILLED } else { DIED })
}

/// A thread ends by itself, and Windows may not be able to go on without it.
pub fn missed(th: &Thread, code: u32) {
    if th.critical.load(Acquire) && !kernel().halting.load(Acquire) {
        let (tid, pid) = (th.tid, th.pid);
        kernel().later(move || {
            say!("wkernel: Windows cannot go on without thread {tid:x} of process {pid:x}, which ended with {code:#x}");
            leave(DIED)
        });
    }
}
pub fn end_thread(t: &mut Tables, th: &Thread, code: u32) {
    if t.threads.remove(&th.tid).is_none() {
        return;
    }
    crate::nt::io::thread_gone(t, th);
    crate::nt::keywatch::thread_gone(t, th.tid);
    th.exit.store(code.into(), Release);
    t.abandon(th.tid);
    let id = *th.id.get().unwrap();
    t.changed(id);
    t.unref(id);
}

impl Kernel {
    /// Has the first process do something, without waiting for it.
    pub fn later(&self, f: impl FnOnce() + Send + 'static) {
        self.calls.lock().push_back(Box::new(f));
        self.bell.ring();
    }
}

/// The exit code that asks who started the system to start it again: EX_TEMPFAIL of sysexits.h.
const AGAIN: i32 = 75;
/// And when the host has killed a process that Windows cannot be without.
const KILLED: i32 = 79;
/// And when such a process, or a thread, has ended by itself: where Windows stops with CRITICAL_PROCESS_DIED.
const DIED: i32 = 80;

/// Whether the host wants the system to end, which is then not to come again. Of the first process.
static UNWANTED: AtomicBool = AtomicBool::new(false);

/// Ends the system, which wants to be started again or not.
pub fn halt(again: bool) {
    kernel().halting.store(true, Release);
    kernel().later(move || leave(if again && !UNWANTED.load(SeqCst) { AGAIN } else { 0 }));
}

/// The exit code of the system when the process it followed has ended with `code`: the low byte, but
/// never one that says something else.
fn told(code: u32) -> i32 {
    match code & 0xFF {
        0 if code != 0 => 255,
        low if code > 0xFF && [AGAIN, KILLED, DIED].contains(&(low as i32)) => 255,
        low => low as i32,
    }
}

/// Whether the first process is about to end.
static LEAVING: AtomicBool = AtomicBool::new(false);

/// Ends the first process, and all others before it: they have its descriptors, and the directory of
/// the changes and the sockets are free for the next start only when the last one is gone.
fn leave(code: i32) -> ! {
    if LEAVING.swap(true, SeqCst) {
        loop {
            std::thread::park();
        }
    }
    // Even if somebody has died with the lock.
    unsafe { libc::alarm(20) };
    let hosts: Vec<u32> = tables().processes.values().map(|p| p.host.load(Acquire)).filter(|h| *h != 0).collect();
    for h in hosts {
        unsafe { libc::kill(h as i32, libc::SIGKILL) };
    }
    let began = Instant::now();
    // Any that is not there yet dies with this one.
    while began.elapsed().as_secs() < 5 && unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) } >= 0 {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    crate::vnc::end();
    unsafe { libc::_exit(code) }
}

/// Where a request of the host to end is told.
static ENDING: AtomicI32 = AtomicI32::new(-1);

/// How many seconds the system has to end by itself when the host wants that.
static PATIENCE: AtomicU32 = AtomicU32::new(0);
pub fn set_patience(seconds: u32) {
    PATIENCE.store(seconds, Relaxed)
}

/// Asks Windows to shut down and waits for that, but not for longer than so many seconds, and not
/// once the host wants it again, of which `more` is the pipe. Within a second that is the same wish:
/// who signals a process and then its group tells us twice.
fn shut_down(seconds: u32, more: i32) {
    if seconds == 0 {
        return;
    }
    say!("wkernel: the host wants the system to end, which has {seconds} s for it");
    let began = Instant::now();
    let asked: Arc<OnceLock<Result<Arc<Process>>>> = Arc::default();
    let to = asked.clone();
    // Not from here, as even that may take too long.
    host_thread(1 << 20, move || _ = to.set(crate::boot::shut_down()));
    let mut p = libc::pollfd { fd: more, events: libc::POLLIN, revents: 0 };
    while began.elapsed().as_secs() < seconds.into() {
        if unsafe { libc::poll(&mut p, 1, 50) } > 0 {
            unsafe { libc::read(more, (&raw mut p.revents).cast(), 1) };
            if began.elapsed().as_secs() > 0 {
                return;
            }
        }
        let code = match asked.get() {
            None => RUNNING,
            Some(Ok(p)) => p.exit.load(Acquire),
            Some(Err(e)) => (*e).into(),
        };
        if code != RUNNING && code != 0 {
            say!("wkernel: it does not shut down: {code:#x}");
            return;
        }
    }
}

/// The host wants the system to end (SIGTERM to the first process). If there is time for it,
/// Windows is asked to shut down, which ends the host process too. Otherwise, or with a second
/// signal, what it has changed in the registry is kept, as after a power failure that came when all
/// was written.
fn end_when_asked() {
    extern "C" fn asked(_: i32) {
        unsafe { libc::write(ENDING.load(Relaxed), b"!".as_ptr().cast(), 1) };
    }
    let mut ends = [0; 2];
    if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return;
    }
    ENDING.store(ends[1], Relaxed);
    host_thread(1 << 20, move || {
        unsafe { libc::signal(libc::SIGTERM, asked as *const () as usize) };
        let mut b = 0u8;
        while unsafe { libc::read(ends[0], (&raw mut b).cast(), 1) } != 1 {}
        UNWANTED.store(true, SeqCst);
        shut_down(PATIENCE.load(Relaxed), ends[0]);
        say!("wkernel: the host ends the system");
        // Even if somebody has died with a lock that the rest needs.
        unsafe { libc::alarm(20) };
        crate::clock::sums();
        crate::nt::registry::keep_all();
        crate::fs::end();
        leave(0)
    });
}

/// Sets up the first process and runs `main` in it; its result is the process to follow.
/// Ends the host process with that process's exit code.
pub fn run(main: impl FnOnce() -> Result<Arc<Process>>) -> Result<std::convert::Infallible> {
    let k = Kernel {
        ob: Mutex::default(),
        registry: Shared::new(None),
        app_hives: Mutex::default(),
        hives_leaving: Mutex::default(),
        hives_wait: AtomicBool::new(false),
        hive_left: Arc::default(),
        key_watches: Mutex::default(),
        providers: Mutex::default(),
        trace: Mutex::default(),
        trace_due: AtomicU64::new(u64::MAX),
        variables: Mutex::default(),
        wnf: Mutex::default(),
        uuids: Mutex::default(),
        packages: Mutex::default(),
        logons: Mutex::default(),
        authority: AtomicU32::new(0),
        names: Mutex::default(),
        descriptors: Default::default(),
        images: Mutex::default(),
        shares: Default::default(),
        file_locks: Default::default(),
        transferred: Default::default(),
        exceptions: Default::default(),
        next_image: AtomicU64::new(0x3E_0000_0000),
        next_narrow: AtomicU64::new(0x7000_0000),
        next_timer: AtomicU64::new(u64::MAX),
        ticker: Default::default(),
        clocks: Mutex::new(0),
        next_id: AtomicU32::new(0x104),
        next_message: AtomicU32::new(4),
        next_session: AtomicU32::new(0),
        ports: Mutex::default(),
        pipes: Mutex::default(),
        watchers: Default::default(),
        consoles: Mutex::default(),
        net: Default::default(),
        filters: Default::default(),
        network: Default::default(),
        interfaces: Default::default(),
        news: Default::default(),
        echoes: Default::default(),
        input: Default::default(),
        km: Default::default(),
        atoms: Default::default(),
        calls: Mutex::default(),
        bell: Bell::default(),
        shared: OnceLock::new(),
        tables: Default::default(),
        screen: AtomicI32::new(-1),
        screen_size: crate::screen::Size::given(),
        gpu: Default::default(),
        gpu_shares: Default::default(),
        gpu_time: Default::default(),
        halting: Default::default(),
    };
    BEGAN.store(host_time(), Relaxed);
    KERNEL.store(Box::into_raw(Box::new(k)), Release);
    crate::stack::prepare();
    crate::boot::prepare()?;
    host_thread(1 << 20, || kernel().ticker.run());
    if crate::screen::is_own() {
        host_thread(1 << 20, || crate::km::display::follow());
    }
    // Work for this thread may come from the processes it makes.
    let followed = main()?;
    end_when_asked();
    host_thread(1 << 20, crate::fs::settle_copies);
    host_thread(1 << 20, crate::fs::look_ahead);
    host_thread(1 << 20, move || {
        let mut lost = false;
        loop {
            let mut status = 0;
            let mut used: libc::rusage = unsafe { std::mem::zeroed() };
            let host = unsafe { libc::wait4(-1, &mut status, 0, &mut used) };
            if LEAVING.load(SeqCst) {
                return;
            }
            if host <= 0 {
                std::thread::sleep(std::time::Duration::from_millis(1));
                continue;
            }
            lost |= killed(status);
            crate::gpu::owned::buried(host as u32);
            match guarded(|| bury(host as u32, status, &used)) {
                Ok(None) => {}
                Ok(Some(code)) => leave(code),
                Err(s) => say!("wkernel: cannot clean up after host process {host}: {s:#x}"),
            }
            if !followed.alive() {
                // Everything else goes with this process.
                let code = told(followed.exit.load(Acquire) as u32);
                leave(if lost && code != 0 { KILLED } else { code });
            }
        }
    });
    serve(&kernel().calls, &kernel().bell)
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_the_system_asks_for_another_start() {
        assert_eq!([0, 1, 75, 255, 256, 0xC000_0005, 0xC000_004B, 0xC000_004F, 0xC000_0050].map(super::told), [0, 1, 75, 255, 255, 5, 255, 255, 255]);
    }
}

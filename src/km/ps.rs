//! Processes and threads as drivers see them: by pointers to memory whose contents only we
//! know.
use super::{Out as _, exports, image, ke, state};
use crate::{
    arch, boot,
    kernel::{self, Process, Thread, kernel, me, thread},
    nt::{hybrid, job::restricting, narrow},
    ob::{ObjId, Object, Tables, tables},
    status::*,
    vm,
};
use std::{
    cell::Cell,
    sync::{Arc, atomic::Ordering::*},
};

/// Fields of the memory that stands for a thread, a process or a job.
mod field {
    /// The driver's own data.
    pub const WIN32: u64 = 0;
    /// The process of a thread; the window station of a process.
    pub const PROCESS: u64 = 8;
    pub const ID: u64 = 0x10;
    pub const PID: u64 = 0x18;
    pub const TEB: u64 = 0x20;
    pub const SESSION: u64 = 0x28;
    /// Where functions of the Windows kernel find a thread's process.
    pub use crate::arch::THREAD_PROCESS as APC_PROCESS;
    pub const DXG: u64 = 0x30;
    /// The 32-bit PEB of a process, or 0.
    pub const NARROW: u64 = 0x38;
    /// Where win32k looks for a process's PEB itself.
    pub use crate::arch::PROCESS_PEB as PEB;
    /// The previous mode of a thread, where drivers look for it themselves too.
    pub use crate::arch::THREAD_MODE as MODE;
    /// Slots of a thread for data of drivers, counted from 1, at the end of its memory.
    pub const TLS: u64 = 0x7F8;
    pub const SLOTS: u64 = 0x80;
}

fn get(p: u64, at: u64) -> u64 {
    if p == 0 { 0 } else { unsafe { vm::read(p + at) } }
}
fn set(p: u64, at: u64, v: u64) {
    unsafe { vm::write(p + at, v) }
}

/// Fills in the memory that stands for a new object.
pub fn fill(o: &Object, body: u64) {
    match o {
        Object::Thread(t) => {
            set(body, field::ID, t.tid.into());
            set(body, field::PID, t.pid.into());
            set(body, field::TEB, t.teb);
            unsafe { vm::write(body + field::MODE, first_mode(t)) };
            // The list of calls for it, which that kernel's functions look at, is always empty.
            let list = body + field::APC_PROCESS - 0x20;
            set(body, list - body, list);
            set(body, list - body + 8, list);
        }
        Object::Process(p) => {
            set(body, field::PID, p.pid.into());
            set(body, field::SESSION, p.session.load(Relaxed).into());
        }
        // FILE_OBJECT: type and size, and the device.
        Object::Input(e) => {
            set(body, 0, 0x00D8_0005);
            set(body, 8, e.object());
        }
        // The same, with a device of which only is known that it is a disk.
        Object::File(_) => {
            const DEVICE: u64 = 0x800;
            const DISK: u64 = 7;
            set(body, 0, 0x00D8_0005);
            set(body, 8, body + DEVICE);
            set(body + DEVICE, 0x48, DISK);
        }
        _ => {}
    }
}

thread_local! {
    static CURRENT: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
    /// What NtCallbackReturn was given: address, length, status.
    static RESULT: Cell<(u64, u32, Status)> = const { Cell::new((0, 0, 0)) };
}

#[derive(Default)]
pub struct Current((u64, u64), (u64, u32, Status));
impl Current {
    /// The thread and its process, 0 if nobody has asked for them.
    pub fn whom(&self) -> (u64, u64) {
        self.0
    }
}
/// Replaces what a thread remembers here.
pub fn carry(c: Current) -> Current {
    Current(CURRENT.replace(c.0), RESULT.replace(c.1))
}

/// The calling thread and its process.
fn current() -> (u64, u64) {
    let c = CURRENT.get();
    if c.0 != 0 {
        return c;
    }
    let mut t = tables();
    let process = t.body(*me().id.get().unwrap());
    let this = t.body(*thread().id.get().unwrap());
    set(this, field::PROCESS, process);
    set(this, field::APC_PROCESS, process);
    set(process, field::PEB, me().peb.load(Relaxed));
    set(process, field::NARROW, narrow::peb(me()));
    CURRENT.set((this, process));
    (this, process)
}
pub fn current_thread() -> u64 {
    current().0
}

/// Values of the previous mode: for whom the thread works.
pub const KERNEL: u8 = 0;
const USER: u8 = 1;

/// Threads of the guest enter the kernel for the guest, those of drivers never leave it.
fn first_mode(t: &Thread) -> u8 {
    if t.entry != 0 { USER } else { KERNEL }
}
/// The previous mode of the calling thread.
pub fn mode() -> u8 {
    match CURRENT.get().0 {
        // No driver has seen the thread, so none has changed it.
        0 => kernel::any_thread().map_or(USER, |t| first_mode(t)),
        this => unsafe { vm::read(this + field::MODE) },
    }
}
/// The thread is back where it started.
pub fn reset_mode() {
    if let (this @ 1.., Some(t)) = (CURRENT.get().0, kernel::any_thread()) {
        unsafe { vm::write(this + field::MODE, first_mode(t)) };
    }
}
/// Another previous mode, until this is dropped.
pub struct Mode(u8);
impl Mode {
    pub fn set(new: u8) -> Self {
        let at = current_thread() + field::MODE;
        let old = unsafe { vm::read(at) };
        unsafe { vm::write(at, new) };
        Mode(old)
    }
}
impl Drop for Mode {
    fn drop(&mut self) {
        // By name, as a visit may have brought the thread to another host thread.
        unsafe { vm::write(current_thread() + field::MODE, self.0) };
    }
}
pub fn own_process() -> u64 {
    current().1
}
pub fn pid(process: u64) -> u64 {
    get(process, field::PID)
}
pub fn system_process() -> u64 {
    match state().work.system.get() {
        Some(p) => tables().body(*p.id.get().unwrap()),
        None => 0,
    }
}
fn current_process() -> u64 {
    match ke::attached() {
        0 => own_process(),
        p => p,
    }
}

/// Tells code that a thread runs which one it is, where it looks for that itself.
pub fn adopt() {
    if super::loaded() {
        arch::set_current_thread(thread().teb, current_thread());
    }
}

pub fn process(p: u64) -> Option<Arc<Process>> {
    let mut t = tables();
    match t.by_body(p).map(|i| t.object(i).clone()) {
        Some(Object::Process(p)) => Some(p),
        _ => None,
    }
}
pub fn thread_of(p: u64) -> Option<Arc<Thread>> {
    let mut t = tables();
    match t.by_body(p).map(|i| t.object(i).clone()) {
        Some(Object::Thread(p)) => Some(p),
        _ => None,
    }
}

pub fn on_stack(p: u64) -> bool {
    if super::visit::here() {
        return false;
    }
    let (top, limit): (u64, u64) = unsafe { (vm::read(thread().teb + 8), vm::read(thread().teb + 0x10)) };
    (limit..top).contains(&p)
}

/// What the kernel tells win32k of. A process, and when it starts these two bits.
const PROCESS: u32 = 0;
const STARTS: u64 = 1;
/// The file of its program has the signing level of Windows. Among these win32k then looks for a section
/// `.imrsiv`, whose programs may have windows above all others, as the shell does.
const WINDOWS: u64 = 2;
/// A thread, and 0 when it starts, else 1.
const THREAD: u32 = 1;
/// A job, and what of it: that what it restricts about windows is set to the number that follows, that
/// a process is in it, or that it is gone.
pub const JOB: u32 = 6;
pub const RESTRICTS: u64 = 0;
pub const JOINED: u64 = 1;
pub const DELETED: u64 = 2;
/// Asks for the atoms of the calling thread's window station.
pub const GLOBAL_ATOMS: u32 = 2;
/// Draws what the calling thread's gdi32 has collected in its TEB.
const BATCH: u32 = 7;

/// Calls win32k's callout. The first two words of `what` are for the kernel's own use.
pub fn callout(kind: u32, what: &mut [u64]) -> Status {
    let f = state().callouts.load(Acquire);
    if f == 0 {
        return NOT_SUPPORTED;
    }
    super::enter(f, [0, kind.into(), what.as_mut_ptr() as u64, 0]) as u32
}
fn tell(kind: u32, of: u64, how: u64) -> Status {
    callout(kind, &mut [0, 0, of, how, 0, 0, 0, 0])
}

/// Has win32k do what gdi32 only noted in the TEB, so that the order of drawing holds: text and
/// rectangles do not become a system call each. Every call to win32k begins with this, and every
/// callback ends with it. Also empties the batch; a full one is never used again.
pub fn flush_batch() {
    const GDI_BATCH_COUNT: u64 = 0x1740;
    if unsafe { vm::read::<u32>(thread().teb + GDI_BATCH_COUNT) } != 0 {
        callout(BATCH, &mut [0; 2]);
    }
}

/// Whether the signature of this process's program is one of Windows.
fn of_windows() -> bool {
    // A signature takes its time, so nobody waits for the books meanwhile.
    let image = {
        let vm = crate::kernel::vm();
        vm.region(me().image.load(Acquire)).and_then(|(_, r)| r.held::<crate::nt::section::Image>())
    };
    image.is_some_and(|i| i.level() >= wk_signature::level::WINDOWS)
}

/// Tells win32k of a thread, and first of its process, that makes graphics calls.
pub fn make_graphical() -> Status {
    if let Err(e) = crate::nt::policy::admit_windows() {
        return e;
    }
    let (this, process) = current();
    if me().graphical.load(Acquire) == 0 {
        let _one = me().starting.lock();
        if me().graphical.load(Acquire) == 0 {
            let r = tell(PROCESS, process, STARTS | if of_windows() { WINDOWS } else { 0 });
            note!("win32k takes the process: {r:#x}");
            if r >> 30 == 3 {
                return r;
            }
            me().graphical.store(1, Release);
        }
    }
    thread().graphical.store(1, Release);
    let r = tell(THREAD, this, 0);
    note!("win32k takes the thread: {r:#x}");
    if r >> 30 == 3 {
        thread().graphical.store(0, Release);
    }
    r
}

/// Tells win32k of a job that restricts what its processes do with windows. A process that has none
/// is told of when it gets the first.
pub fn job(of: u64, how: u64, what: u64) -> Result<()> {
    if !super::loaded() {
        return Ok(());
    }
    if how == RESTRICTS {
        set(of, field::SESSION, me().session.load(Relaxed).into());
    }
    let own = |name| image::export("win32k.sys", name);
    if own("IsWin32kJobNotifyCallOutPresent").is_some_and(|f| super::enter(f, [0; 4]) as u8 != 0) {
        // Newer ones have functions for this, and no more than return from the callout.
        let name = ["Win32kJobUpdateUIRestrictionsNotify", "Win32kJobAddProcessNotify", "Win32kJobTerminateNotify"][how as usize];
        let r = own(name).map(|f| super::enter(f, [of, what, 0, 0]) as u32);
        note!("{name} of the job {of:#x}: {r:x?}");
        return Ok(());
    }
    let r = callout(JOB, &mut [0, 0, of, how, what, 0, 0, 0]);
    note!("win32k hears {how} {what:#x} of the job {of:#x}: {r:#x}");
    if r >> 30 == 3 { Err(r) } else { Ok(()) }
}

/// What newer ones of win32k want to know of jobs, in the order of version 2 of their list. A job's
/// number is the low half of where its memory is, as win32k makes it itself.
pub fn of_jobs() -> [u64; 5] {
    extern "efiapi" fn is_frozen(_process: u64) -> u8 {
        0
    }
    extern "efiapi" fn limits(p: u64) -> u32 {
        let Some(p) = process(p) else { return 0 };
        restricting(&mut tables(), &p).iter().fold(0, |all, j| all | j.1)
    }
    extern "efiapi" fn number(job: u64) -> u32 {
        job as u32
    }
    extern "efiapi" fn restricting_by(p: u64, limit: u32) -> u32 {
        let Some(p) = process(p) else { return 0 };
        let mut t = tables();
        let all = restricting(&mut t, &p);
        all.iter().find(|j| j.1 & limit == limit).map_or(0, |j| number(t.body(j.0)))
    }
    extern "efiapi" fn restrict(job: u64, ui: u32) -> Status {
        let id = tables().by_body(job);
        id.map_or(Err(INVALID_PARAMETER), |id| crate::nt::job::restrict(id, ui)).err().unwrap_or(SUCCESS)
    }
    [is_frozen as *const (), limits as *const (), number as *const (), restricting_by as *const (), restrict as *const ()].map(image::callable)
}

/// Tells win32k that the calling thread ends.
pub fn thread_leaves() {
    if super::loaded() && thread().graphical.swap(0, AcqRel) != 0 {
        tell(THREAD, current_thread(), 1);
    }
}
/// Tells win32k that the process ends, of which only the calling thread is left. It knows a process
/// also by what a console host says of its client, without a graphics call of that one, and lets
/// those that it started have the foreground.
pub fn process_leaves() {
    if super::loaded() && get(own_process(), field::WIN32) != 0 {
        tell(PROCESS, own_process(), 0);
    }
}
/// A process is in another session now.
pub fn session_changed(p: &Process) {
    if super::loaded() {
        let body = tables().body(*p.id.get().unwrap());
        set(body, field::SESSION, p.session.load(Acquire).into());
    }
}

/// Calls a function of the guest's user32 in the middle of a system call.
pub fn callback(number: u32, input: &[u8], output: *mut u64, out_len: *mut u32) -> Status {
    let Some(f) = boot::ntdll_export("KiUserCallbackDispatcher") else { return PROCEDURE_NOT_FOUND };
    if thread().dying() {
        return THREAD_IS_TERMINATING;
    }
    // Neither the stack of the thread nor its user32 is there. Windows halts.
    if ke::attached() != 0 || super::visit::here() {
        gap!("callback {number} while the thread works for another process");
        return UNSUCCESSFUL;
    }
    note!("callback {number} with {} bytes", input.len());
    let sp = arch::callback_frame(number, input);
    // The guest's calls in there are its own, whoever asked for the callback.
    let _mode = Mode::set(USER);
    // NtCallbackReturn never returns, so it is undone here that it came from the guest.
    super::outside(|| arch::callout(f, sp));
    let (at, len, status) = RESULT.get();
    note!("callback {number} returns {len} bytes, {status:#x}");
    unsafe {
        output.put(at);
        out_len.put(len);
    }
    flush_batch();
    status
}
/// NtCallbackReturn. Comes back only if no callback is in progress.
pub fn end_callback(at: u64, len: u32, status: Status) {
    RESULT.set((at, len, status));
    arch::end_callout(0);
}

fn reference(find: impl FnOnce(&Tables) -> Option<ObjId>, out: *mut u64) -> Status {
    let mut t = tables();
    let id = find(&t);
    let Some(id) = id else { return INVALID_PARAMETER };
    t.hold(id);
    let b = t.body(id);
    unsafe { out.put(b) };
    SUCCESS
}

/// Runs a driver's function as a thread that has no guest code.
fn start_thread(process: u64, f: u64, arg: u64) -> Result<Arc<Thread>> {
    // Without a process it is the system's.
    let p = match process {
        0 => state().work.system.get().cloned().ok_or(UNSUCCESSFUL)?,
        h => crate::nt::process::target(h, 0)?,
    };
    p.run(move || {
        crate::nt::thread::spawn_kernel(true, move || {
            super::enter(f, [arg, 0, 0, 0]);
        })
    })?
}

/// The 32-bit PEB of a process, or 0. Drivers ask for that of their own all the time.
fn narrow_peb(p: u64) -> u64 {
    if p == current_process() { get(p, field::NARROW) } else { process(p).map_or(0, |p| narrow::peb(&p)) }
}

fn machine(p: u64) -> u16 {
    process(p).map_or(arch::MACHINE, |p| hybrid::machine_of(&p))
}

exports! { TABLE:
    PsGetCurrentProcess() -> u64 { current_process() }
    IoGetCurrentProcess() -> u64 { current_process() }
    // A device of ours uses the memory of a process as it is, where the process sees it. The
    // number by which it would know the process (PASID) is the process's own.
    ExShareAddressSpaceWithDevice(_device: u64, out: *mut u32) -> Status {
        unsafe { out.put(get(current_process(), field::PID) as u32) };
        SUCCESS
    }
    PsGetCurrentProcessId() -> u64 { get(current_process(), field::PID) }
    PsGetCurrentProcessSessionId() -> u32 { get(current_process(), field::SESSION) as u32 }
    PsGetCurrentProcessWin32Process() -> u64 { get(current_process(), field::WIN32) }
    PsGetCurrentProcessWow64Process() -> u64 { get(current_process(), field::NARROW) }
    PsGetCurrentThread() -> u64 { current_thread() }
    PsGetCurrentThreadId() -> u64 { get(current_thread(), field::ID) }
    PsGetCurrentThreadProcess() -> u64 { own_process() }
    PsGetCurrentThreadProcessId() -> u64 { get(current_thread(), field::PID) }
    PsGetCurrentThreadPreviousMode() -> u8 { ExGetPreviousMode() as u8 }
    PsGetCurrentThreadTeb() -> u64 { get(current_thread(), field::TEB) }
    PsGetCurrentThreadWin32Thread() -> u64 { get(current_thread(), field::WIN32) }
    PsGetCurrentThreadWin32ThreadAndEnterCriticalRegion(id: *mut u64) -> u64 {
        ke::KeEnterCriticalRegion();
        if !id.is_null() { unsafe { id.put(get(current_thread(), field::PID)) } }
        get(current_thread(), field::WIN32)
    }
    ExGetPreviousMode() -> u8 { mode() }

    PsGetProcessId(p: u64) -> u64 { get(p, field::PID) }
    PsGetProcessWin32Process(p: u64) -> u64 { get(p, field::WIN32) }
    PsSetProcessWin32Process(p: u64, new: u64, old: u64) -> Status {
        if new != 0 && get(p, field::WIN32) != 0 || new == 0 && get(p, field::WIN32) != old { return UNSUCCESSFUL }
        set(p, field::WIN32, new);
        SUCCESS
    }
    PsGetProcessWin32WindowStation(p: u64) -> u64 { get(p, field::PROCESS) }
    PsSetProcessWindowStation(p: u64, w: u64) { set(p, field::PROCESS, w) }
    PsGetProcessWow64Process(p: u64) -> u64 { narrow_peb(p) }
    PsWow64GetProcessMachine(p: u64) -> u16 { machine(p) }
    PsGetProcessMachine(p: u64) -> u16 { machine(p) }
    PsGetProcessSessionId(p: u64) -> u32 { get(p, field::SESSION) as u32 }
    PsGetProcessSessionIdEx(p: u64) -> u32 { get(p, field::SESSION) as u32 }
    PsGetProcessPeb(p: u64) -> u64 { process(p).map_or(0, |p| p.peb.load(Relaxed)) }
    PsGetProcessSectionBaseAddress(p: u64) -> u64 { process(p).map_or(0, |p| p.image.load(Relaxed)) }
    PsGetProcessCreateTimeQuadPart(p: u64) -> u64 { process(p).map_or(0, |p| p.started) }
    PsGetProcessInheritedFromUniqueProcessId(p: u64) -> u64 { process(p).map_or(0, |p| p.parent.into()) }
    PsGetProcessSequenceNumber(p: u64) -> u64 { get(p, field::PID) }
    PsGetProcessStartKey(p: u64) -> u64 { get(p, field::PID) }
    PsGetProcessExitStatus(p: u64) -> u32 {
        process(p).map_or(0, |p| match p.exit.load(Acquire) { kernel::RUNNING => PENDING, c => c as u32 })
    }
    PsGetProcessExitProcessCalled(p: u64) -> u8 { process(p).is_none_or(|p| p.ending.load(Acquire) != kernel::RUNNING || !p.alive()).into() }
    PsGetProcessDebugPort(_p: u64) -> u64 { 0 }
    // Of several win32k wants the one that keeps it from windows.
    PsGetProcessJob(p: u64) -> u64 {
        let Some(p) = process(p) else { return 0 };
        let mut t = tables();
        let all = restricting(&mut t, &p);
        all.iter().find(|j| j.1 != 0).or(all.first()).map_or(0, |j| t.body(j.0))
    }
    PsGetProcessCommonJob(_p: u64) -> u64 { 0 }
    PsGetProcessPriorityClass(_p: u64) -> u8 { 2 }
    PsSetProcessPriorityByClass(_p: u64, _c: u32) {}
    PsSetProcessPriorityClass(_p: u64, _c: u8) -> Status { SUCCESS }
    PsGetProcessProtection(p: u64) -> u8 { process(p).map_or(0, |p| p.protection) }
    PsIsProtectedProcess(p: u64) -> u8 { process(p).is_some_and(|p| p.protection & 7 != 0).into() }
    PsIsProtectedProcessLight(p: u64) -> u8 { process(p).is_some_and(|p| p.protection & 7 == 1).into() }
    PsGetProcessActiveThreadCount(p: u64) -> u32 { process(p).map_or(0, |p| p.live.load(Relaxed)) }
    PsIsSystemProcess(p: u64) -> u8 { (get(p, field::PID) == 4).into() }
    PsAcquireProcessExitSynchronization(p: u64) -> Status {
        if process(p).is_some_and(|p| p.alive()) { SUCCESS } else { PROCESS_IS_TERMINATING }
    }
    PsReleaseProcessExitSynchronization(_p: u64) {}
    PsGetProcessImageFileName(p: u64) -> u64 {
        // Fifteen characters and a zero, kept with the process.
        const NAME: u64 = 0x40;
        if get(p, NAME) == 0 && let Some(x) = process(p) {
            let name = x.path.rsplit('\\').next().unwrap_or_default();
            for (i, b) in name.bytes().take(14).enumerate() { unsafe { vm::write(p + NAME + i as u64, b) } }
        }
        p + NAME
    }

    PsGetThreadId(t: u64) -> u64 { get(t, field::ID) }
    PsGetThreadProcess(t: u64) -> u64 {
        if get(t, field::PROCESS) == 0 && let Some(x) = thread_of(t) {
            let mut g = tables();
            if let Some(p) = g.processes.get(&x.pid).cloned() {
                let b = g.body(*p.id.get().unwrap());
                set(t, field::PROCESS, b);
            }
        }
        get(t, field::PROCESS)
    }
    PsGetThreadProcessId(t: u64) -> u64 { get(t, field::PID) }
    PsGetThreadSessionId(t: u64) -> u32 { get(PsGetThreadProcess(t), field::SESSION) as u32 }
    PsGetThreadTeb(t: u64) -> u64 { get(t, field::TEB) }
    PsGetThreadWin32Thread(t: u64) -> u64 { get(t, field::WIN32) }
    PsSetThreadWin32Thread(t: u64, new: u64, old: u64) -> u64 {
        // While win32k makes the real one, one on its stack takes the place.
        let now = get(t, field::WIN32);
        if new != 0 || now == old { set(t, field::WIN32, new) }
        now
    }
    PsQueryProcessAttributesByToken(token: u64, app: *mut u8, package: *mut u8) {
        for (p, name) in [(app, "WIN://SYSAPPID"), (package, "WIN://PKG")] {
            let name: Vec<u16> = name.encode_utf16().collect();
            if !p.is_null() { unsafe { p.put(super::se::has(token, &name).into()) } }
        }
    }
    // win32k knows only of those that restrict something.
    PsGetJobSessionId(job: u64) -> u32 { get(job, field::SESSION) as u32 }
    PsGetJobUIRestrictionsClass(job: u64) -> u32 {
        let mut t = tables();
        match t.by_body(job).map(|i| t.object(i)) { Some(Object::Job(j)) => j.restricts(), _ => 0 }
    }
    // An ERESOURCE in the memory of the job.
    PsGetJobLock(job: u64) -> u64 { job + 0x300 }
    PsSetProcessFaultInformation(_p: u64, _info: u64) -> Status { SUCCESS }
    PsIsProcessCommitRelinquished(_p: u64) -> u8 { 0 }
    PsGetServerSiloServiceSessionId(_silo: u64) -> u32 { 0 }
    PsGetThreadFreezeCount(_t: u64) -> u32 { 0 }
    PsIsSystemThread(t: u64) -> u8 { thread_of(t).is_some_and(|t| t.entry == 0).into() }
    PsIsThreadTerminating(t: u64) -> u8 { thread_of(t).is_none_or(|t| t.terminating()).into() }
    PsIsThreadImpersonating(t: u64) -> u8 { thread_of(t).is_some_and(|t| t.token.lock().is_some()).into() }
    IoGetStackLimits(low: *mut u64, high: *mut u64) {
        let here = &raw const low as u64;
        unsafe { low.put(here.saturating_sub(1 << 19)); high.put(here + (1 << 19)) }
    }

    PsLookupProcessByProcessId(pid: u64, out: *mut u64) -> Status {
        reference(|t| t.processes.get(&(pid as u32))?.id.get().copied(), out)
    }
    PsLookupThreadByThreadId(tid: u64, out: *mut u64) -> Status {
        reference(|t| t.threads.get(&(tid as u32))?.id.get().copied(), out)
    }

    PsEstablishWin32Callouts(f: u64) {
        note!("callouts at {}", boot::symbol(f));
        state().callouts.store(f, Release);
    }
    PsUnEstablishWin32Callouts() { state().callouts.store(0, Release) }

    PsCreateSystemThread(out: *mut u64, _access: u32, _oa: u64, process: u64, _id: *mut u64, f: u64, arg: u64) -> Status {
        note!("system thread {} for process {process:#x}", boot::symbol(f));
        match start_thread(process, f, arg) {
            Ok(t) => {
                let h = crate::ob::give_held(*t.id.get().unwrap(), 0x1F_FFFF, crate::ob::KERNEL);
                unsafe { out.put(h) };
                SUCCESS
            }
            Err(e) => e,
        }
    }
    PsTerminateSystemThread(code: u32) -> Status { crate::nt::thread::exit(code) }

    PsGetProcessDxgProcess(p: u64) -> u64 { get(p, field::DXG) }
    PsSetProcessDxgProcess(p: u64, v: u64) { note!("graphics of process {:#x}: {v:#x}", pid(p)); set(p, field::DXG, v) }
    PsTlsAlloc(_cleanup: u64, _flags: u32, index: *mut u32) -> Status {
        let mut t = state().tls.lock();
        let i = t.iter().position(|u| !u).unwrap_or_else(|| { t.push(false); t.len() - 1 });
        if i as u64 >= field::SLOTS { return NO_MEMORY }
        t[i] = true;
        unsafe { index.put(i as u32 + 1) };
        SUCCESS
    }
    PsTlsFree(i: u32) { state().tls.lock()[i as usize - 1] = false }
    PsTlsGetValue(i: u32, out: *mut u64) -> Status {
        unsafe { out.put(get(current_thread(), field::TLS + 8 * u64::from(i))) };
        SUCCESS
    }
    PsTlsSetValue(i: u32, v: u64) -> Status { set(current_thread(), field::TLS + 8 * u64::from(i), v); SUCCESS }
    PsSetCreateProcessNotifyRoutine() -> Status { SUCCESS }
    PsSetCreateProcessNotifyRoutineEx() -> Status { SUCCESS }
    PsSetCreateProcessNotifyRoutineEx2() -> Status { SUCCESS }
    PsSetCreateThreadNotifyRoutine() -> Status { SUCCESS }
    PsSetLoadImageNotifyRoutine() -> Status { SUCCESS }
    PsRemoveLoadImageNotifyRoutine() -> Status { SUCCESS }
    PsGetProcessServerSilo(_p: u64) -> u64 { 0 }
    PsGetEffectiveServerSilo(_s: u64) -> u64 { 0 }
    PsGetCurrentServerSilo() -> u64 { 0 }
    PsGetCurrentSilo() -> u64 { 0 }
    PsIsHostSilo(s: u64) -> u8 { (s == 0).into() }
    PsGetHostSilo() -> u64 { 0 }
    PsIsCurrentThreadInServerSilo() -> u8 { 0 }
    PsAttachSiloToCurrentThread(_s: u64) -> u64 { 0 }
    PsDetachSiloFromCurrentThread(_s: u64) {}
    PsReferenceKernelStack(_t: u64) -> u8 { 1 }
    PsDereferenceKernelStack(_t: u64) {}
    // Counted apart from critical regions, which their callers enter and leave as well.
    PsEnterPriorityRegion() {}
    PsLeavePriorityRegion() {}
    PsAdjustWin32kPriorityFloor() {}
    PsSetProcessesWindowState() {}
    PsIsWin32KFilterEnabled() -> u8 { 0 }
    PsIsWin32KFilterEnabledForProcess(_p: u64) -> u8 { 0 }
    PsIsWin32KFilterAuditEnabled() -> u8 { 0 }
    PsIsWin32KFilterAuditEnabledForProcess(_p: u64) -> u8 { 0 }
    PsGetWin32KFilterSet() -> u32 { 0 }
    PsGetVersion(major: *mut u32, minor: *mut u32, build: *mut u32, _csd: u64) -> u8 {
        for (p, v) in [(major, 10), (minor, 0), (build, boot::BUILD)] {
            if !p.is_null() { unsafe { p.put(v) } }
        }
        0
    }
    PsQueryCurrentApiSetSchema() -> u64 { unsafe { vm::read(kernel_peb() + 0x68) } }
}

fn kernel_peb() -> u64 {
    let _ = kernel();
    me().peb.load(Relaxed)
}

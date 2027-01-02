use super::{
    hybrid,
    Attributes, Blob, Cx, Handler, narrow, put, reply,
    rights::{self, NONE, thread as right},
    sync, usage,
};
use crate::{
    libc,
    arch, boot,
    kernel::{self, Apc, Process, RUNNING, Thread, guest_thread, me, new_id, thread},
    lock::Mutex,
    ob::{self, Object, Tables, tables},
    status::*,
    vm::{self, *},
};
use std::{
    cell::Cell,
    sync::{Arc, atomic::Ordering::*},
    time::{Duration, Instant},
};

pub const TEB_SIZE: u64 = 0x2000;

/// The thread a handle is for, which must have the rights `need`.
pub fn target(h: u64, need: u32) -> Result<Arc<Thread>> {
    if h as i64 == -2 {
        return Ok(thread().clone());
    }
    match ob::get_for(h, need)? {
        Object::Thread(t) => Ok(t),
        _ => Err(OBJECT_TYPE_MISMATCH),
    }
}

pub const TABLE: &[(&str, Handler)] = &[
    ("NtCallbackReturn", |cx| {
        crate::km::end_callback(cx.a(0), cx.d(1), cx.d(2));
        Err(0xC000_0258)
    }),
    ("NtContinue", super::exception::nt_continue),
    ("NtContinueEx", super::exception::nt_continue),
    ("NtRaiseException", super::exception::raise),
    ("NtYieldExecution", |_| {
        std::thread::yield_now();
        Ok(SUCCESS)
    }),
    ("NtCreateThreadEx", create),
    ("NtTerminateThread", |cx| {
        let t = if cx.a(0) == 0 { thread().clone() } else { target(cx.a(0), right::TERMINATE)? };
        if t.tid == kernel::tid() {
            exit(cx.d(1));
        }
        t.kill(cx.d(1));
        Ok(SUCCESS)
    }),
    ("NtResumeThread", |cx| {
        let old = resume(&*target(cx.a(0), right::RESUME)?);
        cx.put(1, old);
        Ok(SUCCESS)
    }),
    ("NtSuspendThread", |cx| {
        let old = suspend(&*target(cx.a(0), right::SUSPEND_RESUME)?);
        cx.put(1, old);
        Ok(SUCCESS)
    }),
    ("NtCreateThreadStateChange", |cx| {
        let t = target(cx.a(3), right::SET_INFORMATION)?;
        sync::create(cx, Object::Held("ThreadStateChange", Arc::new(Held::new(t.tid))))
    }),
    ("NtChangeThreadState", |cx| {
        let t = target(cx.a(1), NONE)?;
        change(cx, t.tid, || vec![t.clone()])
    }),
    ("NtGetContextThread", |cx| {
        let t = target(cx.a(0), right::GET_CONTEXT)?;
        let flags: u32 = unsafe { vm::read(cx.a(1) + arch::CONTEXT_FLAGS as u64) };
        let saved = if t.tid == kernel::tid() {
            let mut c = vec![0; arch::CONTEXT_SIZE];
            unsafe { cx.frame.save_context(c.as_mut_ptr()) };
            c
        } else {
            context(&t)?
        };
        unsafe { vm::store(cx.a(1), &saved) };
        unsafe { vm::write(cx.a(1) + arch::CONTEXT_FLAGS as u64, flags) };
        Ok(SUCCESS)
    }),
    ("NtSetContextThread", |cx| {
        let t = target(cx.a(0), right::SET_CONTEXT)?;
        if t.tid == kernel::tid() {
            super::exception::load(cx.frame, cx.a(1));
            hybrid::given();
            cx.replaced = true;
            return Ok(SUCCESS);
        }
        let mut new = unsafe { vm::bytes(cx.a(1), arch::CONTEXT_SIZE) };
        let mut c = t.context.lock();
        // It need not have all registers.
        if let Some((mut old, _)) = c.take() {
            arch::merge_context(&mut old, &new);
            new = old;
        }
        *c = Some((new, true));
        drop(c);
        Ok(SUCCESS)
    }),
    ("NtSetInformationThread", |cx| {
        match cx.d(1) {
            // Impersonation token.
            5 => {
                let h: u64 = cx.at(2)?;
                let token = if h == 0 { None } else { Some(super::token::get(h, rights::token::IMPERSONATE)?) };
                if token.as_ref().is_some_and(|t| t.kind != 2) {
                    return Err(BAD_TOKEN_TYPE);
                }
                target(cx.a(0), right::SET_TOKEN)?.impersonate(token);
            }
            // Base priority, relative to that of the process. The host schedules all alike.
            3 if cx.d(3) != 4 => return Err(INFO_LENGTH_MISMATCH),
            3 => target(cx.a(0), right::SET_LIMITED)?.priority.store(cx.at(2)?, Relaxed),
            10 => {
                target(cx.a(0), right::SET_INFORMATION)?;
                clear_slot(cx.at(2)?)?;
            }
            WOW64_CONTEXT => {
                let t = target(cx.a(0), right::SET_CONTEXT)?;
                if (cx.d(3) as usize) < narrow::CONTEXT {
                    return Err(INFO_LENGTH_MISMATCH);
                }
                let (saved, new) = (narrow_side(&t)?, unsafe { vm::bytes(cx.a(2), narrow::CONTEXT) });
                if let Some(c) = narrow::set_registers(&t, saved.as_deref(), new)? {
                    *t.context.lock() = Some((c, true));
                }
            }
            18 => {
                let t = target(cx.a(0), right::SET_INFORMATION)?;
                super::token::demand(super::token::SE_DEBUG)?;
                t.critical.store(cx.at::<u32>(2)? != 0, Release);
            }
            48 if cx.a(0) as i64 == -2 && hybrid::translates() => hybrid::code_writes(cx.a(2), cx.d(3), true)?,
            42 if cx.a(0) as i64 != -2 => return Err(INVALID_PARAMETER),
            42 if cx.d(3) != 4 => return Err(INFO_LENGTH_MISMATCH),
            42 => super::policy::exempt_thread(cx.at(2)?)?,
            38 => {
                let name = super::ustr(cx.a(2));
                note!("name {name}");
                *target(cx.a(0), right::SET_LIMITED)?.name.lock() = name;
            }
            c => {
                let full = matches!(c, 13 | 17 | 22);
                target(cx.a(0), if full { right::SET_INFORMATION } else { right::SET_LIMITED })?;
                note!("thread information class {c} is ignored");
            }
        }
        Ok(SUCCESS)
    }),
    ("NtQueryInformationThread", |cx| {
        let (class, buf, len, ret) = (cx.d(1), cx.a(2), cx.d(3), cx.a(4));
        let need = match class {
            12 => NONE,
            21 | WOW64_CONTEXT => right::GET_CONTEXT,
            6 | 9 | 11 | 16..=18 | 26 | 34 | 58 => right::QUERY_INFORMATION,
            _ => right::QUERY_LIMITED,
        };
        let t = target(cx.a(0), need)?;
        let exit = t.exit.load(Acquire);
        if class == WOW64_CONTEXT {
            if (len as usize) < narrow::CONTEXT {
                return Err(INFO_LENGTH_MISMATCH);
            }
            let saved = narrow_side(&t)?;
            let mut c = unsafe { vm::bytes(buf, narrow::CONTEXT) };
            narrow::registers(&t, saved.as_deref(), &mut c)?;
            return reply(buf, len, ret, &c);
        }
        if let 26 | 58 = class {
            return part_of_teb(&t, buf, len, ret);
        }
        let b = Blob::default();
        // It may run on all of them.
        let processors = u64::MAX >> (64 - super::sysinfo::processors());
        let b = match class {
            // ThreadGroupInformation takes no other length.
            30 if len != 16 => return Err(INFO_LENGTH_MISMATCH),
            30 => b.q(processors).q(0),
            0 => {
                let level = t.priority.load(Relaxed);
                let code = if exit == RUNNING { 0x103 } else { exit as u32 };
                b.d(code).d(0).q(t.teb).q(t.pid.into()).q(t.tid.into()).q(processors).d((8 + level).clamp(1, 31) as u32).d(level as u32)
            }
            1 => {
                let u = usage::of_thread(&t);
                b.q(t.started).q(t.used.lock()[0]).q(u.kernel).q(u.user)
            }
            9 => b.q(t.entry),
            // ThreadAmILastThread
            12 => b.d(u32::from(me().live.load(Acquire) == 1)),
            20 => b.d(u32::from(exit != RUNNING)),
            35 => b.d(suspensions(&t)),
            // Priority boost, I/O pending, priorities, hidden, name.
            18 => b.d(t.critical.load(Acquire).into()),
            14 | 16 | 17 | 22 | 24 | 25 => b.d(0),
            // Cycles: in all, and since it runs.
            23 => {
                let n = if exit == RUNNING { usage::cycles(t.host.load(Acquire), true) } else { 0 };
                b.q(n).q(0)
            }
            38 => {
                let name = t.name.lock().clone();
                let n = name.encode_utf16().count() as u16 * 2;
                b.w(n).w(n).d(0).q(if n == 0 { 0 } else { buf + 16 }).wide(&name)
            }
            // No ticket for work on behalf of another thread.
            44 => b.d(0),
            c => {
                gap!("NtQueryInformationThread class {c} length {len:#x}");
                return Err(INVALID_INFO_CLASS);
            }
        };
        reply(buf, len, ret, &b.0)
    }),
    ("NtOpenThread", |cx| {
        let id: u64 = unsafe { vm::read(cx.a(3) + 8) };
        let t = tables().threads.get(&(id as u32)).cloned().ok_or(INVALID_CID)?;
        let flags = Attributes::read(cx.a(2)).flags;
        cx.put(0, ob::thread_handle(&t, cx.d(1), flags)?);
        Ok(SUCCESS)
    }),
    ("NtGetNextThread", |cx| {
        let p = super::process::target(cx.a(0), rights::process::QUERY_INFORMATION)?;
        let after = if cx.a(1) == 0 { 0 } else { target(cx.a(1), NONE)?.tid };
        let mut all = p.threads();
        all.sort_by_key(|t| t.tid);
        // One that has ended meanwhile is passed over.
        let mut later = all.iter().filter(|t| t.tid > after);
        let h = later.find_map(|t| ob::thread_handle(t, cx.d(2), cx.d(3)).ok()).ok_or(NO_MORE_ENTRIES)?;
        cx.put(5, h);
        Ok(SUCCESS)
    }),
    ("NtTestAlert", |cx| {
        if thread().has_apc() {
            cx.frame.set_ret(SUCCESS.into());
            cx.replaced = deliver_apc(cx.frame);
        }
        Ok(SUCCESS)
    }),
    ("NtQueueApcThread", |cx| queue(cx, 1, 0)),
    // For a special one there is a 1 in the place of the reserve object.
    ("NtQueueApcThreadEx", |cx| match cx.a(1) {
        SPECIAL if narrow::here() => Err(INVALID_HANDLE),
        special @ SPECIAL => queue(cx, 2, special),
        _ => queue(cx, 2, 0),
    }),
    ("NtQueueApcThreadEx2", |cx| queue(cx, 3, cx.d(2).into())),
    ("NtAlertThread", |cx| {
        target(cx.a(0), right::ALERT)?.bell.ring();
        Ok(SUCCESS)
    }),
    ("NtSetThreadExecutionState", |cx| {
        cx.put(1, 0u32);
        Ok(SUCCESS)
    }),
    ("NtGetCurrentProcessorNumber", |_| Ok(unsafe { libc::sched_getcpu() } as u32)),
];
/// The class for registers of 32 bits.
const WOW64_CONTEXT: u32 = 29;
/// The registers of 64 bits of a thread with a 32-bit side, except for the calling one, which is not
/// there now.
fn narrow_side(t: &Thread) -> Result<Option<Vec<u8>>> {
    let p = tables().processes.get(&t.pid).cloned().ok_or(PROCESS_IS_TERMINATING)?;
    if narrow::peb(&p) == 0 {
        return Err(INVALID_INFO_CLASS);
    }
    if t.tid == kernel::tid() { Ok(None) } else { context(t).map(Some) }
}
const INVALID_CID: Status = 0xC000_000B;

/// What the freezing of its process adds to a thread's suspensions, which are counted below it.
pub const FROZEN: u32 = 1 << 16;
pub fn suspensions(t: &Thread) -> u32 {
    t.suspended.load(Acquire) % FROZEN
}
/// Stops all threads of a process, those to come as well, or lets them go on.
pub fn freeze(g: &mut Tables, p: &Process, on: bool) {
    if on {
        p.frozen.fetch_add(1, AcqRel);
    } else {
        p.frozen.fetch_sub(1, AcqRel);
    }
    for t in g.threads.values().filter(|t| t.pid == p.pid) {
        if !on {
            release(t, FROZEN);
        } else if t.suspended.fetch_add(FROZEN, AcqRel) == 0 && t.tid != kernel::tid() {
            t.poke_in(p.host.load(Acquire));
        }
    }
}

pub fn resume(t: &Thread) -> u32 {
    release(t, 1) % FROZEN
}
fn release(t: &Thread, by: u32) -> u32 {
    let old = t
        .suspended
        .try_update(AcqRel, Acquire, |v| (if by == 1 { v % FROZEN } else { v } >= by).then(|| v - by))
        .unwrap_or_default();
    if old == by {
        let mut c = t.context.lock();
        // What a thread has shown is not true any more, what it was given still counts.
        if t.suspended.load(Acquire) == 0 {
            c.take_if(|c| !c.1);
        }
    }
    t.bell.ring();
    old
}
pub fn suspend(t: &Thread) -> u32 {
    let old = t.suspended.fetch_add(1, AcqRel);
    if old == 0 && t.tid != kernel::tid() {
        t.poke();
    }
    old % FROZEN
}

/// Holds threads for as long as there is a handle to it: a program that ends while it looks at
/// another one leaves that running.
pub struct Held {
    /// The thread or process that it is for.
    of: u32,
    /// What each suspension holds.
    by: Mutex<Vec<Vec<Arc<Thread>>>>,
}
impl Held {
    pub fn new(of: u32) -> Self {
        Held { of, by: Mutex::default() }
    }
    fn hold(&self, all: Vec<Arc<Thread>>) {
        all.iter().for_each(|t| _ = suspend(t));
        self.by.lock().push(all);
    }
    fn release(&self) -> bool {
        let last = self.by.lock().pop();
        last.iter().flatten().for_each(|t| _ = resume(t));
        last.is_some()
    }
    pub fn end(&self) {
        while self.release() {}
    }
}

/// Suspends or resumes by way of such an object.
pub fn change(cx: &Cx, of: u32, threads: impl Fn() -> Vec<Arc<Thread>>) -> Result<Status> {
    let Object::Held(_, held) = ob::get(cx.a(0))? else { return Err(OBJECT_TYPE_MISMATCH) };
    match cx.d(2) {
        _ if held.of != of => Err(INVALID_PARAMETER),
        0 => {
            held.hold(threads());
            Ok(SUCCESS)
        }
        1 if held.release() => Ok(SUCCESS),
        1 => Err(UNSUCCESSFUL),
        _ => Err(INVALID_PARAMETER),
    }
}

/// The registers of another thread, which stands still for it.
fn context(t: &Thread) -> Result<Vec<u8>> {
    suspend(t);
    let end = Instant::now() + Duration::from_secs(1);
    let found = loop {
        let n = thread().bell.count();
        if let Some((c, _)) = &*t.context.lock() {
            break Ok(c.clone());
        }
        if t.exit.load(Acquire) != RUNNING || Instant::now() > end {
            break Err(UNSUCCESSFUL);
        }
        thread().sleep(n, Some(Instant::now() + Duration::from_micros(20)));
    };
    resume(t);
    found
}

/// Shows others the registers of the calling thread, which is suspended while it waits in the kernel.
pub fn show() {
    let e = arch::stack();
    if e.is_null() {
        return;
    }
    save(&unsafe { arch::Frame::entered(e) }, &mut thread().context.lock());
}
/// The same for one that has not run yet. Its registers are those with which the loader will let it
/// go on, and which others may change before.
pub fn show_first(s: &arch::Start) {
    let mut c = thread().context.lock();
    if let (None, Some(at)) = (&*c, first(s)) {
        *c = Some((unsafe { vm::bytes(at, arch::CONTEXT_SIZE) }, false));
    }
}
/// Takes them over when it runs.
pub fn take_first(s: &arch::Start) {
    let c = thread().context.lock().take();
    if let (Some((c, true)), Some(at)) = (c, first(s)) {
        unsafe { vm::store(at, &c) };
    }
}
/// Where they are, if the thread begins with the loader.
fn first(s: &arch::Start) -> Option<u64> {
    (s.pc != 0 && s.args[1] != 0).then_some(s.args[0])
}
fn save(f: &arch::Frame, c: &mut Option<(Vec<u8>, bool)>) {
    if !matches!(c, Some((_, true))) {
        let mut b = vec![0; arch::CONTEXT_SIZE];
        unsafe { f.save_context(b.as_mut_ptr()) };
        *c = Some((b, false));
    }
}

/// Clears a slot of thread-local storage in all threads of the process, for its next user. In
/// a process with 32-bit code that is a slot of that code: those of the 64-bit TEB belong to
/// wow64.dll, which hands the call through as it is.
fn clear_slot(slot: u32) -> Result<()> {
    // TlsSlots, TlsExpansionSlots and the size of a slot.
    let (slots, more, size) = if super::narrow::here() {
        (super::narrow::TEB + 0xE10, super::narrow::TEB + 0xF94, 4)
    } else {
        (0x1480, 0x1780, 8)
    };
    if slot >= 64 + 1024 {
        return Err(INVALID_PARAMETER);
    }
    for t in me().threads().iter().filter(|t| t.teb != 0) {
        let at = match slot {
            0..64 => t.teb + slots + size * u64::from(slot),
            _ => {
                let more: u64 = unsafe { if size == 4 { vm::read::<u32>(t.teb + more).into() } else { vm::read(t.teb + more) } };
                if more == 0 {
                    continue;
                }
                more + size * u64::from(slot - 64)
            }
        };
        unsafe { vm::fill(at, size as usize) };
    }
    Ok(())
}

/// QUEUE_USER_APC_FLAGS
const SPECIAL: u64 = 1;
const DATA: u64 = 0x1_0000;

fn queue(cx: &mut Cx, first: usize, flags: u64) -> Result<Status> {
    if flags & !(SPECIAL | DATA) != 0 {
        return Err(INVALID_PARAMETER);
    }
    let t = target(cx.a(0), right::SET_CONTEXT)?;
    let special = flags & SPECIAL != 0;
    // 32-bit code cannot be interrupted for one: the routine is to be called by wow64.dll.
    if special && tables().processes.get(&t.pid).is_some_and(|p| narrow::peb(p) != 0) {
        return Err(NOT_SUPPORTED);
    }
    if t.terminating() {
        return Err(UNSUCCESSFUL);
    }
    t.queue(Apc { call: std::array::from_fn(|i| cx.a(first + i)), special, data: flags & DATA != 0 });
    Ok(SUCCESS)
}

/// Copies a part of a thread's TEB to where the caller wants it: the address of that, then where in
/// the TEB and how much. Class 58 promises to read a number at once. ntdll.dll for ARM64 does so
/// to learn what another thread is at.
fn part_of_teb(t: &Arc<Thread>, buf: u64, len: u32, ret: u64) -> Result<Status> {
    if len != 16 {
        return Err(INFO_LENGTH_MISMATCH);
    }
    let (to, [from, n]): (u64, [u32; 2]) = unsafe { (vm::read(buf), vm::read(buf + 8)) };
    if u64::from(from) + u64::from(n) > TEB_SIZE {
        return Err(INVALID_PARAMETER);
    }
    let p = tables().processes.get(&t.pid).cloned().ok_or(THREAD_IS_TERMINATING)?;
    let at = t.teb + u64::from(from);
    let part = p.run(move || {
        crate::guard::guarded(|| unsafe {
            if n == 8 { vm::read::<u64>(at).to_le_bytes().to_vec() } else { vm::bytes(at, n as usize) }
        })
    })??;
    unsafe { vm::store(to, &part) };
    put(ret, len);
    Ok(SUCCESS)
}

/// Makes the thread run its next user APC, after which it goes on where the frame is now.
/// The special ones come on top of it in `check`.
pub fn deliver_apc(f: &mut arch::Frame) -> bool {
    thread().apc_due.store(false, Relaxed);
    thread().next_apc(false).is_some_and(|apc| deliver(f, &apc))
}
fn deliver(f: &mut arch::Frame, apc: &Apc) -> bool {
    let Some(entry) = boot::ntdll_export("KiUserApcDispatcher") else { return false };
    note!("APC {:#x}", apc.call[0]);
    reach_stack(f.sp(), f.sp() - 0x80 - arch::EXCEPTION_FRAME_SIZE);
    f.apc(entry, apc);
    true
}

/// To be called before guest code runs again.
pub fn check(f: &mut arch::Frame) {
    if !thread().flagged() {
        hybrid::is_wanted_no_more();
    } else if thread().dying() || !hybrid::is_busy() {
        pause(f);
        // Those for a thread that cannot run them yet wait for a later call of its.
        while hybrid::is_ready()
            && let Some(apc) = thread().next_apc(true)
        {
            if let Err(s) = crate::guard::guarded(|| deliver(f, &apc)) {
                say!("wkernel: the stack at {:#x} cannot take an APC", f.sp());
                super::process::exit(s);
            }
        }
    }
    if let Err(s) = crate::guard::guarded(|| hybrid::resume(f)) {
        say!("wkernel: the stack at {:#x} cannot take the registers", f.sp());
        super::process::exit(s);
    }
}
/// The same where the guest does not run next, in the middle of a call.
pub fn pause(f: &mut arch::Frame) {
    if thread().must_stop() {
        stop(f);
    }
}

/// Holds a thread that is suspended, or ends one that was killed.
pub fn stop(f: &mut arch::Frame) {
    let t = thread();
    while !t.dying() {
        let n = t.bell.count();
        {
            let mut c = t.context.lock();
            if t.suspended.load(Acquire) == 0 {
                // Whatever was set before the thread was resumed is seen here.
                if let Some((c, true)) = c.take() {
                    unsafe { f.load_context(c.as_ptr()) };
                    hybrid::given();
                }
                break;
            }
            save(f, &mut c);
        }
        t.bell.sleep(n, None);
    }
    if t.dying() {
        exit(t.exit_code.load(Acquire));
    }
}

thread_local! {
    /// The next step of the thread's end, and whether its process ends with it.
    static END: Cell<(u32, bool)> = const { Cell::new((0, false)) };
}

/// Ends the calling thread, and the process if there is no other thread.
pub fn exit(code: u32) -> ! {
    leave(code, false)
}
/// The same, or ends the process in any case.
#[inline(never)]
pub fn leave(code: u32, all: bool) -> ! {
    crate::km::abandon();
    // What drivers do now may take them to other processes.
    if crate::stack::top().is_some() {
        finish(code, all)
    }
    crate::stack::move_to(false, move || finish(code, all))
}

/// Does in the process that ends, and while it is still whole, what Windows does there: drivers
/// learn from the thread and the process they are called in whose things these are. If a driver
/// fails at it, this is called again and goes on with the next step.
fn finish(code: u32, all: bool) -> ! {
    loop {
        let (step, last) = END.get();
        let last = last || all;
        END.set((step + 1, last));
        if step > 4 {
            break;
        }
        // Nobody else is there to deal with a failure of ours.
        if let Err((s, at)) = crate::guard::watched(|| end_step(step, last, code)) {
            say!("wkernel: step {step} of the end of thread {:x} fails: {s:#x}, {at}", kernel::tid());
        }
    }
    if END.get().1 {
        crate::km::visit::close();
        unsafe { libc::syscall(libc::SYS_exit_group, 0) };
    }
    // The host lets others into the memory of a process only as long as its first thread is
    // there, so that one stays.
    if unsafe { libc::gettid() == libc::getpid() } {
        unsafe {
            let mut all: libc::sigset_t = std::mem::zeroed();
            libc::sigfillset(&mut all);
            libc::sigprocmask(libc::SIG_BLOCK, &all, std::ptr::null_mut());
            loop {
                libc::pause();
            }
        }
    }
    crate::stack::leave()
}
fn end_step(step: u32, last: bool, code: u32) {
    let p = me();
    match step {
        0 => {
            thread().ends();
            // If this is the last one, there will be no other from here on.
            let last = p.live.fetch_sub(1, AcqRel) == 1 || last;
            END.set((1, last));
            crate::km::end_calls();
            super::alpc::thread_ends(&mut tables(), p, &thread());
        }
        1 => crate::km::thread_leaves(),
        2 if last => {
            let code = Some(p.closing.load(Acquire)).filter(|c| *c != RUNNING).unwrap_or(code.into());
            let _ = p.ending.compare_exchange(RUNNING, code, AcqRel, Relaxed);
            if !super::process::alone(p, 1000) {
                gap!("process {:#x} ends before all its threads", p.pid);
            }
            crate::km::process_leaves();
            let mut t = tables();
            super::io::process_gone(&mut t, p);
            super::condrv::exited(&mut t, p.pid);
        }
        3 if last => {
            // One after the other; what fails does not keep the rest open.
            END.set((3, true));
            let more = tables().close_next(p.pid);
            crate::km::tidy(false);
            END.set((if more { 3 } else { 4 }, true));
        }
        4 => {
            let t = thread();
            let mut used: libc::rusage = unsafe { std::mem::zeroed() };
            unsafe { libc::getrusage(libc::RUSAGE_THREAD, &mut used) };
            *t.used.lock() = usage::at_end(&used);
            kernel::missed(t, code);
            kernel::end_thread(&mut tables(), t, code);
            // A process that has ended its other threads still takes locks they waited for, and
            // the lists of those who wait lie on their stacks.
            if !last && p.closing.load(Acquire) == RUNNING {
                free_memory(t.teb);
            }
        }
        _ => {}
    }
}

/// Frees the stack of a guest thread that has ended, and its TEB. As the thread, neither is used
/// by anybody any more.
fn free_memory(teb: u64) {
    let mut vm = kernel::vm();
    // DeallocationStack; the page may be gone already.
    let stack = crate::guard::guarded(|| unsafe { vm::read::<u64>(teb + 0x1478) }).unwrap_or(0);
    let other = if narrow::here() { crate::guard::guarded(|| unsafe { vm::read::<u32>(teb + narrow::BOTTOM) }).unwrap_or(0) } else { 0 };
    for at in [stack, other.into(), teb] {
        if vm.region(at).is_some_and(|(base, r)| base == at && r.kind == MEM_PRIVATE) {
            let _ = vm.release(at, 0);
        }
    }
}

/// A stack (top, limit, allocation base) with a guard page below what is committed.
pub fn new_stack(reserve: u64, commit: u64) -> Result<(u64, u64, u64)> {
    let reserve = align_up(if reserve == 0 { 0x10_0000 } else { reserve }, GRAIN);
    let commit = align_up(commit.max(0x4000), PAGE).min(reserve - 2 * PAGE);
    let mut vm = kernel::vm();
    let highest = vm.highest();
    let base = vm.reserve(0, reserve, PAGE_READWRITE, MEM_PRIVATE, highest, 0)?;
    let top = base + reserve;
    vm.commit(top - commit, commit, PAGE_READWRITE)
        .and_then(|()| vm.commit(top - commit - PAGE, PAGE, PAGE_READWRITE | PAGE_GUARD))
        .inspect_err(|_| _ = vm.release(base, 0))?;
    Ok((top, top - commit, base))
}

/// Moves the guard page down after it was touched. False if `addr` is not in this thread's
/// stack or the stack is used up.
pub fn grow_stack(addr: u64) -> bool {
    if crate::km::visit::here() {
        return false;
    }
    let t = thread().teb;
    let page = addr & !(PAGE - 1);
    let within = |limit: u64, base: u64| page < limit && page >= base + 2 * PAGE;
    let limit: u64 = unsafe { vm::read(t + 0x10) };
    let (limit, other) = if within(limit, unsafe { vm::read(t + 0x1478) }) {
        (limit, false)
    } else if narrow::here() {
        let [limit, base] = [narrow::LIMIT, narrow::BOTTOM].map(|at| unsafe { vm::read::<u32>(t + at) }.into());
        if !within(limit, base) {
            return false;
        }
        (limit, true)
    } else {
        return false;
    };
    let mut vm = kernel::vm();
    let ok = vm.commit(page, limit - page, PAGE_READWRITE).is_ok()
        && vm.commit(page - PAGE, PAGE, PAGE_READWRITE | PAGE_GUARD).is_ok();
    if ok {
        unsafe { if other { vm::write(t + narrow::LIMIT, page as u32) } else { vm::write(t + 0x10, page) } };
    }
    ok
}

/// Makes the stack from `sp` down to `to` usable for the kernel, whose own writes do not
/// move the guard page.
pub fn reach_stack(sp: u64, to: u64) {
    let mut page = sp & !(PAGE - 1);
    while page > to {
        page -= PAGE;
        if kernel::vm().take_guard(page) && !grow_stack(page) {
            break;
        }
    }
}

/// A TEB for a new thread of this process, with room for a second one if it has those.
pub fn new_teb(peb: u64, (top, limit, base): (u64, u64, u64)) -> Result<u64> {
    let ids = [u64::from(me().pid), u64::from(new_id())];
    let more = match () {
        _ if narrow::here() => TEB_SIZE,
        _ if hybrid::here() => hybrid::AREA,
        _ => 0,
    };
    let t = kernel::vm().alloc(0, TEB_SIZE + more, PAGE_READWRITE)?;
    if hybrid::here() {
        hybrid::fill_teb(t, t + TEB_SIZE);
    }
    unsafe {
        vm::write(t + 0x08, top);
        vm::write(t + 0x10, limit);
        vm::write(t + 0x30, t);
        vm::write(t + 0x40, ids);
        vm::write(t + 0x60, peb);
        vm::write(t + 0x108, 0x409u32);
        vm::write(t + 0x7D8, ids);
        // StaticUnicodeString
        vm::write(t + 0x1258, [0u16, 522]);
        vm::write(t + 0x1260, t + 0x1268);
        vm::write(t + 0x1478, base);
    }
    Ok(t)
}

/// Makes what a new thread of this process needs: its stacks, sizes of 0 being those the program
/// wants, and its TEBs.
pub fn prepare(peb: u64, entry: u64, arg: u64, (reserve, commit): (u64, u64)) -> Result<arch::Start> {
    let exe = &me().exe;
    let pick = |v, d| if v == 0 { d } else { v };
    let (reserve, commit) = (pick(reserve, exe.stack_reserve), pick(commit, exe.stack_commit));
    if !narrow::here() {
        let stack = new_stack(reserve, commit)?;
        let teb = new_teb(peb, stack)?;
        return first_frame(stack.0, entry, arg, teb);
    }
    let (stack, own) = narrow::new_stacks(reserve, commit)?;
    let teb = new_teb(peb, stack)?;
    narrow::fill_teb(teb, own, entry, arg)?;
    first_frame(stack.0, entry, arg, teb)
}

/// Sets flags in a TEB that tell the loader what to do with the thread.
pub fn set_flags(teb: u64, flags: u16) {
    unsafe { vm::write(teb + 0x17EE, vm::read::<u16>(teb + 0x17EE) | flags) };
    if narrow::here() {
        narrow::copy_flags(teb);
    }
}

/// The registers of a thread that starts in LdrInitializeThunk, which then continues with
/// a CONTEXT for RtlUserThreadStart(entry, argument).
fn first_frame(top: u64, entry: u64, arg: u64, teb: u64) -> Result<arch::Start> {
    if boot::bare() && !narrow::here() {
        return Ok(arch::Start { pc: entry, sp: arch::entry_sp(top), args: [arg, 0], teb });
    }
    let export = |n| boot::ntdll_export(n).ok_or(PROCEDURE_NOT_FOUND);
    let ctx = (top - 0x80 - arch::CONTEXT_SIZE as u64) & !0xF;
    unsafe {
        let pc = export("RtlUserThreadStart")?;
        arch::initial_context(ctx as *mut u8, pc, arch::entry_sp(top), [entry, arg]);
    }
    let base = me().ntdll.load(Relaxed);
    Ok(arch::Start { pc: export("LdrInitializeThunk")?, sp: arch::entry_sp(ctx), args: [ctx, base], teb })
}

/// Makes a thread of this process that runs a function of a driver. With `hold` the caller gets a
/// reference to its object, as it may end at once.
pub fn spawn_kernel(hold: bool, f: impl FnOnce() + Send + 'static) -> Result<Arc<Thread>> {
    // Of the TEB only what tells who it is matters.
    let teb = new_teb(me().peb.load(Relaxed), (0, 0, 0))?;
    let start = arch::Start { pc: 0, sp: 0, args: [0; 2], teb };
    let t = kernel::new_thread(start, 0, false)?;
    let id = *t.id.get().unwrap();
    if hold {
        tables().hold(id);
    }
    let run = t.clone();
    let made = kernel::host_thread(1 << 20, move || run_kernel(run, teb, f));
    if made {
        return Ok(t);
    }
    if hold {
        tables().unref(id);
    }
    Err(not_made(&t))
}

/// Forgets a thread that the host has no room for.
fn not_made(t: &Thread) -> Status {
    kernel::end_thread(&mut tables(), t, NO_MEMORY);
    me().live.fetch_sub(1, AcqRel);
    NO_MEMORY
}

/// Makes the calling host thread carry a thread of a driver, until that ends.
pub fn run_kernel(t: Arc<Thread>, teb: u64, f: impl FnOnce() + 'static) {
    crate::stack::run(move || {
        crate::trap::enter_kernel(teb);
        kernel::become_thread(t);
        crate::km::adopt();
        f();
        exit(0)
    })
}

/// Makes a guest thread of this process.
pub fn spawn(entry: u64, arg: u64, stack: (u64, u64), suspended: bool, quiet: bool) -> Result<Arc<Thread>> {
    if quiet {
        // LoaderWorker is bit 13: a thread that the loader is not told about.
        note!("pool worker");
    }
    let closing = || match me().closing.load(SeqCst) {
        RUNNING => None,
        code => Some(code as u32),
    };
    if closing().is_some() {
        return Err(PROCESS_IS_TERMINATING);
    }
    let start = prepare(me().peb.load(Relaxed), entry, arg, stack)?;
    let t = kernel::new_thread(start, entry, suspended)?;
    // Who ends the others may not have seen this one.
    if let Some(code) = closing() {
        t.kill(code);
    }
    let run = t.clone();
    let made = kernel::host_thread(1 << 17, move || guest_thread(run, start));
    if !made {
        return Err(not_made(&t));
    }
    Ok(t)
}

fn create(cx: &mut Cx) -> Result<Status> {
    let p = super::process::target(cx.a(3), rights::process::CREATE_THREAD)?;
    let (entry, arg, flags, stack) = (cx.a(4), cx.a(5), cx.d(6), (cx.a(9), cx.a(8)));
    let t = p.run(move || {
        let t = spawn(entry, arg, stack, true, false)?;
        if flags & 2 != 0 {
            // SkipThreadAttach
            set_flags(t.teb, 0x8);
        }
        if flags & 0x10 != 0 {
            // SkipLoaderInit
            set_flags(t.teb, 0x4000);
        }
        Ok::<_, Status>(t)
    })??;
    let mut list = cx.a(10);
    if list != 0 {
        let end = list + unsafe { vm::read::<u64>(list) };
        list += 8;
        while list < end {
            let [attr, size, value, ret] = unsafe { vm::read::<[u64; 4]>(list) };
            match attr & 0xFFFF {
                3 => put(value, [u64::from(t.pid), u64::from(t.tid)]),
                4 => put(value, t.teb),
                a => note!("thread attribute {a}"),
            }
            put(ret, size);
            list += 32;
        }
    }
    let a = Attributes::read(cx.a(2));
    let (own, level) = (super::token::effective(), p.token.lock().state.lock().integrity());
    let descriptor = super::security::of_subject("Thread", a.security, &own, level);
    let h = {
        let mut g = tables();
        // It may have ended already, with its process.
        let id = *g.threads.get(&t.tid).and_then(|t| t.id.get()).ok_or(PROCESS_IS_TERMINATING)?;
        *g.security(id) = Some(descriptor);
        g.give(ob::holder(), ob::Handle { id, access: cx.d(1), flags: a.handle() })
    };
    cx.put(0, h);
    if flags & 1 == 0 {
        resume(&t);
    }
    Ok(SUCCESS)
}

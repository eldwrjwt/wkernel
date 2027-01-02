use super::{
    Attributes, Blob, Cx, Handler, put, reply,
    rights::{self, NONE, process as right},
    section, thread, usage,
};
use crate::{
    kernel::{self, Plan, Process, RUNNING, kernel, me},
    ob::{self, Object, tables},
    status::*,
    vm::{self, *},
};
use std::sync::{Arc, atomic::Ordering::*};

/// The process a handle is for, which must have the rights `need`.
pub fn target(h: u64, need: u32) -> Result<Arc<Process>> {
    if h as i64 == -1 {
        return Ok(me().clone());
    }
    match ob::get_for(h, need)? {
        Object::Process(p) => Ok(p),
        _ => Err(OBJECT_TYPE_MISMATCH),
    }
}

/// Ends the calling process at once.
#[inline(never)]
pub fn exit(code: u32) -> ! {
    // The process that ends is the thread's own, wherever it is now.
    crate::km::abandon();
    let all = !end(me(), code, true);
    thread::leave(code, all)
}

/// Ends the threads of a process, all or all but the caller. If it is the caller's, waits until
/// they are gone; false if some remain. Threads of another one may need a lock for their end that
/// the caller has, as a driver does.
pub fn end(p: &Process, code: u32, all: bool) -> bool {
    if all {
        let _ = p.ending.compare_exchange(RUNNING, code.into(), AcqRel, Relaxed);
    }
    for round in 0..200 {
        let own = kernel::tid();
        let others: Vec<_> = p.threads().into_iter().filter(|t| t.tid != own).collect();
        others.iter().for_each(|t| t.kill(code));
        // Another one may be ending the process at the same time, and waits for this one.
        if others.is_empty() || kernel::any_thread().is_some_and(|t| t.dying()) {
            return true;
        }
        if round == 20 && !p.is_me() {
            if crate::gpu::owned::has(p.host.load(Acquire)) {
                end_soon(p, code);
            }
            return false;
        }
        // Nobody waits for a library of the host's.
        if all && round >= 20 && others.iter().all(|t| crate::gpu::leave_behind(t)) {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_micros(if round < 20 { 50 } else { 5000 }));
    }
    gap!("threads of process {} do not end", p.pid);
    false
}

/// Ends a process whose threads may be in a library of the host's, from where they do not return.
/// Those that are not end by themselves.
pub fn end_soon(p: &Process, code: u32) {
    let _ = p.ending.compare_exchange(RUNNING, code.into(), AcqRel, Relaxed);
    p.later(move || {
        kernel::host_thread(1 << 20, move || {
            loop {
                let all = me().threads();
                all.iter().for_each(|t| t.kill(code));
                if all.iter().all(|t| crate::gpu::leave_behind(t)) {
                    // What a process has of drivers ends with a thread of it, and none can do that.
                    if super::thread::spawn_kernel(false, move || super::thread::leave(code, true)).is_err() {
                        crate::km::visit::close();
                        unsafe { libc::syscall(libc::SYS_exit_group, 0) };
                    }
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        });
    });
}

/// Waits until a process has no thread but the caller; false if it takes longer than `ms`.
pub fn alone(p: &Process, ms: u32) -> bool {
    for _ in 0..ms {
        if p.threads().iter().all(|t| t.tid == kernel::tid() || t.outside.load(Acquire) == crate::gpu::LEFT) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    false
}

/// Exchanges thread-local storage in all threads, for a module that is loaded or unloaded.
/// The loader gives one entry for each thread it knows of; which thread gets which does not
/// matter. It finds the old pointer in the entry and frees it.
fn thread_data(cx: &Cx, p: &Process) -> Result<Status> {
    /// ThreadLocalStoragePointer.
    const VECTOR: u64 = 0x58;
    const NARROW_VECTOR: u64 = super::narrow::TEB + 0x2C;
    /// This is about the 32-bit side: pointers in its TEB and in its vectors have half the size.
    const NARROW: u32 = 1;
    const TAKEN: u32 = 2;
    if !p.is_me() {
        return Err(NOT_SUPPORTED);
    }
    // PROCESS_TLS_INFORMATION: flags, operation, entries, index or length of the old vector.
    let [flags, whole, n, index] = cx.at::<[u32; 4]>(2)?;
    if (cx.d(3) as usize) < 16 + 24 * n as usize {
        return Err(INFO_LENGTH_MISMATCH);
    }
    let narrow = flags & NARROW != 0 && super::narrow::here();
    let (vector, size) = if narrow { (NARROW_VECTOR, 4) } else { (VECTOR, 8) };
    let mut entries = (0..u64::from(n)).map(|i| cx.a(2) + 16 + 24 * i);
    for t in p.threads() {
        // A thread without a vector has not got as far as making its own.
        if t.teb == 0 {
            continue;
        }
        let slot = t.teb + vector;
        let old: u64 = unsafe { if narrow { read::<u32>(slot).into() } else { read(slot) } };
        if old == 0 {
            continue;
        }
        let e = entries.next().ok_or(INFO_LENGTH_MISMATCH)?;
        let (new, slot) = (unsafe { read::<u64>(e + 8) }, if whole != 0 { slot } else { old + size * u64::from(index) });
        unsafe {
            if whole != 0 && old != slot {
                vm::copy(new, old, size as usize * index as usize);
            }
            let was = if narrow {
                // Only the loader changes it, for which there is a lock.
                let was = read::<u32>(slot);
                write(slot, new as u32);
                was.into()
            } else {
                vm::swap(slot, new)
            };
            // A pointer to itself stands for no vector.
            write(e + 8, if was == slot { 0 } else { was });
            write(e + 16, u64::from(t.tid));
            write(e, read::<u32>(e) | TAKEN);
        }
    }
    Ok(SUCCESS)
}

pub const TABLE: &[(&str, Handler)] = &[
    ("NtTerminateProcess", |cx| {
        if cx.d(1) != 0 {
            crate::boot::trace_callers(cx.frame.sp());
        }
        if cx.a(0) == 0 {
            // Only the other threads end; the caller goes on to run its exit code. What those held
            // stays locked, so none may follow that does not know of it.
            let p = me();
            let first = p.closing.compare_exchange(RUNNING, cx.d(1).into(), SeqCst, Relaxed).is_ok();
            if !first || p.ending.load(Acquire) != RUNNING {
                super::thread::exit(cx.d(1));
            }
            end(p, cx.d(1), false);
            return Ok(SUCCESS);
        }
        let p = target(cx.a(0), right::TERMINATE)?;
        note!("process {} exits with {:#x}", p.pid, cx.d(1));
        if p.is_me() {
            exit(cx.d(1));
        }
        end(&p, cx.d(1), true);
        Ok(SUCCESS)
    }),
    ("NtOpenProcess", |cx| {
        let pid: u64 = cx.at(3)?;
        let p = tables().processes.get(&(pid as u32)).cloned().ok_or(NO_SUCH_PROCESS)?;
        let flags = Attributes::read(cx.a(2)).flags;
        cx.put(0, ob::process_handle(&p, cx.d(1), flags & 0x202)?);
        Ok(SUCCESS)
    }),
    ("NtGetNextProcess", |cx| {
        let after = if cx.a(0) == 0 { 0 } else { target(cx.a(0), NONE)?.pid };
        let later: Vec<_> = tables().processes.range(after + 1..).map(|p| p.1.clone()).collect();
        // Those that the caller may not have are passed over.
        let h = later.iter().find_map(|p| ob::process_handle(p, cx.d(1), cx.d(2)).ok()).ok_or(NO_MORE_ENTRIES)?;
        cx.put(4, h);
        Ok(SUCCESS)
    }),
    ("NtCreateUserProcess", create),
    ("NtSuspendProcess", |cx| {
        target(cx.a(0), right::SUSPEND_RESUME)?.threads().iter().for_each(|t| _ = thread::suspend(t));
        Ok(SUCCESS)
    }),
    ("NtCreateProcessStateChange", |cx| {
        let p = target(cx.a(3), right::SET_INFORMATION)?;
        super::sync::create(cx, Object::Held("ProcessStateChange", Arc::new(thread::Held::new(p.pid))))
    }),
    ("NtChangeProcessState", |cx| {
        let p = target(cx.a(1), NONE)?;
        thread::change(cx, p.pid, || p.threads())
    }),
    ("NtResumeProcess", |cx| {
        target(cx.a(0), right::SUSPEND_RESUME)?.threads().iter().for_each(|t| _ = thread::resume(t));
        Ok(SUCCESS)
    }),
    ("NtSetInformationProcess", |cx| {
        let need = match cx.d(1) {
            1 => right::SET_QUOTA,
            24 => right::SET_INFORMATION | right::SET_SESSION,
            66 => right::SET_LIMITED,
            _ => right::SET_INFORMATION,
        };
        let p = target(cx.a(0), need)?;
        match cx.d(1) {
            // The port for its errors. The csrss of its session takes the place of that of its maker's.
            8 => {
                super::token::demand_system()?;
                let port = super::alpc::port(cx.at(2)?)?;
                *p.errors.lock() = Some(port);
            }
            // Access token: token and thread handles.
            9 => {
                let t = super::token::get(cx.at(2)?, rights::token::ASSIGN_PRIMARY)?;
                super::token::assignable(&t, false)?;
                *p.token.lock() = t.of_process(p.protection);
            }
            0x23 => return thread_data(cx, &p),
            24 => {
                super::token::demand_system()?;
                p.session.store(cx.at(2)?, Release);
                crate::km::session_changed(&p);
            }
            0x53 if cx.a(0) as i64 == -1 && super::hybrid::translates() => super::hybrid::code_writes(cx.a(2), cx.d(3), false)?,
            29 => {
                super::token::demand(super::token::SE_DEBUG)?;
                p.critical.store(cx.at::<u32>(2)? != 0, Release);
            }
            52 => {
                let [policy, flags]: [u32; 2] = cx.at(2)?;
                if !p.is_me() && policy != super::policy::NO_NEW_CODE {
                    return Err(INVALID_PARAMETER);
                }
                super::policy::set(&p, policy, flags)?;
            }
            c => note!("process information class {c:#x} is ignored"),
        }
        Ok(SUCCESS)
    }),
    ("NtQueryInformationProcess", query),
    ("NtRaiseHardError", |cx| {
        crate::boot::trace_callers(cx.frame.sp());
        let (code, n, mask, p) = (cx.d(0), cx.a(1) & 7, cx.a(2), cx.a(3));
        let text = (0..n).map(|i| {
            let v: u64 = unsafe { read(p + 8 * i) };
            if mask >> i & 1 != 0 { super::ustr(v) } else { format!("{v:#x}") }
        });
        let text = text.collect::<Vec<_>>().join(", ");
        say!("wkernel: hard error {code:#010x} from {}: {text}", me().path);
        cx.put(5, 0u32);
        Ok(SUCCESS)
    }),
];

fn query(cx: &mut Cx) -> Result<Status> {
    let (class, buf, len, ret) = (cx.d(1), cx.a(2), cx.d(3), cx.a(4));
    let need = match class {
        28 => NONE,
        // Debugging, what was done with each handle, how memory is executed, all about its job.
        7 | 30..=32 | 34 | 51 => right::QUERY_INFORMATION,
        36 => right::VM_WRITE,
        58 => right::QUERY_INFORMATION | right::DUP_HANDLE,
        _ => right::QUERY_LIMITED,
    };
    let p = target(cx.a(0), need)?;
    let b = Blob::default();
    let b = match class {
        0 | 0xFFFF => {
            let code = p.exit.load(Acquire);
            let code = if code == RUNNING { 0x103 } else { code as u32 };
            let b = b.d(code).d(0).q(p.peb.load(Acquire));
            let b = b.q(u64::MAX >> (64 - super::sysinfo::processors())).d(8).d(0);
            let b = b.q(p.pid.into()).q(p.parent.into());
            // The extended form is wrapped in its size and flags: protected, for 32 bits, ending, frozen.
            if len == 64 {
                let flags = (p.protection != 0) as u64
                    | ((super::narrow::peb(&p) != 0) as u64) << 1
                    | ((p.exit.load(Acquire) != RUNNING) as u64) << 2
                    | ((p.frozen.load(Acquire) != 0) as u64) << 4;
                let mut e = Blob::default().q(64).0;
                e.extend(b.0);
                e.extend(flags.to_le_bytes());
                Blob(e)
            } else {
                b
            }
        }
        // VM counters.
        3 if !matches!(len, 88 | 96 | 112) => return Err(INFO_LENGTH_MISMATCH),
        3 => {
            let mut b = usage::memory(&p, usage::of_process(&p).faults, &usage::in_memory(&p));
            b.0.truncate(len as usize);
            b
        }
        // Quota limits: none to speak of.
        1 => {
            const MB: u64 = 1 << 20;
            let b = b.q(u64::MAX).q(u64::MAX).q(200 * 1024).q(MB + MB / 2).q(u64::MAX).q(i64::MAX as u64);
            if len >= 0x58 { b.zero(0x58 - 48) } else { b }
        }
        // Times: creation, exit, kernel, user.
        4 => {
            let u = usage::of_process(&p);
            b.q(p.started).q(p.used.lock()[0]).q(u.kernel).q(u.user)
        }
        // Debug port.
        7 => b.q(0),
        // The PEB for 32 bits, if it has one.
        26 => b.q(super::narrow::peb(&p)),
        // csrss accepts new processes from their owner only.
        49 => b.q(p.owner.load(Relaxed).into()),
        // Sequence number: identifiers are never used twice.
        92 => b.q(p.pid.into()),
        30 => return Err(0xC000_0353),
        12 => b.d(0),
        29 => b.d(p.critical.load(Acquire).into()),
        31 => b.d(1),
        18 => b.b(0).b(2),
        20 => b.d(tables().count(p.pid)),
        // The handles, as many as there is room for.
        58 => tables().values(p.pid).into_iter().take(len as usize / 4).fold(b, Blob::d),
        // I/O counters.
        2 if len != 48 => return Err(INFO_LENGTH_MISMATCH),
        2 => usage::transfers(p.transfers.now()),
        // Affinity.
        21 => b.q(u64::MAX >> (64 - super::sysinfo::processors())),
        24 => b.d(p.session.load(Acquire)),
        // Drives: C: only, a fixed disk.
        23 => b.d(1 << 2).zero(2).b(3).zero(29),
        // The system process has a name, but no file that it was started from.
        43 if !p.path.contains('\\') => return Err(UNSUCCESSFUL),
        27 | 43 => {
            let p = if class == 27 {
                p.path.replacen(r"\??\C:", r"\Device\HarddiskVolume1", 1)
            } else {
                p.path.trim_start_matches(r"\??\").into()
            };
            let n = p.encode_utf16().count() as u16 * 2;
            b.w(n).w(n + 2).d(0).q(buf + 16).wide(&p).w(0)
        }
        // Whether it was started from the file whose handle is given. Who asks the user whether a
        // program may have more rights makes sure of it.
        44 => {
            if len != 8 {
                return Err(INFO_LENGTH_MISMATCH);
            }
            let m = super::file::stat(&*crate::ob::file(unsafe { read(buf) })?)?;
            return if p.file == Some(section::key(&m)) { Ok(SUCCESS) } else { Err(UNSUCCESSFUL) };
        }
        // Execute options: NX is on for good.
        34 => b.d(0xD),
        // Drive letters may differ between logon sessions.
        28 => b.d(1),
        36 => b.d(0x5A17_C0DE ^ p.pid),
        37 => section::information(&p.exe),
        // Priorities of I/O and memory.
        33 => b.d(2),
        39 => b.d(5),
        52 => {
            let policy: u32 = unsafe { read(buf) };
            b.d(policy).d(super::policy::get(&p, policy))
        }
        // Power throttling: none, asked for or not.
        77 => b.d(1).d(0).d(0),
        // Protection level, subsystem kind, energy, fault information.
        61 => b.b(p.protection),
        75 => b.d(0),
        // Cycles: in all, and of the threads that run now.
        38 => {
            let n = usage::cycles(p.host.load(Acquire), false);
            b.q(n).q(n)
        }
        60 => {
            let line = command_line(&p)?;
            let n = line.encode_utf16().count() as u16 * 2;
            b.w(n).w(n + 2).d(0).q(buf + 16).wide(&line).w(0)
        }
        // Wx86Information takes no other length, and is 0 for 32-bit programs too.
        19 if len != 4 => return Err(INFO_LENGTH_MISMATCH),
        19 => b.d(0),
        // How its first window is to be shown, and the title for that.
        50 => {
            let (flags, title) = window(&p)?;
            b.d(flags).w(title.encode_utf16().count() as u16 * 2).wide(&title)
        }
        // The groups of processors that it uses: there is one.
        47 if ret == 0 || len & 1 != 0 => return Err(INVALID_PARAMETER),
        47 if len == 0 => {
            put(ret, 2u32);
            return Err(BUFFER_TOO_SMALL);
        }
        47 => b.w(0),
        // PROCESS_COMMIT_RELEASE_INFORMATION: nothing to give back. The question has a version, flags
        // and how much is given back.
        65 if len != 32 => return Err(INFO_LENGTH_MISMATCH),
        65 => {
            let [version, flags, amount @ ..]: [u32; 4] = unsafe { read(buf) };
            if version != 3 {
                return Err(REVISION_MISMATCH);
            }
            if flags & !3 != 0 || amount != [0; 2] {
                return Err(INVALID_PARAMETER);
            }
            unsafe { vm::write(buf, [u64::from(flags & 2) << 32 | 3, 0, 0, 0]) };
            return Ok(SUCCESS);
        }
        // What was done with each handle, which is kept for nobody.
        32 => return Err(INVALID_PARAMETER),
        // How long it has run, in three clocks, and whether it hangs. It is never suspended as a
        // whole, and the machine does not sleep.
        88 => {
            let (now, time) = (kernel::uptime(), crate::fs::nt_time(std::time::SystemTime::now()));
            let end = p.used.lock()[0];
            let since = if end == 0 { 0 } else { time.saturating_sub(end) };
            let age = time.saturating_sub(since).saturating_sub(p.started);
            let over = if end == 0 { 0 } else { now.saturating_sub(since) };
            b.q(now).q(now).q(over).q(age).q(age).q(0).d(u32::from(end != 0) << 9).d(0)
        }
        // Which of the things done to it are logged: none.
        96 => b.d(0),
        64 => return telemetry(&p, buf, len, ret),
        // Information about the silo of the process, which is in none.
        69 => return Err(NO_JOB),
        // NT does not know this one either; the runtime library asks all the same.
        86 => return Err(INVALID_INFO_CLASS),
        c => {
            gap!("NtQueryInformationProcess class {c} length {len:#x}");
            return Err(INVALID_INFO_CLASS);
        }
    };
    reply(buf, len, ret, &b.0)
}

/// There is no job that the process is in.
const NO_JOB: Status = 0xC000_01AE;

fn command_line(p: &Process) -> Result<String> {
    let peb = p.peb.load(Acquire);
    // The system process has none.
    if peb == 0 {
        return Ok(String::new());
    }
    p.run(move || match unsafe { read::<u64>(peb + 0x20) } {
        0 => String::new(),
        parameters => super::ustr(parameters + 0x70),
    })
}

/// What a process was started with for its first window.
fn window(p: &Process) -> Result<(u32, String)> {
    let peb = p.peb.load(Acquire);
    if peb == 0 {
        return Ok((0, String::new()));
    }
    p.run(move || match unsafe { read::<u64>(peb + 0x20) } {
        0 => (0, String::new()),
        parameters => (unsafe { read(parameters + 0xA4) }, super::ustr(parameters + 0xB0)),
    })
}

/// PROCESS_TELEMETRY_ID_INFORMATION: a header with offsets of what follows it. With room for the
/// header only, that is given.
fn telemetry(p: &Process, buf: u64, len: u32, ret: u64) -> Result<Status> {
    const HEADER: u32 = 0x60;
    let user = p.token.lock().user.to_vec();
    let wide = |s: &str| Blob::default().wide(s).w(0).0;
    let image = p.path.replacen(r"\??\C:", r"\Device\HarddiskVolume1", 1);
    let parts = [user, wide(&image), wide(""), wide(""), wide(&command_line(p)?)];
    let all = HEADER + parts.iter().map(|p| p.len() as u32).sum::<u32>();
    // Size, id, start key, times of creation, sequence number, session.
    let b = Blob::default().d(HEADER).d(p.pid).q(p.pid.into()).q(p.started).q(0).q(0);
    let b = b.q(p.pid.into()).q(0).d(p.session.load(Acquire)).d(0).d(p.exe.checksum).d(p.exe.stamp);
    let mut at = HEADER;
    let mut b = parts.iter().fold(b, |b, p| {
        at += p.len() as u32;
        b.d(at - p.len() as u32)
    });
    b.0.resize(HEADER as usize, 0);
    b.0.extend(parts.concat());
    put(ret, all);
    if len < HEADER {
        return Err(INFO_LENGTH_MISMATCH);
    }
    let n = if len < all { HEADER } else { all };
    unsafe { vm::store(buf, &b.0[..n as usize]) };
    Ok(if len < all { BUFFER_OVERFLOW } else { SUCCESS })
}

/// Offsets of the string buffers in RTL_USER_PROCESS_PARAMETERS.
const STRINGS: [u64; 8] = [0x40, 0x58, 0x68, 0x78, 0xB8, 0xC8, 0xD8, 0xE8];

/// Copies process parameters into the calling process, given as they were elsewhere.
fn place(mut block: Vec<u8>, from: u64, env: Vec<u8>, handles: [Option<u64>; 3]) -> Result<u64> {
    let start = align_up(block.len() as u64, 16);
    let base = kernel::vm().alloc(0, start + env.len() as u64, PAGE_READWRITE)?;
    let normal = block[8] & 1 != 0;
    for at in STRINGS {
        let f: &mut [u8; 8] = block[at as usize..].first_chunk_mut().ok_or(INVALID_PARAMETER)?;
        let p = u64::from_le_bytes(*f);
        if p != 0 {
            *f = if normal { p.wrapping_sub(from).wrapping_add(base) } else { p + base }.to_le_bytes();
        }
    }
    block[8] |= 1;
    block[0x80..0x88].copy_from_slice(&(base + start).to_le_bytes());
    for (i, h) in handles.into_iter().enumerate() {
        if let Some(h) = h {
            block[0x20 + 8 * i..0x28 + 8 * i].copy_from_slice(&h.to_le_bytes());
        }
    }
    unsafe {
        vm::store(base, &block);
        vm::store(base + start, &env);
    }
    Ok(base)
}

/// Process parameters and their environment, to be built up again in a new process.
fn captured(params: u64) -> Result<(Vec<u8>, Vec<u8>)> {
    let (max, used): (u32, u32) = unsafe { (read(params), read(params + 4)) };
    let bytes = |p: u64, n: u64| unsafe { vm::bytes(p, n as usize) };
    let block = bytes(params, u64::from(max.max(used)));
    if block.len() < 0x400 {
        return Err(INVALID_PARAMETER);
    }
    let (env, env_size): (u64, u64) = unsafe { (read(params + 0x80), read(params + 0x3F0)) };
    Ok((block, if env == 0 { vec![0; 4] } else { bytes(env, env_size) }))
}

/// Starts a console host for the caller, which gets the `server` end of the console and
/// finds the handle in its command line. The caller has left room for that.
pub fn start_console_host(params: u64, server: ob::Handle) -> Result<u32> {
    let image = r"\SystemRoot\System32\Conhost.exe";
    let host = crate::fs::resolve(image)?;
    let exe = section::image(&host)?;
    let (block, env) = captured(params)?;
    let token = Arc::new(me().token.lock().copy(1, 0));
    let session = token.state.lock().session;
    let plan = Plan {
        host,
        path: image.into(),
        exe: exe.pe.clone(),
        file: exe.key(),
        parent: Some(me().clone()),
        inherit: false,
        system: false,
        suspended: true,
        session,
        protection: 0,
        token,
        policies: Default::default(),
        params: Box::new(move || place(block, params, env, [None; 3])),
    };
    let (p, t) = kernel::spawn(plan)?;
    let own = tables().give(p.pid, server);
    let line: Vec<u16> = format!("{} {own:#x}\0", super::ustr(params + 0x60)).encode_utf16().collect();
    let peb = p.peb.load(Acquire);
    let fits = p.run(move || unsafe {
        let at = read::<u64>(peb + 0x20) + 0x70;
        let (room, text): (u16, u64) = (read(at + 2), read(at + 8));
        let fits = text != 0 && line.len() * 2 <= usize::from(room);
        if fits {
            vm::store(text, &line);
            write(at, line.len() as u16 * 2 - 2);
        }
        fits
    })?;
    if !fits {
        end(&p, BUFFER_TOO_SMALL, true);
        return Err(BUFFER_TOO_SMALL);
    }
    note!("console host {} for {}", p.pid, me().pid);
    thread::resume(&t);
    Ok(p.pid)
}

fn create(cx: &mut Cx) -> Result<Status> {
    let (pflags, tflags, params, info) = (cx.d(6), cx.d(7), cx.a(8), cx.a(9));
    let mut image = super::ustr(params + 0x60);
    let mut token = None;
    let mut parent = me().clone();
    let (mut client, mut teb_out, mut image_out, mut std_info) = (0, 0, 0, 0u32);
    let mut protection = 0;
    let mut only: Option<Vec<u64>> = None;
    let mut jobs: Vec<u64> = vec![];
    let mut machine = None;
    let (mut policies, mut restricts) = (vec![], 0);
    let list = cx.a(10);
    if list != 0 {
        let end = list + unsafe { read::<u64>(list) };
        let mut at = list + 8;
        while at + 32 <= end {
            let [attr, size, value, _] = unsafe { read::<[u64; 4]>(at) };
            match attr & 0xFFFF {
                0 => parent = target(value, right::CREATE_PROCESS)?,
                2 => {
                    let t = super::token::get(value, rights::token::ASSIGN_PRIMARY)?;
                    super::token::assignable(&t, true)?;
                    token = Some(t);
                }
                3 => client = value,
                4 => teb_out = value,
                5 => {
                    let w = unsafe { vm::elements::<u16>(value, size as usize / 2) };
                    image = String::from_utf16_lossy(&w);
                }
                6 => image_out = value,
                10 => std_info = unsafe { read(value) },
                11 => {
                    only = Some((0..size / 8).map(|i| unsafe { read(value + 8 * i) }).collect());
                }
                17 => protection = value as u8,
                19 => jobs = (0..size / 8).map(|i| unsafe { read(value + 8 * i) }).collect(),
                28 => machine = Some(value as u16),
                16 => policies = unsafe { vm::elements(value, size as usize / 8) },
                20 if size == 4 => restricts = unsafe { read::<u32>(value) },
                // What all apps may have, which calls for windows it may make, and names of its own.
                a @ (21 | 22 | 24) => gap!("limit {a} for a new process, {value:#x}+{size:#x}, does not hold"),
                a => note!("process attribute {a} {value:#x}+{size:#x}"),
            }
            at += 32;
        }
    }
    note!("image {image} flags {pflags:#x} {tflags:#x}");
    note!("command {}", super::ustr(params + 0x70));
    const BREAKAWAY: u32 = 1;
    let token = token.unwrap_or_else(|| parent.token.lock().clone());
    super::policy::admit_child(&token)?;
    let job = super::job::inherited(&parent, pflags & BREAKAWAY != 0)?;
    super::file_security::pass(&image, "")?;
    let host = crate::fs::resolve(&image)?;
    if let Ok(m) = host.metadata() {
        super::file_security::admit(&host, &m, rights::SYNCHRONIZE | rights::file::EXECUTE, Default::default())?;
    }
    // PS_CREATE_INFO as it came, WriteOutputOnExit. Who does not ask does not close the handles.
    let tells = info != 0 && unsafe { read::<u32>(info + 0x10) } & 1 != 0;
    let exe = match section::image(&host) {
        // Whether it is a command file is asked only if the file could be opened.
        Err(INVALID_IMAGE_NOT_MZ) if tells => {
            let (file, _) = section::open_program(&image, &host)?;
            unsafe {
                // PsCreateFailOnSectionCreate
                write(info + 0x08, 2u32);
                write(info + 0x10, file);
            }
            return Err(INVALID_IMAGE_NOT_MZ);
        }
        r => r?,
    };
    if !super::narrow::runs(&exe.pe) {
        return Err(INVALID_IMAGE_WIN_16);
    }
    // A program for more than one machine is for that of the system, if nobody asks for another.
    let program = match machine {
        Some(m) if m != exe.pe.machine => {
            let other = if super::hybrid::machine() == machine { exe.translated()? } else { None };
            other.filter(|o| o.pe.machine == m).ok_or(INVALID_IMAGE_WIN_16)?.pe.clone()
        }
        _ => exe.pe.clone(),
    };
    if exe.pe.characteristics & 0x2000 != 0 {
        return Err(INVALID_IMAGE_FORMAT);
    }
    let (block, env) = captured(params)?;
    let inherit = pflags & 4 != 0;
    // Standard handles that are not inherited are duplicated for console programs.
    let mut standard = [None; 3];
    let mut gifts = vec![];
    if !inherit && std_info & 3 != 0 && exe.pe.subsystem == 3 {
        let mut t = tables();
        for i in 0..3u64 {
            let h: u64 = unsafe { read(params + 0x20 + 8 * i) };
            if let Ok(own) = t.handle(crate::ob::holder(), h) {
                t.hold(own.id);
                gifts.push((i as usize, own));
            }
        }
    }
    for (n, (i, _)) in gifts.iter().enumerate() {
        standard[*i] = Some(4 * (n as u64 + 1));
    }
    // The console goes to the new process whether or not its handle is inheritable.
    let console = {
        let mut t = tables();
        let h = t.handle(crate::ob::holder(), unsafe { read(params + 0x10) }).ok();
        let h = h.filter(|h| matches!(t.object(h.id), Object::Console(_)) && !(inherit && h.flags & 2 != 0));
        h.inspect(|h| t.hold(h.id))
    };
    // Each process has a token of its own.
    let token = Arc::new(token.of_new_process(protection));
    super::policy::restrict_children(&token, restricts);
    const CREATE_SESSION: u32 = 0x80;
    if pflags & CREATE_SESSION != 0 {
        let n = kernel().next_session.fetch_add(1, Relaxed);
        token.state.lock().session = n;
        tables().found(Object::Opaque("Session"), &format!(r"\KernelObjects\Session{n}"));
    }
    let session = token.state.lock().session;
    let policies = super::policy::Policies::of_new_process(&policies, &parent, &program);
    let plan = Plan {
        host,
        path: image.clone(),
        exe: program,
        file: exe.key(),
        parent: Some(parent.clone()),
        inherit,
        system: false,
        suspended: true,
        session,
        protection,
        token,
        policies,
        params: Box::new(move || place(block, params, env, standard)),
    };
    let (p, t) = kernel::spawn(plan)?;
    super::job::enter(&p, job, &jobs).inspect_err(|e| _ = end(&p, *e, true))?;
    {
        let mut g = tables();
        for (_, h) in gifts {
            g.give(p.pid, h);
            g.unref(h.id);
        }
        if let Some(keep) = only {
            g.keep_only(p.pid, &keep);
        }
    }
    if let Some(h) = console {
        let mut g = tables();
        let own = g.give(p.pid, h);
        g.unref(h.id);
        drop(g);
        let peb = p.peb.load(Acquire);
        let other = super::narrow::peb(&p);
        p.run(move || unsafe {
            write(read::<u64>(peb + 0x20) + 0x10, own);
            if other != 0 {
                write(u64::from(read::<u32>(other + 0x10)) + super::narrow::CONSOLE, own as u32);
            }
        })?;
    }
    for (i, kind, id) in [(4, "Process", p.id.get()), (5, "Thread", t.id.get())] {
        let given = Attributes::read(cx.a(i)).security;
        if given != 0 {
            let token = p.token.lock().clone();
            let level = token.state.lock().integrity();
            let d = super::security::of_subject(kind, given, &token, level);
            *tables().security(*id.unwrap()) = Some(d);
        }
    }
    let flags = |i| Attributes::read(cx.a(i)).handle();
    let process = ob::give_held(*p.id.get().unwrap(), cx.d(2), flags(4));
    let first = ob::give_held(*t.id.get().unwrap(), cx.d(3), flags(5));
    cx.put(0, process);
    cx.put(1, first);
    put(client, [u64::from(p.pid), u64::from(t.tid)]);
    put(teb_out, t.teb);
    if image_out != 0 {
        let b = section::information(&exe.pe).0;
        unsafe { vm::store(image_out, &b) };
    }
    if tells {
        let peb = p.peb.load(Acquire);
        let (file, section) = section::open_image(&image, &exe)?;
        // The side-by-side assemblies that the program wants are in its manifest.
        const MANIFEST: u32 = 24;
        let pe = exe.pe.clone();
        let other = super::narrow::peb(&p);
        let (params, others, manifest) = p.run(move || unsafe {
            let base: u64 = read(peb + 0x10);
            let found = pe.resources().and_then(|(at, n)| pe.resource(vm::slice(base + u64::from(at), n as usize), MANIFEST, 1));
            let others = if other == 0 { 0 } else { read::<u32>(other + 0x10) };
            (read::<u64>(peb + 0x20), others, found.map(|(at, size)| (base + u64::from(at), size)))
        })?;
        const MANIFEST_DETECTED: u32 = 8;
        // The program's file is one for another machine, but the process is not.
        const ADDRESS_SPACE_OVERRIDE: u32 = 2;
        let flags = if manifest.is_some() { MANIFEST_DETECTED } else { 0 } | if exe.pe.any_cpu() { ADDRESS_SPACE_OVERRIDE } else { 0 };
        let (at, size) = manifest.unwrap_or_default();
        unsafe {
            // PsCreateSuccess
            write(info + 0x08, 6u32);
            write(info + 0x10, flags);
            write(info + 0x18, [file, section, params]);
            write(info + 0x30, [others, 1]);
            write(info + 0x38, [peb, other, at, u64::from(size)]);
        }
    }
    note!("process {} thread {} of {image}", p.pid, t.tid);
    crate::clock::tell(|| format!("process {:x} starts: {}", p.pid, super::ustr(params + 0x70)));
    if tflags & 1 == 0 {
        thread::resume(&t);
    }
    Ok(SUCCESS)
}

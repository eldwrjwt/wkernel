//! Jobs: groups of processes that are counted, told of and ended together.
//!
//! Limits on the number of processes, breaking away and the end with the last handle hold;
//! those on time, memory and scheduling are kept for who asks, but do not.
use super::{
    Blob, Cx, Handler, process, reply,
    rights::{self, job as right},
    sync, usage,
};
use crate::{
    kernel::{Process, host_thread, kernel, me},
    ob::{self, ObjId, Object, Tables, tables},
    status::*,
    vm,
};
use std::{
    collections::BTreeMap,
    sync::Arc,
};

const IN_JOB: Status = 0x124;
const NOT_IN_JOB: Status = 0x123;
const QUOTA_EXCEEDED: Status = 0xC000_0044;

// Limit flags.
const ACTIVE_PROCESS: u32 = 8;
const BREAKAWAY_OK: u32 = 0x800;
const SILENT_BREAKAWAY: u32 = 0x1000;
const KILL_ON_CLOSE: u32 = 0x2000;
/// Times, memory and working set.
const NOT_HELD: u32 = 1 | 2 | 4 | 0x100 | 0x200;

// What a port is told.
const TOO_MANY: u64 = 3;
const NONE_LEFT: u64 = 4;
const JOINED: u64 = 6;
const EXITED: u64 = 7;
const CRASHED: u64 = 8;

/// Size of JOBOBJECT_BASIC_LIMIT_INFORMATION and of the extended form.
const BASIC: usize = 0x40;
const EXTENDED: usize = 0x90;

#[derive(Default)]
pub struct Job(crate::lock::Mutex<State>);

/// Locked after the tables.
struct State {
    limits: [u8; EXTENDED],
    ui: u32,
    /// Whether its processes are to give way to others.
    background: bool,
    /// Processes in it and in jobs within it.
    members: BTreeMap<u32, Arc<Process>>,
    total: u32,
    terminated: u32,
    /// Kernel and user time of those that have ended.
    times: [u64; 2],
    /// Who is told, and the key for it. This and `parent` hold their objects.
    port: Option<(ObjId, u64)>,
    parent: Option<ObjId>,
}
impl Default for State {
    fn default() -> Self {
        State {
            limits: [0; EXTENDED],
            ui: 0,
            background: false,
            members: BTreeMap::new(),
            total: 0,
            terminated: 0,
            times: [0; 2],
            port: None,
            parent: None,
        }
    }
}
impl State {
    fn word(&self, at: usize) -> u32 {
        u32::from_le_bytes(*self.limits[at..].first_chunk().unwrap())
    }
    fn flags(&self) -> u32 {
        self.word(0x10)
    }
    fn full(&self) -> bool {
        self.flags() & ACTIVE_PROCESS != 0 && self.members.len() as u32 >= self.word(0x28)
    }
}

fn of(t: &mut Tables, id: ObjId) -> Arc<Job> {
    match t.object(id) {
        Object::Job(j) => j.clone(),
        _ => unreachable!("held as a job"),
    }
}
/// A job and all it is within.
fn chain(t: &mut Tables, id: ObjId) -> Vec<(ObjId, Arc<Job>)> {
    let mut all = vec![];
    let mut next = Some(id);
    while let Some(id) = next {
        let j = of(t, id);
        next = j.0.lock().parent;
        all.push((id, j));
    }
    all
}
fn tell(t: &mut Tables, j: &Job, what: u64, pid: u32) {
    let port = j.0.lock().port;
    if let Some((port, key)) = port {
        t.post(port, [key, pid.into(), 0, what]);
    }
}

/// Puts a process into a job; if it is in one already, that has to be around the new one.
fn join(t: &mut Tables, p: &Arc<Process>, id: ObjId) -> Result<()> {
    if !p.alive() {
        return Err(PROCESS_IS_TERMINATING);
    }
    let old = *p.job.lock();
    let all = chain(t, id);
    let around = old.and_then(|o| all.iter().position(|(i, _)| *i == o));
    let mut nest = None;
    let new = match (old, around) {
        (None, _) => &all[..],
        (Some(_), Some(n)) => &all[..n],
        // An unused one goes into the job of its first process.
        (Some(o), None) => {
            let s = all[0].1.0.lock();
            if s.total != 0 || s.parent.is_some() {
                return Err(ACCESS_DENIED);
            }
            nest = Some(o);
            &all[..1]
        }
    };
    if let Some((_, j)) = new.iter().find(|(_, j)| j.0.lock().full()) {
        tell(t, j, TOO_MANY, p.pid);
        return Err(QUOTA_EXCEEDED);
    }
    if new.is_empty() {
        return Ok(());
    }
    if let Some(o) = nest {
        t.hold(o);
        all[0].1.0.lock().parent = Some(o);
    }
    for (_, j) in new {
        {
            let mut s = j.0.lock();
            s.members.insert(p.pid, p.clone());
            s.total += 1;
        }
        tell(t, j, JOINED, p.pid);
    }
    t.hold(id);
    *p.job.lock() = Some(id);
    if let Some(o) = old {
        t.unref(o);
    }
    Ok(())
}

/// A job that stays as long as this does. Not to be let go of with the tables locked.
pub struct Held(ObjId);
impl Drop for Held {
    fn drop(&mut self) {
        tables().unref(self.0);
    }
}

/// The job for a child of `parent`. A child that is to break away leaves all jobs that let it.
pub fn inherited(parent: &Process, away: bool) -> Result<Option<Held>> {
    let mut t = tables();
    let Some(id) = *parent.job.lock() else { return Ok(None) };
    for (i, (id, j)) in chain(&mut t, id).into_iter().enumerate() {
        let f = j.0.lock().flags();
        if f & SILENT_BREAKAWAY == 0 && !(away && f & BREAKAWAY_OK != 0) {
            if away && i == 0 {
                return Err(ACCESS_DENIED);
            }
            t.hold(id);
            return Ok(Some(Held(id)));
        }
    }
    Ok(None)
}

/// Puts a new process into the job it inherits and then into those its maker lists.
pub fn enter(p: &Arc<Process>, inherited: Option<Held>, list: &[u64]) -> Result<()> {
    let mut t = tables();
    let list = list.iter().map(|&h| target(&mut t, h, right::ASSIGN_PROCESS)).collect::<Result<Vec<_>>>()?;
    inherited.iter().map(|h| h.0).chain(list).try_for_each(|id| join(&mut t, p, id))
}

/// A process has ended.
pub fn left(t: &mut Tables, p: &Process, code: u32) {
    let Some(id) = p.job.lock().take() else { return };
    let [_, kernel, user] = *p.used.lock();
    for (_, j) in chain(t, id) {
        let none = {
            let mut s = j.0.lock();
            s.members.remove(&p.pid);
            s.times[0] += kernel;
            s.times[1] += user;
            s.members.is_empty()
        };
        // The codes of errors are those of exceptions that nobody handled.
        tell(t, &j, if code >> 28 == 0xC { CRASHED } else { EXITED }, p.pid);
        if none {
            tell(t, &j, NONE_LEFT, 0);
        }
    }
    t.unref(id);
}

/// The last handle is gone.
pub fn closed(j: &Arc<Job>) {
    if j.0.lock().flags() & KILL_ON_CLOSE == 0 {
        return;
    }
    let j = j.clone();
    // The first process is there until the end, but must not wait.
    kernel().later(move || _ = host_thread(1 << 20, move || terminate(&j, 0)));
}
/// The object is gone.
pub fn freed(t: &mut Tables, j: &Job) {
    let (port, parent) = {
        let mut s = j.0.lock();
        (s.port.take(), s.parent.take())
    };
    port.map(|p| p.0).into_iter().chain(parent).for_each(|o| t.unref(o));
}

/// Ends all processes in a job, the caller last.
fn terminate(j: &Job, code: u32) {
    let all: Vec<_> = {
        let mut s = j.0.lock();
        s.terminated += s.members.len() as u32;
        s.members.values().cloned().collect()
    };
    note!("{} processes of a job end with {code:#x}", all.len());
    let (own, others): (Vec<_>, Vec<_>) = all.into_iter().partition(|p| p.is_me());
    others.iter().for_each(|p| _ = process::end(p, code, true));
    if !own.is_empty() {
        process::exit(code);
    }
}

/// The job that a handle stands for; it lasts as long as the lock is held.
fn target(t: &mut Tables, h: u64, need: u32) -> Result<ObjId> {
    let id = t.find(h, need)?;
    if matches!(t.object(id), Object::Job(_)) { Ok(id) } else { Err(OBJECT_TYPE_MISMATCH) }
}
fn get(h: u64, need: u32) -> Result<Arc<Job>> {
    match ob::get_for(h, need)? {
        Object::Job(j) => Ok(j),
        _ => Err(OBJECT_TYPE_MISMATCH),
    }
}

fn query(cx: &mut Cx) -> Result<Status> {
    let (class, buf, len, ret) = (cx.d(1), cx.a(2), cx.d(3), cx.a(4));
    let j = match cx.a(0) {
        // The caller's own.
        0 => {
            let mut t = tables();
            let id = me().job.lock().ok_or(ACCESS_DENIED)?;
            of(&mut t, id)
        }
        h => get(h, right::QUERY)?,
    };
    let b = Blob::default();
    let b = match class {
        // Accounting; with that of input and output.
        1 | 8 => {
            let (live, times, total, terminated) = {
                let s = j.0.lock();
                (s.members.values().cloned().collect::<Vec<_>>(), s.times, s.total, s.terminated)
            };
            let u = live.iter().map(|p| usage::of_process(p)).fold((times, 0), |(t, f), u| {
                ([t[0] + u.kernel, t[1] + u.user], f + u.faults)
            });
            let ([kernel, user], faults) = u;
            let b = b.q(user).q(kernel).q(user).q(kernel).d(faults).d(total).d(live.len() as u32).d(terminated);
            if class == 8 { b.zero(48) } else { b }
        }
        2 => Blob(j.0.lock().limits[..BASIC].to_vec()),
        9 => Blob(j.0.lock().limits.to_vec()),
        // The ids: how many there are, how many follow.
        3 => {
            let all: Vec<_> = j.0.lock().members.keys().copied().collect();
            let room = (len as usize).checked_sub(8).ok_or(INFO_LENGTH_MISMATCH)? / 8;
            let n = room.min(all.len());
            let b = all[..n].iter().fold(b.d(all.len() as u32).d(n as u32), |b, p| b.q((*p).into()));
            reply(buf, len, ret, &b.0)?;
            return Ok(if n < all.len() { BUFFER_OVERFLOW } else { SUCCESS });
        }
        4 => b.d(j.0.lock().ui),
        21 => b.b(j.0.lock().background.into()),
        c => {
            gap!("NtQueryInformationJobObject class {c} length {len:#x}");
            return Err(INVALID_INFO_CLASS);
        }
    };
    reply(buf, len, ret, &b.0)
}

fn set(cx: &mut Cx) -> Result<Status> {
    let (j, class, buf, len) = (get(cx.a(0), right::SET_ATTRIBUTES)?, cx.d(1), cx.a(2), cx.d(3) as usize);
    let size = match class {
        2 => BASIC,
        9 => EXTENDED,
        4 => 4,
        7 => 16,
        21 => 1,
        c => {
            gap!("NtSetInformationJobObject class {c} length {len:#x}");
            return Err(INVALID_INFO_CLASS);
        }
    };
    if len != size {
        return Err(INFO_LENGTH_MISMATCH);
    }
    match class {
        4 => {
            let ui = cx.at(2)?;
            j.0.lock().ui = ui;
        }
        21 => {
            let on = cx.at::<u8>(2)? != 0;
            j.0.lock().background = on;
            note!("a job in the background: {on}");
        }
        // The port and the key for it.
        7 => {
            let [key, port] = cx.at::<[u64; 2]>(2)?;
            let mut t = tables();
            let new = match port {
                0 => None,
                h => {
                    let id = t.find(h, rights::state::MODIFY)?;
                    if !matches!(t.object(id), Object::Completion(_)) {
                        return Err(OBJECT_TYPE_MISMATCH);
                    }
                    t.hold(id);
                    Some((id, key))
                }
            };
            let (old, pids) = {
                let mut s = j.0.lock();
                (std::mem::replace(&mut s.port, new), s.members.keys().copied().collect::<Vec<_>>())
            };
            old.into_iter().for_each(|(o, _)| t.unref(o));
            pids.into_iter().for_each(|p| tell(&mut t, &j, JOINED, p));
        }
        _ => {
            let new = unsafe { vm::bytes(buf, size) };
            let mut s = j.0.lock();
            s.limits[..size].copy_from_slice(&new);
            if s.flags() & NOT_HELD != 0 {
                note!("limits {:#x} of a job are not held", s.flags() & NOT_HELD);
            }
        }
    }
    Ok(SUCCESS)
}

pub const TABLE: &[(&str, Handler)] = &[
    ("NtCreateJobObject", |cx| sync::create(cx, Object::Job(Arc::default()))),
    ("NtOpenJobObject", |cx| sync::open(cx, "Job")),
    ("NtAssignProcessToJobObject", |cx| {
        let p = process::target(cx.a(1), rights::process::SET_QUOTA | rights::process::TERMINATE)?;
        let mut t = tables();
        let id = target(&mut t, cx.a(0), right::ASSIGN_PROCESS)?;
        join(&mut t, &p, id)?;
        Ok(SUCCESS)
    }),
    ("NtTerminateJobObject", |cx| {
        terminate(&*get(cx.a(0), right::TERMINATE)?, cx.d(1));
        Ok(SUCCESS)
    }),
    // Whether a process is in the job, or without one in any.
    ("NtIsProcessInJob", |cx| {
        let p = process::target(cx.a(0), rights::process::QUERY_LIMITED)?;
        let yes = match cx.a(1) {
            0 => p.job.lock().is_some(),
            h => get(h, right::QUERY)?.0.lock().members.contains_key(&p.pid),
        };
        Ok(if yes { IN_JOB } else { NOT_IN_JOB })
    }),
    ("NtQueryInformationJobObject", query),
    ("NtSetInformationJobObject", set),
];

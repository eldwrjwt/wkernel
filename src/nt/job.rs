//! Jobs: groups of processes that are counted, told of and ended together.
//!
//! Limits on the number of processes, breaking away and the end with the last handle hold, and
//! the processes of a frozen job stand still. Limits on time, memory and scheduling are kept for
//! who asks, but do not hold, and nobody is told when one is reached.
use super::{
    Blob, Cx, Handler, process, reply,
    rights::{self, job as right},
    sync, thread, usage,
};
use crate::{
    km,
    kernel::{Process, host_thread, kernel, me, new_id},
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
/// The same with a limit for all memory.
const EXTENDED2: usize = 0x98;

/// The messages that a port can get, by their bits.
const ALL: u32 = 0x3FFE;

// What JOBOBJECT_FREEZE_INFORMATION changes.
const FREEZE: u32 = 1;
const FILTER: u32 = 2;
const SWAP: u32 = 4;
/// Goes with the freezing: thawing has to name it too.
const APART: u32 = 8;

#[derive(Default)]
pub struct Job(crate::lock::Mutex<State>);

/// Locked after the tables.
struct State {
    limits: [u8; EXTENDED2],
    ui: u32,
    /// Which messages go to the port.
    told: u32,
    /// How many have gone there.
    sent: u64,
    /// The share of the processor, as flags and a value.
    rate: Option<[u32; 2]>,
    /// Whether it is frozen, and with `APART`.
    frozen: Option<bool>,
    /// Whether its memory may go, and what is to wake it while it is frozen.
    swapped: bool,
    wake: [u32; 2],
    /// The name of the notification for that, made for the first who asks.
    channel: u64,
    /// Limits that are to be told of: amounts of input, output, time, and the low and the high
    /// one of memory; then tolerance, interval and flags.
    marks: [u32; 13],
    /// The most memory that it was seen to have.
    peak: u64,
    /// How the use of disks is to be counted, see class 42.
    disks: u32,
    /// Its number, given to the first who asks.
    number: u32,
    /// Whether its processes are to give way to others.
    background: bool,
    /// Processes in it and in jobs within it.
    members: BTreeMap<u32, Arc<Process>>,
    total: u32,
    terminated: u32,
    /// Kernel and user time of those that have ended.
    times: [u64; 2],
    /// What the members that are gone have read, written and so on.
    transfers: [u64; 6],
    /// Who is told, and the key for it. This and `parent` hold their objects.
    port: Option<(ObjId, u64)>,
    parent: Option<ObjId>,
}
impl Default for State {
    fn default() -> Self {
        State {
            limits: [0; EXTENDED2],
            ui: 0,
            told: ALL,
            sent: 0,
            channel: 0,
            marks: [0; 13],
            peak: 0,
            disks: 0,
            number: 0,
            rate: None,
            frozen: None,
            swapped: false,
            wake: [0; 2],
            background: false,
            members: BTreeMap::new(),
            total: 0,
            terminated: 0,
            times: [0; 2],
            transfers: [0; 6],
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
    /// Takes up a JOBOBJECT_FREEZE_INFORMATION, all or nothing. Says whether the processes are
    /// to stop or to go on.
    fn freeze(&mut self, [what, on, high, low]: [u32; 4]) -> Result<Option<bool>> {
        let (freeze, swap, apart) = (on & 0xFF != 0, on & 0xFF00 != 0, what & APART != 0);
        let wrong = what == 0
            || what & !0xF != 0
            || what & (FREEZE | APART) == APART
            || what & FREEZE != 0 && self.frozen != if freeze { None } else { Some(apart) }
            || what & SWAP != 0 && self.swapped == swap;
        if wrong {
            return Err(INVALID_PARAMETER);
        }
        if what & FILTER != 0 {
            self.wake = [high, low];
        }
        if what & SWAP != 0 {
            self.swapped = swap;
        }
        Ok((what & FREEZE != 0).then(|| {
            self.frozen = freeze.then_some(apart);
            freeze
        }))
    }
}

impl Job {
    /// What its processes may not do with windows, as JOB_OBJECT_UILIMIT numbers it.
    pub fn restricts(&self) -> u32 {
        self.0.lock().ui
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
/// The jobs that a process is in, from the inside, and what each does not let it do with windows.
pub fn restricting(t: &mut Tables, p: &Process) -> Vec<(ObjId, u32)> {
    let Some(id) = *p.job.lock() else { return vec![] };
    chain(t, id).iter().map(|(id, j)| (*id, j.restricts())).collect()
}
/// Has a job restrict from now on what its processes do with windows.
pub fn restrict(id: ObjId, ui: u32) -> Result<()> {
    if ui & !0x1FF != 0 {
        return Err(INVALID_PARAMETER);
    }
    let (old, body) = {
        let mut t = tables();
        let old = std::mem::replace(&mut of(&mut t, id).0.lock().ui, ui);
        (old, t.body(id))
    };
    if old | ui != 0 { km::tell_job(body, km::RESTRICTS, ui.into()) } else { Ok(()) }
}
fn tell(t: &mut Tables, j: &Job, what: u64, pid: u32) {
    let (port, told) = {
        let mut s = j.0.lock();
        let told = s.told & 1 << what != 0;
        s.sent += u64::from(told && s.port.is_some());
        (s.port, told)
    };
    if let (Some((port, key)), true) = (port, told) {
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
            if s.frozen.is_some() {
                thread::freeze(t, p, true);
            }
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
            s.transfers.iter_mut().zip(p.transfers.now()).for_each(|(all, n)| *all += n);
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

/// Checks a JOBOBJECT_NOTIFICATION_LIMIT_INFORMATION in its form with two limits of memory. What
/// has no flag is 0.
fn marks(mut m: [u32; 13]) -> Result<[u32; 13]> {
    const LOW: u32 = 0x8000;
    const MEMORY: u32 = 0x200;
    const RATE: u32 = 0x40000;
    const PAGE: u64 = 0x1000;
    // Limits of the use of the disk and the network, 0x200000, are for other forms too.
    const KNOWN: u32 = 0x278204;
    let flags = m[12];
    let mut good = flags & !KNOWN == 0;
    for (i, flag, least) in [(0, 0x10000, 1), (1, 0x20000, 1), (2, 4, 1), (3, LOW, PAGE), (4, MEMORY, PAGE)] {
        let pair = &mut m[2 * i..2 * i + 2];
        if flags & flag == 0 {
            pair.fill(0);
        }
        good &= flags & flag == 0 || u64::from(pair[1]) << 32 | u64::from(pair[0]) >= least;
    }
    let memory = |i: usize| u64::from(m[i + 1]) << 32 | u64::from(m[i]);
    good &= flags & MEMORY == 0 || memory(8) >= memory(6);
    if flags & RATE == 0 {
        m[10..12].fill(0);
    } else {
        good &= m[10..12].iter().all(|v| (1..=3).contains(v));
    }
    if good { Ok(m) } else { Err(INVALID_PARAMETER) }
}

/// Checks a share of the processor: a weight, a part of 10000 or a range of them.
fn rate(flags: u32, value: u32, had: bool) -> Result<Option<[u32; 2]>> {
    const ON: u32 = 1;
    const WEIGHT: u32 = 2;
    const CAP: u32 = 4;
    const RANGE: u32 = 0x10;
    let (least, most) = (value & 0xFFFF, value >> 16);
    let good = flags & !0x3F == 0
        && match flags & (WEIGHT | RANGE) {
            _ if flags & ON == 0 => had,
            0 => (1..=10000).contains(&value),
            WEIGHT => (1..=9).contains(&value),
            RANGE => flags & CAP == 0 && least >= 1 && least <= most && most <= 10000,
            _ => false,
        };
    if good { Ok((flags & ON != 0).then_some([flags, value])) } else { Err(INVALID_PARAMETER) }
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
        1 | 8 | 19 => {
            let (live, times, total, terminated, gone) = {
                let s = j.0.lock();
                (s.members.values().cloned().collect::<Vec<_>>(), s.times, s.total, s.terminated, s.transfers)
            };
            let u = live.iter().map(|p| usage::of_process(p)).fold((times, 0), |(t, f), u| {
                ([t[0] + u.kernel, t[1] + u.user], f + u.faults)
            });
            let ([kernel, user], faults) = u;
            let b = b.q(user).q(kernel).q(user).q(kernel).d(faults).d(total).d(live.len() as u32).d(terminated);
            if class == 1 {
                b
            } else {
                let all = live.iter().map(|p| p.transfers.now()).fold(gone, |a, n| std::array::from_fn(|i| a[i] + n[i]));
                let b = all.into_iter().fold(b, Blob::q);
                // The use of the disk and the like are not counted.
                if class == 8 { b } else { b.zero((len as usize).clamp(0x1B0, 0x1D0) - 96) }
            }
        }
        2 => Blob(j.0.lock().limits[..BASIC].to_vec()),
        9 if len as usize == EXTENDED2 => Blob(j.0.lock().limits.to_vec()),
        9 => Blob(j.0.lock().limits[..EXTENDED].to_vec()),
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
        // In the older form there is one limit of memory, and bits for that form only.
        12 => {
            let m = j.0.lock().marks;
            match len {
                0x30 => {
                    let b = m[..6].iter().chain(&m[8..12]).fold(b, |b, v| b.d(*v));
                    b.d(m[12] & 0x70204).d(0)
                }
                _ => m.iter().fold(b, |b, v| b.d(*v)).d(0),
            }
        }
        // Limits that were reached: none that anybody was told of. What is used stands before each.
        13 => {
            let live: Vec<_> = j.0.lock().members.values().cloned().collect();
            let used: Vec<_> = live.iter().map(|p| usage::of_process(p)).collect();
            let s = j.0.lock();
            let time = s.times[1] + used.iter().map(|u| u.user).sum::<u64>();
            let memory: u64 = live.iter().map(|p| usage::in_memory(p).now).sum();
            let limit = |i: usize| u64::from(s.marks[i + 1]) << 32 | u64::from(s.marks[i]);
            let (old, flags) = (len == 0x50, s.marks[12]);
            let b = b.d(if old { flags & 0x70204 } else { flags }).d(0);
            let b = b.q(0).q(limit(0)).q(0).q(limit(2)).q(time).q(limit(4)).q(memory);
            let b = if old { b } else { b.q(limit(6)) };
            b.q(limit(8)).d(s.marks[10]).d(s.marks[10])
        }
        15 => {
            let [flags, value] = j.0.lock().rate.unwrap_or_default();
            b.d(flags).d(value)
        }
        16 => b.d(j.0.lock().told),
        17 => b.q(j.0.lock().sent),
        // The notification, and how often each of seven reasons has woken it: never, see class 18.
        20 => {
            let mut s = j.0.lock();
            if s.channel == 0 {
                s.channel = super::wnf::temporary();
            }
            b.q(s.channel).zero(if len == 0x28 { 0x20 } else { 0x38 })
        }
        18 => {
            let s = j.0.lock();
            let apart = s.frozen == Some(true);
            b.d(if apart { APART } else { 0 })
                .b(s.frozen.is_some().into())
                .b(s.swapped.into())
                .zero(2)
                .d(s.wake[0])
                .d(s.wake[1])
        }
        21 => b.b(j.0.lock().background.into()),
        // Its use of disks: whether it is to be counted, which it is not, and numbers of it.
        42 => b.d(j.0.lock().disks).zero(0x44),
        // Memory: now, the most, and shared, which is charged to nobody.
        28 => {
            let all: Vec<_> = j.0.lock().members.values().cloned().collect();
            let now = all.iter().map(|p| usage::in_memory(p).now).sum();
            let mut s = j.0.lock();
            s.peak = s.peak.max(now);
            let b = b.q(now).q(s.peak);
            if len == 16 { b } else { b.q(0) }
        }
        29 => b.q(0),
        // The ids of a container, which it is none of, and its own.
        30 => {
            let mut s = j.0.lock();
            if s.number == 0 {
                s.number = new_id();
            }
            if len == 16 { b.zero(16) } else { b.zero(32).d(s.number) }
        }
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
        9 if len == EXTENDED2 => len,
        9 => EXTENDED,
        4 | 16 => 4,
        7 | 18 => 16,
        15 => 8,
        21 | 22 | 23 => 1,
        31 => 0x60,
        12 if len == 0x30 => len,
        12 => 0x38,
        25 | 27 => 0,
        42 => 0x48,
        46 => 8,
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
            let ui: u32 = cx.at(2)?;
            let held = {
                let mut t = tables();
                let id = target(&mut t, cx.a(0), rights::NONE)?;
                t.hold(id);
                Held(id)
            };
            restrict(held.0, ui)?;
        }
        21 => {
            let on = cx.at::<u8>(2)? != 0;
            j.0.lock().background = on;
            note!("a job in the background: {on}");
        }
        15 => {
            let [flags, value] = cx.at::<[u32; 2]>(2)?;
            let mut s = j.0.lock();
            s.rate = rate(flags, value, s.rate.is_some())?;
            note!("a job's share of the processor, {flags:#x} {value:#x}, is not held");
        }
        16 => {
            let told = cx.at::<u32>(2)?;
            if told & !ALL != 0 {
                return Err(INVALID_PARAMETER);
            }
            j.0.lock().told = told;
        }
        18 => {
            let new = cx.at::<[u32; 4]>(2)?;
            let mut t = tables();
            let mut s = j.0.lock();
            if let Some(on) = s.freeze(new)? {
                note!("{} processes of a job {}", s.members.len(), if on { "freeze" } else { "thaw" });
                s.members.values().for_each(|p| thread::freeze(&mut t, p, on));
            }
            if new[0] & FILTER != 0 && s.wake != [0; 2] {
                note!("nothing wakes a job by its filter {:x?}", s.wake);
            }
        }
        // Whether it stands back behind others that have a share of the processor too.
        22 => {
            if j.0.lock().rate.is_none() {
                return Err(INVALID_PARAMETER);
            }
            note!("a job with a share of the processor does not stand back");
        }
        // Limits for a disk: numbers, its name, and flags after the length of that.
        31 => {
            let flags = cx.at::<[u32; 10]>(2)?[9];
            if flags & !0xF != 0 {
                return Err(INVALID_PARAMETER);
            }
            note!("limits {flags:#x} on the use of a disk by a job are not held");
        }
        // Timers that stand still with the job: its threads do, its clock goes on.
        23 => {
            if cx.at::<u8>(2)? != 1 {
                return Err(INVALID_PARAMETER);
            }
            note!("a job's timers go on while it is frozen");
        }
        12 => {
            let new = if len == 0x30 {
                let m = cx.at::<[u32; 12]>(2)?;
                if m[10] & !0x70204 != 0 {
                    return Err(INVALID_PARAMETER);
                }
                [m[0], m[1], m[2], m[3], m[4], m[5], 0, 0, m[6], m[7], m[8], m[9], m[10]]
            } else {
                cx.at::<[u32; 13]>(2)?
            };
            let new = marks(new)?;
            j.0.lock().marks = new;
            if new[12] != 0 {
                note!("nobody is told of limits {:#x} of a job", new[12]);
            }
        }
        // It has no end of its time that could have set it.
        25 => {}
        27 => j.0.lock().peak = 0,
        // Whether the use of disks is counted: bit 0 on, bit 1 off.
        42 => {
            let flags = cx.at::<u32>(2)?;
            if flags & !3 != 0 || flags == 0 {
                return Err(INVALID_PARAMETER);
            }
            j.0.lock().disks = flags;
            note!("the use of disks by a job is not counted");
        }
        // How its energy is counted: which of bits 2 and 3 are given, and their values.
        46 => {
            let [given, value] = cx.at::<[u32; 2]>(2)?;
            if given & !0xC != 0 || value & !given != 0 {
                return Err(INVALID_PARAMETER);
            }
            note!("the energy that a job uses is not counted");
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
        if let Some((id, _)) = restricting(&mut t, &p).into_iter().find(|j| j.1 != 0) {
            t.hold(id);
            let (job, process) = (t.body(id), t.body(*p.id.get().unwrap()));
            drop(t);
            let _held = Held(id);
            km::tell_job(job, km::JOINED, process)?;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freezes_once() {
        let mut s = State::default();
        assert_eq!(s.freeze([FILTER, 0, 3, 4]), Ok(None));
        assert_eq!(s.wake, [3, 4]);
        assert_eq!(s.freeze([FREEZE, 0, 0, 0]), Err(INVALID_PARAMETER));
        assert_eq!(s.freeze([FREEZE | SWAP, 0x101, 0, 0]), Ok(Some(true)));
        assert_eq!(s.freeze([FREEZE, 1, 0, 0]), Err(INVALID_PARAMETER));
        // The one part is wrong, so neither counts.
        assert_eq!(s.freeze([FREEZE | SWAP, 0x100, 0, 0]), Err(INVALID_PARAMETER));
        assert_eq!(s.freeze([FREEZE | APART, 0, 0, 0]), Err(INVALID_PARAMETER));
        assert_eq!(s.freeze([FREEZE, 0, 0, 0]), Ok(Some(false)));
        assert!(s.frozen.is_none() && s.swapped && s.wake == [3, 4]);
        for what in [0, 0x10, APART, APART | FILTER] {
            assert_eq!(s.freeze([what, 0, 0, 0]), Err(INVALID_PARAMETER));
        }
    }

    #[test]
    fn limits_to_tell_of() {
        let with = |at: usize, v: u32, flags: u32| {
            let mut m = [0; 13];
            (m[at], m[12]) = (v, flags);
            m
        };
        assert_eq!(marks(with(0, 5, 0)), Ok([0; 13]));
        assert_eq!(marks(with(0, 5, 0x10000)), Ok(with(0, 5, 0x10000)));
        assert_eq!(marks(with(1, 5, 0x20000)), Err(INVALID_PARAMETER));
        assert_eq!(marks(with(8, 0xFFF, 0x200)), Err(INVALID_PARAMETER));
        assert_eq!(marks(with(9, 1, 0x200)), Ok(with(9, 1, 0x200)));
        assert_eq!(marks(with(0, 0, 1)), Err(INVALID_PARAMETER));
        let mut m = with(6, 0x3000, 0x8200);
        m[8] = 0x2000;
        assert_eq!(marks(m), Err(INVALID_PARAMETER));
        m[8] = 0x3000;
        assert_eq!(marks(m), Ok(m));
    }

    #[test]
    fn shares() {
        for (flags, value, good) in [
            (1, 10000, true),
            (1, 0, false),
            (1, 10001, false),
            (3, 9, true),
            (3, 10, false),
            (0x11, 5000 << 16 | 1000, true),
            (0x11, 1000 << 16 | 5000, false),
            (0x13, 5, false),
            (0x15, 5000 << 16 | 1000, false),
            (0x41, 5, false),
        ] {
            assert_eq!(rate(flags, value, false).is_ok(), good, "{flags:#x} {value}");
        }
        assert_eq!(rate(0, 0, true), Ok(None));
        assert_eq!(rate(0, 0, false), Err(INVALID_PARAMETER));
    }
}

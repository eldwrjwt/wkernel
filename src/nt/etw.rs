//! Event tracing. Sessions collect the events of the providers they enable and hand them, a
//! buffer at a time, to the programs that listen or write them to a file.
//!
//! Providers learn from packets queued for their process what is wanted of them, and make no
//! call for other events. Buffers are written once more, into memory of who listens: it frees
//! them by itself.
//!
//! Lock order: the object tables or the registry, then the state here.
use super::{Blob, Cx, Handler, put, registry::registry, token, ustr};
use crate::{
    kernel::{Process, kernel, me, thread, uptime, vm as memory},
    lock::Guard,
    ob::{self, ObjId, Object, Tables, tables},
    status::*,
    vm::{self, read, write},
};
use std::{
    collections::{HashMap, VecDeque},
    fs::File,
    os::unix::fs::FileExt,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering::*},
    },
};
use wk_registry::{Registry, utf16 as key};

type Guid = [u8; 16];

#[derive(Default)]
pub struct State {
    sessions: Vec<Session>,
    providers: Vec<Provider>,
    /// What processes are still to be told, and the event that says so.
    inboxes: HashMap<u32, Inbox>,
}
#[derive(Default)]
struct Inbox {
    /// It has a reference.
    event: Option<ObjId>,
    packets: VecDeque<(ObjId, Vec<u8>)>,
}
struct Provider {
    id: ObjId,
    guid: Guid,
    pid: u32,
    /// What tells the registrations of a process with the same GUID apart; ntdll's own number.
    index: u32,
}

/// What a session wants of a provider.
struct Enable {
    guid: Guid,
    level: u8,
    any: u64,
    all: u64,
    property: u32,
    /// How many descriptors of filters there are, and they.
    filters: (u32, Vec<u8>),
}

/// A program that gets a session's buffers as they fill.
struct Consumer {
    id: ObjId,
    process: Arc<Process>,
    /// Handles of its process.
    gone: u64,
    ready: u64,
    /// Addresses: the list's head and the count of buffers in it.
    head: u64,
    count: u64,
}

/// The file of a session: buffers of one size, the first of which describes the rest.
struct Log {
    file: File,
    /// As it was given; for a session that begins new files there is a place for their number.
    name: String,
    number: u32,
    /// How many buffers it may have; 0 for any number.
    limit: u64,
    /// Where the next one goes.
    at: u64,
}

impl Log {
    /// `limit`: in MB.
    fn create(name: &str, number: u32, limit: u32, size: u32) -> Result<Log> {
        let path = crate::fs::resolve(&format!(r"\??\{}", name.replacen("%d", &number.to_string(), 1)))?;
        let file = File::options().read(true).write(true).create(true).truncate(true).open(path);
        let file = file.map_err(|e| from_errno(e.raw_os_error().unwrap_or(0)))?;
        let limit = (u64::from(limit) << 20) / u64::from(size);
        Ok(Log { file, name: name.into(), number, limit: if limit == 0 { 0 } else { limit.max(2) }, at: 1 })
    }

    /// The first buffer: an event in the old form with a TRACE_LOGFILE_HEADER.
    fn describe(&self, s: &Session) {
        let names: Vec<u8> = [&s.name, &self.name].iter().flat_map(|n| utf16(n)).flat_map(u16::to_le_bytes).collect();
        let time = if s.clock == 2 { s.began[0] } else { s.began[1] };
        let b = Blob::default().w(2).w(0xC002).w((0x138 + names.len()) as u16).w(0).d(s.by[0]).d(s.by[1]).q(time).q(0);
        // The version and its build, how many processors, and the time of a clock tick.
        let b = b.d(s.size).d(0x0501_000A).d(crate::boot::BUILD).d(super::sysinfo::processors()).q(now()[0]).d(156_250);
        // Its largest size in MB; the sizes of a pointer and of what came before.
        let b = b.d((self.limit * u64::from(s.size) >> 20) as u32).d(s.mode).d(s.written).d(1).d(8).d(s.lost).d(0);
        // Pointers to the names mean nothing here, and local time is the universal one.
        let b = b.q(0).q(0).zero(0xB0).q(s.began[0].wrapping_sub(s.began[1])).q(10_000_000);
        let b = b.q(s.began[0]).d(s.clock).d(s.lost_buffers);
        let mut b = [s.header((BUFFER_HEADER + b.0.len() + names.len()) as u32), b.0, names].concat();
        b[0x18..0x20].fill(0);
        // Of the kind that describes the file.
        b[0x34..0x38].copy_from_slice(&[0x21, 0, 4, 0]);
        b.resize((s.size as usize).max(b.len()), 0xFF);
        if let Err(e) = self.file.write_all_at(&b, 0) {
            note!("trace file {}: {e}", self.name);
        }
    }
}
/// The text with its end.
fn utf16(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

struct Session {
    id: u16,
    guid: Guid,
    name: String,
    mode: u32,
    clock: u32,
    /// In bytes.
    size: u32,
    least: u32,
    most: u32,
    /// In seconds or, with `MILLISECONDS`, in those.
    flush: u32,
    age: u32,
    flags: u32,
    enables: Vec<Enable>,
    /// Providers it takes nothing from, enabled or not.
    barred: Vec<Guid>,
    consumers: Vec<Consumer>,
    began: [u64; 2],
    /// The buffer being filled; its header is written when it is done.
    now: Vec<u8>,
    /// When it is passed on even if not full.
    due: u64,
    /// Full ones nobody has come for.
    kept: VecDeque<Vec<u8>>,
    written: u32,
    lost: u32,
    lost_buffers: u32,
    log: Option<Log>,
    /// The thread and process that started it.
    by: [u32; 2],
}

/// The first is that of the kernel's own events.
const SESSIONS: std::ops::Range<u16> = 2..64;
/// Packets that enable a provider.
const SEND: u32 = 3;
const LOGGER: usize = 0xB0;
const PACKET: usize = 0x78;
const BUFFER_HEADER: usize = 0x48;
const EVENT_HEADER: usize = 0x50;

/// EVENT_TRACE_FILE_MODE_*, and sessions within one process.
const CIRCULAR: u32 = 2;
const APPENDS: u32 = 4;
const NEW_FILES: u32 = 8;
const FILES: u32 = 1 | CIRCULAR | APPENDS | NEW_FILES;
/// EVENT_TRACE_USE_MS_FLUSH_TIMER
const MILLISECONDS: u32 = 0x10;
const REAL_TIME: u32 = 0x100;
const IN_MEMORY: u32 = 0x400;
const PRIVATE: u32 = 0x800;

/// EVENT_ENABLE_PROPERTY_*
const WITH_SID: u32 = 1;
const WITH_SESSION: u32 = 2;
const NOT_KEYWORD_0: u32 = 0x10;
const KEYWORD_0: u32 = 0x40;

const INSTANCE_NOT_FOUND: Status = 0xC000_0296;
const GUID_NOT_FOUND: Status = 0xC000_0295;
const SYSTEM_TRACE: Guid = *b"\xad\x4a\x81\x9e\x04\x32\xd2\x11\x9a\x82\x00\x60\x08\xa8\x69\x39";

fn state() -> Guard<'static, State> {
    kernel().trace.lock()
}
fn now() -> [u64; 2] {
    [crate::fs::nt_time(std::time::SystemTime::now()), uptime()]
}

impl Enable {
    fn wants(&self, level: u8, keyword: u64) -> bool {
        let level = self.level == 0 || level <= self.level;
        let any = if self.any == 0 { u64::MAX } else { self.any };
        level
            && match keyword {
                0 => self.property & NOT_KEYWORD_0 == 0,
                k => k & any != 0 && k & self.all == self.all,
            }
    }
}

impl Session {
    fn enabled(&self, guid: &Guid) -> Option<&Enable> {
        self.enables.iter().find(|e| e.guid == *guid).filter(|_| !self.barred.contains(guid))
    }
    /// The time in the clock of the session.
    fn time(&self) -> u64 {
        match self.clock {
            2 => now()[0],
            _ => uptime(),
        }
    }

    /// For how long a buffer may wait for more events: a second unless told.
    fn patience(&self) -> u64 {
        match self.flush {
            0 => 10_000_000,
            n if self.mode & MILLISECONDS != 0 => u64::from(n) * 10_000,
            n => u64::from(n) * 10_000_000,
        }
    }

    /// Appends an event, whose time goes to offset 0x10.
    fn add(&mut self, event: &[u8]) -> Result<()> {
        let size = self.size as usize;
        if BUFFER_HEADER + event.len() > size {
            self.lost += 1;
            return Err(BUFFER_OVERFLOW);
        }
        if self.now.len() + event.len() > size {
            self.pass();
        }
        if self.now.is_empty() {
            self.now.reserve_exact(size);
            self.now.resize(BUFFER_HEADER, 0);
            if self.mode & REAL_TIME != 0 || self.flush != 0 {
                self.due = uptime() + self.patience();
                kernel().ticker.expect(&kernel().trace_due, self.due);
            }
        }
        let at = self.now.len();
        self.now.extend(event);
        let time = self.time();
        self.now[at + 0x10..at + 0x18].copy_from_slice(&time.to_le_bytes());
        self.now.resize(self.now.len().next_multiple_of(8), 0);
        Ok(())
    }

    /// WMI_BUFFER_HEADER
    fn header(&self, used: u32) -> Vec<u8> {
        let b = Blob::default().d(self.size).d(used).d(used).d(0).q(self.time()).q(self.written.into());
        // The clock, which processor, which session, the state, and of what kind it is.
        let b = b.q(self.clock.into()).w(0).w(self.id).d(0).d(used).w(0).w(0);
        b.q(self.began[0]).q(self.began[1]).0
    }

    /// Is done with the buffer being filled.
    fn pass(&mut self) {
        self.due = u64::MAX;
        if self.now.is_empty() {
            return;
        }
        let mut b = std::mem::take(&mut self.now);
        let header = self.header(b.len() as u32);
        b[..BUFFER_HEADER].copy_from_slice(&header);
        self.written += 1;
        if self.log.is_some() {
            self.write(&mut b);
            if self.mode & REAL_TIME == 0 {
                return;
            }
        }
        if self.consumers.is_empty() {
            if self.kept.len() >= self.most as usize {
                self.lost_buffers += 1;
                // A session in memory has the latest events, another one those not yet seen.
                if self.mode & IN_MEMORY == 0 {
                    return;
                }
                self.kept.pop_front();
            }
            self.kept.push_back(b);
            return;
        }
        let (last, others) = self.consumers.split_last().unwrap();
        for c in others {
            c.send(self.size, b.clone());
        }
        last.send(self.size, b);
    }

    /// Writes a buffer to the file, whose end is then filled up.
    fn write(&mut self, b: &mut Vec<u8>) {
        let Some(mut log) = self.log.take() else { return };
        if log.limit != 0 && log.at >= log.limit {
            if self.mode & NEW_FILES != 0 {
                log.describe(self);
                let limit = (log.limit * u64::from(self.size) >> 20) as u32;
                if let Ok(next) = Log::create(&log.name, log.number + 1, limit, self.size) {
                    next.describe(self);
                    log = next;
                }
            } else if self.mode & CIRCULAR != 0 {
                log.at = 1;
            }
        }
        let used = b.len();
        b[0x34] = 0x21;
        b.resize(self.size as usize, 0xFF);
        let full = log.limit != 0 && log.at >= log.limit;
        if !full && log.file.write_all_at(b, log.at * u64::from(self.size)).is_ok() {
            log.at += 1;
        } else {
            self.lost_buffers += 1;
        }
        b.truncate(used);
        self.log = Some(log);
    }

    /// From now on the events go to who listens; the file stays as it is then.
    fn to_real_time(&mut self) -> Result<()> {
        if self.log.is_none() || self.mode & REAL_TIME != 0 {
            return Err(NOT_SUPPORTED);
        }
        self.pass();
        if let Some(l) = self.log.take() {
            l.describe(self);
        }
        self.mode = self.mode & !FILES | REAL_TIME;
        Ok(())
    }

    fn info(&self) -> Vec<u8> {
        let mut b = Blob::default().d(LOGGER as u32).d(0).q(self.id.into()).q(self.began[0]);
        b.0.extend(self.guid);
        // WNODE_FLAG_TRACED_GUID
        let b = b.d(self.clock).d(0x2_0000).d(self.size / 1024).d(self.least).d(self.most);
        let limit = self.log.as_ref().map_or(0, |l| l.limit * u64::from(self.size) >> 20);
        let b = b.d(limit as u32).d(self.mode);
        let b = b.d(self.flush).d(self.flags).d(self.age).zero(8);
        let free = self.least.saturating_sub(self.kept.len() as u32 + 1);
        let b = b.q(0).d(self.least).d(free).d(self.lost).d(self.written).d(self.lost_buffers).d(0).q(0);
        b.zero(0x20).d(self.consumers.len() as u32).zero(12).0
    }
}

impl Consumer {
    fn send(&self, size: u32, b: Vec<u8>) {
        let id = self.id;
        self.process.later(move || {
            let Ok(at) = memory().alloc(0, size.into(), 4) else { return };
            unsafe { vm::store(at, &b) };
            let ready = {
                // While it is known here, so is its memory there.
                let s = state();
                let Some(c) = s.sessions.iter().flat_map(|s| &s.consumers).find(|c| c.id == id) else {
                    drop(s);
                    _ = memory().release(at, 0);
                    return;
                };
                let head = unsafe { &*(c.head as *const AtomicU64) };
                unsafe { &*(c.count as *const AtomicU32) }.fetch_add(1, AcqRel);
                let mut first = head.load(Acquire);
                // Each points to the same place in the next one.
                let link = at + 0x20;
                loop {
                    unsafe { write(link, first) };
                    match head.compare_exchange(first, link, AcqRel, Acquire) {
                        Ok(_) => break,
                        Err(f) => first = f,
                    }
                }
                // Anything else says that the program is still at work on the list.
                if first == 0 { c.ready } else { 0 }
            };
            if ready != 0 {
                signal(ready);
            }
        });
    }
}

/// Sets an event of this process.
fn signal(h: u64) {
    let mut t = tables();
    if let Ok(h) = t.handle(ob::holder(), h) {
        set(&mut t, h.id);
    }
}
fn set(t: &mut Tables, e: ObjId) {
    if let Object::Event { signaled, .. } = t.object(e) {
        *signaled = true;
    }
    t.changed(e);
}

impl State {
    /// By id, name or GUID, whichever WMI_LOGGER_INFORMATION has.
    fn find(&mut self, p: u64) -> Result<usize> {
        let (id, guid, name) = unsafe { (read::<u64>(p + 8) as u16, read::<Guid>(p + 0x18), ustr(p + 0x90)) };
        let known = |s: &Session| match () {
            _ if id != 0 => s.id == id,
            _ if !name.is_empty() => s.name.eq_ignore_ascii_case(&name),
            _ => guid != Guid::default() && s.guid == guid,
        };
        self.sessions.iter().position(known).ok_or(INSTANCE_NOT_FOUND)
    }

    /// TRACE_ENABLE_INFO for a provider: what all sessions together want. `by`: the one whose
    /// wish it is that changed.
    fn wanted(&self, guid: &Guid, by: Option<usize>) -> Option<Vec<u8>> {
        let all = self.sessions.iter().enumerate();
        let all = all.filter_map(|(i, s)| s.enabled(guid).map(|e| (i, s, e)));
        let all: Vec<_> = all.collect();
        let (_, s, e) = all.iter().find(|a| Some(a.0) == by).or(all.first())?;
        let level = if all.iter().any(|a| a.2.level == 0) { 0xFF } else { all.iter().map(|a| a.2.level).max()? };
        let any = all.iter().fold(0, |k, a| k | if a.2.any == 0 { u64::MAX } else { a.2.any });
        let must = all.iter().fold(u64::MAX, |k, a| k & a.2.all);
        let zero = all.iter().any(|a| a.2.property & NOT_KEYWORD_0 == 0);
        let property = all.iter().fold(if zero { KEYWORD_0 } else { 0 }, |p, a| p | a.2.property);
        let b = Blob::default().d(1).b(level).b(0).w(s.id).d(property).d(0).q(any).q(must);
        // For providers of the old kind: the handle of the session with level and flags in it.
        let b = b.w(s.id).b(level).b(0).d(any as u32).d(0).d(e.filters.0);
        Some([b.0, e.filters.1.clone()].concat())
    }

    /// Has the providers with this GUID told of something: an EVENT_TRACE_ENABLE_INFO or what
    /// else a packet may have from offset 0x48. How many there are.
    fn tell(&mut self, t: &mut Tables, guid: &Guid, kind: u32, pid: u32, body: &[u8]) -> usize {
        let to = self.providers.iter().filter(|p| p.guid == *guid && (pid == 0 || p.pid == pid));
        let mut n = 0;
        for p in to {
            let inbox = self.inboxes.entry(p.pid).or_default();
            inbox.packets.push_back((p.id, packet(kind, p.index, p.pid, guid, body)));
            if let Some(e) = inbox.event {
                set(t, e);
            }
            n += 1;
        }
        n
    }
    fn tell_wanted(&mut self, t: &mut Tables, guid: &Guid, by: Option<usize>, pid: u32) {
        let none = || vec![0; PACKET - BUFFER_HEADER];
        let body = self.wanted(guid, by).unwrap_or_else(none);
        self.tell(t, guid, SEND, pid, &body);
    }

    /// The GUIDs of all providers, each once.
    fn guids(&self) -> Vec<Guid> {
        let mut all: Vec<_> = self.providers.iter().map(|p| p.guid).collect();
        all.sort_unstable();
        all.dedup();
        all
    }

    /// TRACE_GUID_INFO: who provides it, each with what the sessions want of it.
    fn describe(&self, guid: &Guid) -> Option<Vec<u8>> {
        let mut enables = Blob::default();
        let mut count = 0;
        for s in &self.sessions {
            for e in s.enables.iter().filter(|e| e.guid == *guid) {
                enables = enables.d(1).b(e.level).b(0).w(s.id).d(e.property).d(0).q(e.any).q(e.all);
                count += 1;
            }
        }
        let of: Vec<_> = self.providers.iter().filter(|p| p.guid == *guid).collect();
        let mut all = Blob::default().d(of.len() as u32).d(0);
        for (i, p) in of.iter().enumerate() {
            let next = if i + 1 < of.len() { 16 + enables.0.len() as u32 } else { 0 };
            all = all.d(next).d(count).d(p.pid).d(0);
            all.0.extend(&enables.0);
        }
        (!of.is_empty()).then_some(all.0)
    }

    fn stop(&mut self, t: &mut Tables, i: usize) {
        let mut s = self.sessions.remove(i);
        s.pass();
        if let Some(l) = &s.log {
            l.describe(&s);
        }
        for c in s.consumers.drain(..) {
            let h = c.gone;
            c.process.later(move || signal(h));
        }
        for e in &s.enables {
            self.tell_wanted(t, &e.guid, None, 0);
        }
    }
}

/// A notification: its kind, size, the registration it is for, process, sender and GUIDs.
fn packet(kind: u32, index: u32, pid: u32, guid: &Guid, body: &[u8]) -> Vec<u8> {
    let from = if crate::kernel::in_guest() { me().pid } else { 0 };
    let b = Blob::default().d(kind).d((BUFFER_HEADER + body.len()) as u32).d(0).d(0).q(0);
    let b = b.q(index.into()).d(pid).d(from);
    [&b.0[..], guid, &[0; 16], body].concat()
}

/// WMI_LOGGER_INFORMATION for the caller, with the texts in the room it has for them.
fn give(s: &Session, p: u64) {
    let info = s.info();
    for (from, to) in [(0, 0x80), (0xA0, LOGGER)] {
        let part = &info[from..to];
        unsafe { vm::store(p + from as u64, &part) };
    }
    for (at, text) in [(0x80, s.log.as_ref().map_or("", |l| &l.name)), (0x90, &s.name[..])] {
        let (room, to): (u16, u64) = unsafe { (read(p + at + 2), read(p + at + 8)) };
        let text = utf16(text);
        if to != 0 && usize::from(room) >= 2 * text.len() {
            unsafe {
                vm::store(to, &text);
                write(p + at, 2 * (text.len() as u16 - 1));
            }
        }
    }
}

/// What a session is to be like; 0 stands for what is usual.
#[derive(Default)]
struct Plan {
    name: String,
    guid: Guid,
    mode: u32,
    clock: u32,
    file: String,
    /// In MB.
    limit: u32,
    /// In KB.
    size: u32,
    least: u32,
    most: u32,
    flush: u32,
    age: u32,
    flags: u32,
}

impl Plan {
    fn possible(&self) -> bool {
        let files = self.mode & FILES;
        let kind = if files == 0 {
            self.mode & (REAL_TIME | IN_MEMORY) != 0
        } else {
            // Nothing adds to a file that is there, or keeps what it has for one until told.
            files & APPENDS == 0 && self.mode & IN_MEMORY == 0 && !self.file.is_empty()
        };
        kind && self.guid != SYSTEM_TRACE && self.mode & PRIVATE == 0
    }
}

impl State {
    fn begin(&mut self, mut p: Plan) -> Result<&mut Session> {
        if !p.possible() {
            gap!("trace session {} of mode {:#x}: not one of these is there", p.name, p.mode);
            return Err(NOT_SUPPORTED);
        }
        if self.sessions.iter().any(|s| s.name.eq_ignore_ascii_case(&p.name) || s.guid == p.guid) {
            return Err(OBJECT_NAME_COLLISION);
        }
        let id = SESSIONS.into_iter().find(|i| self.sessions.iter().all(|s| s.id != *i)).ok_or(NO_MEMORY)?;
        let began = now();
        if p.guid == Guid::default() {
            p.guid[..8].copy_from_slice(&began[0].to_le_bytes());
            p.guid[8..10].copy_from_slice(&id.to_le_bytes());
        }
        let least = p.least.max(2);
        let size = if p.size == 0 { 64 } else { p.size.clamp(4, 16384) } * 1024;
        let log = if p.mode & FILES == 0 { None } else { Some(Log::create(&p.file, 1, p.limit, size)?) };
        let by = if crate::kernel::in_guest() { [thread().tid, me().pid] } else { [0; 2] };
        self.sessions.push(Session {
            id,
            guid: p.guid,
            name: p.name,
            mode: p.mode,
            clock: if p.clock == 2 { 2 } else { 1 },
            size,
            least,
            most: p.most.max(least + 20),
            flush: p.flush,
            age: p.age,
            flags: p.flags,
            enables: vec![],
            barred: vec![],
            consumers: vec![],
            began,
            now: vec![],
            due: u64::MAX,
            kept: VecDeque::new(),
            // The first buffer of a file counts.
            written: log.is_some().into(),
            lost: 0,
            lost_buffers: 0,
            log,
            by,
        });
        let s = self.sessions.last_mut().unwrap();
        if let Some(l) = &s.log {
            l.describe(s);
        }
        Ok(s)
    }
}

fn start(p: u64) -> Result<Status> {
    let d = |at: u64| unsafe { read::<u32>(p + at) };
    let (guid, name): (Guid, _) = unsafe { (read(p + 0x18), ustr(p + 0x90)) };
    note!("trace session {name} mode {:#x} flags {:#x} file {}", d(0x40), d(0x48), ustr(p + 0x80));
    if name.is_empty() {
        return Err(INVALID_PARAMETER);
    }
    let plan = Plan {
        name,
        guid,
        mode: if d(0x40) & (FILES | REAL_TIME | IN_MEMORY) == 0 { d(0x40) | 1 } else { d(0x40) },
        file: ustr(p + 0x80),
        limit: d(0x3C),
        clock: d(0x28),
        size: d(0x30),
        least: d(0x34),
        most: d(0x38),
        flush: d(0x44),
        age: d(0x4C),
        flags: d(0x48),
    };
    give(state().begin(plan)?, p);
    Ok(SUCCESS)
}

/// `{9e814aad-3204-11d2-9a82-006008a86939}`, with or without the braces.
pub fn guid(text: &str) -> Option<Guid> {
    let digits = text.trim_matches(['{', '}']).replace('-', "");
    let n = u128::from_str_radix(&digits, 16).ok().filter(|_| digits.len() == 32)?;
    // The first three numbers are stored from their low end.
    let mut g = n.to_be_bytes();
    g[..4].reverse();
    g[4..6].reverse();
    g[6..8].reverse();
    Some(g)
}

/// Starts the sessions that the registry has for the start of the system, before any provider
/// registers.
pub fn at_boot() {
    let path = key(r"\Registry\Machine\System\CurrentControlSet\Control\WMI\Autologger");
    let mut r = registry();
    let Ok(all) = r.open_key(None, &path, false) else { return };
    let mut others = vec![];
    let names: Vec<_> = (0..).map_while(|i| r.enum_subkey(all, i).ok()).map(|k| k.name).collect();
    for name in names {
        let Ok(k) = r.open_key(Some(all), &name, false) else { continue };
        let data = |r: &Registry, k, name: &str| r.value(k, &key(name)).ok().map(|v| v.data.to_vec());
        // Numbers have 4 or 8 bytes.
        let number = |r: &Registry, k, name: &str| {
            let d = data(r, k, name).unwrap_or_default();
            d.iter().take(8).rev().fold(0u64, |n, b| n << 8 | u64::from(*b))
        };
        if number(&r, k, "Start") == 0 {
            continue;
        }
        let d = |name: &str| number(&r, k, name) as u32;
        let text = data(&r, k, "Guid").unwrap_or_default();
        let text: Vec<u16> = text.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|c| *c != 0).collect();
        let plan = Plan {
            name: String::from_utf16_lossy(&name),
            guid: guid(&String::from_utf16_lossy(&text)).unwrap_or_default(),
            mode: d("LogFileMode"),
            file: String::new(),
            limit: 0,
            clock: d("ClockType"),
            size: d("BufferSize"),
            least: d("MinimumBuffers"),
            most: d("MaximumBuffers"),
            flush: d("FlushTimer"),
            age: 0,
            flags: d("EnableKernelFlags"),
        };
        note!("trace session {} at boot, mode {:#x}", plan.name, plan.mode);
        if !plan.possible() {
            others.push(plan.name);
            continue;
        }
        let mut s = state();
        let Ok(s) = s.begin(plan) else { continue };
        let providers: Vec<_> = (0..).map_while(|i| r.enum_subkey(k, i).ok()).map(|k| k.name).collect();
        for p in providers {
            let (Some(guid), Ok(k)) = (guid(&String::from_utf16_lossy(&p)), r.open_key(Some(k), &p, false)) else { continue };
            if number(&r, k, "Enabled") == 0 {
                continue;
            }
            s.enables.push(Enable {
                guid,
                level: number(&r, k, "EnableLevel") as u8,
                any: number(&r, k, "MatchAnyKeyword"),
                all: number(&r, k, "MatchAllKeyword"),
                property: number(&r, k, "EnableProperty") as u32,
                filters: (0, vec![]),
            });
        }
    }
    if !others.is_empty() {
        gap!("trace sessions at boot that write files: {}", others.join(", "));
    }
}

/// Stops, asks about, changes or flushes a session, or ends its file.
fn control(code: u32, p: u64) -> Result<Status> {
    let mut t = tables();
    let mut all = state();
    let i = all.find(p)?;
    let s = &mut all.sessions[i];
    match code {
        4 => {
            let d = |at: u64| unsafe { read::<u32>(p + at) };
            s.most = s.most.max(d(0x38));
            s.flags = d(0x48);
            if d(0x44) != 0 {
                s.flush = d(0x44);
            }
        }
        5 => {
            s.pass();
            if let Some(l) = &s.log {
                l.describe(s);
            }
        }
        7 => s.to_real_time()?,
        _ => {}
    }
    give(s, p);
    if code == 2 {
        all.stop(&mut t, i);
    }
    Ok(SUCCESS)
}

fn register(cx: &mut Cx) -> Result<Status> {
    let (p, out) = (cx.a(1), cx.a(3));
    let guid: Guid = cx.at(1)?;
    let index: u32 = unsafe { read(p + 0x14) };
    if p != out {
        unsafe { vm::store(out, &vm::bytes(p, 0xA0)) };
    }
    let handle = ob::create(Object::Trace("EtwRegistration"), None, 0).0;
    let id = ob::id(handle)?;
    put(out + 0x18, handle);
    let mut s = state();
    s.providers.push(Provider { id, guid, pid: me().pid, index });
    let first = match s.wanted(&guid, None) {
        Some(mut w) => {
            // There is no room here for filters, which would come with a packet of their own.
            w.truncate(PACKET - BUFFER_HEADER);
            w[0x2C..].fill(0);
            packet(SEND, index, me().pid, &guid, &w)
        }
        None => vec![0; PACKET],
    };
    unsafe { vm::store(out + 0x28, &first[..PACKET]) };
    cx.put(5, 0xA0u32);
    Ok(SUCCESS)
}

/// Sends the providers with a GUID a packet; that to enable them is for their sessions, too.
fn send(cx: &mut Cx) -> Result<Status> {
    let (p, len) = (cx.a(1), cx.d(2) as usize);
    if len < BUFFER_HEADER {
        return Err(INVALID_PARAMETER);
    }
    let bytes = unsafe { vm::bytes(p, len) };
    let d = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let q = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let guid: Guid = bytes[0x28..0x38].try_into().unwrap();
    let (kind, pid) = (d(0), d(0x20));
    if cx.d(4) as usize >= BUFFER_HEADER {
        unsafe { vm::store(cx.a(3), &bytes[..BUFFER_HEADER]) };
        cx.put(5, BUFFER_HEADER as u32);
    }
    let mut t = tables();
    let mut s = state();
    if kind != SEND {
        note!("trace notification of kind {kind}");
        let n = s.tell(&mut t, &guid, kind, pid, &bytes[BUFFER_HEADER..]);
        return if n == 0 { Err(GUID_NOT_FOUND) } else { Ok(SUCCESS) };
    }
    if len < PACKET {
        return Err(INVALID_PARAMETER);
    }
    let (on, id) = (d(0x48), d(0x4C) >> 16);
    let i = s.sessions.iter().position(|s| u32::from(s.id) == id).ok_or(INSTANCE_NOT_FOUND)?;
    note!("trace session {} enables {on} level {} {:x?}", s.sessions[i].name, bytes[0x4C], guid);
    let filters = (d(0x74), bytes[PACKET..].to_vec());
    let e = Enable { guid, level: bytes[0x4C], any: q(0x58), all: q(0x60), property: d(0x50), filters };
    let enables = &mut s.sessions[i].enables;
    match on {
        0 => enables.retain(|e| e.guid != guid),
        1 => match enables.iter_mut().find(|e| e.guid == guid) {
            Some(old) => *old = e,
            None => enables.push(e),
        },
        // To say once more what state they are in.
        2 => {
            let mut body = s.wanted(&guid, Some(i)).ok_or(INVALID_PARAMETER)?;
            body[0] = 2;
            s.tell(&mut t, &guid, SEND, pid, &body);
            return Ok(SUCCESS);
        }
        _ => return Err(INVALID_PARAMETER),
    }
    s.tell_wanted(&mut t, &guid, Some(i), pid);
    Ok(SUCCESS)
}

/// The next packet for the caller's process.
fn receive(cx: &mut Cx) -> Result<Status> {
    let mut s = state();
    let inbox = s.inboxes.get_mut(&me().pid).ok_or(NO_MORE_ENTRIES)?;
    let len = inbox.packets.front().ok_or(NO_MORE_ENTRIES)?.1.len();
    cx.put(5, len as u32);
    if (cx.d(4) as usize) < len {
        return Err(BUFFER_TOO_SMALL);
    }
    let (_, p) = inbox.packets.pop_front().unwrap();
    unsafe { vm::store(cx.a(3), &p[..len]) };
    Ok(if inbox.packets.is_empty() { SUCCESS } else { MORE_ENTRIES })
}

/// Makes the caller get the buffers of a session, in the structure both sides share.
fn connect(cx: &mut Cx) -> Result<Status> {
    let p = cx.a(1);
    if cx.d(2) < 0x60 || cx.d(4) < 0x60 {
        return Err(INVALID_PARAMETER);
    }
    let q = |at: u64| unsafe { read::<u64>(p + at) };
    let id = q(0) as u16;
    let handle = ob::create(Object::Trace("EtwConsumer"), None, 0).0;
    let object = ob::id(handle)?;
    let (gone, ready, head, count) = (q(0x18), q(0x20), q(0x28), q(0x30));
    let c = Consumer { id: object, process: me().clone(), gone, ready, head, count };
    let began = {
        let mut all = state();
        let s = all.sessions.iter_mut().find(|s| s.id == id && s.mode & REAL_TIME != 0);
        s.map(|s| {
            for b in s.kept.drain(..) {
                c.send(s.size, b);
            }
            s.consumers.push(c);
            s.began
        })
    };
    let Some(began) = began else {
        _ = ob::close(handle);
        return Err(INSTANCE_NOT_FOUND);
    };
    let out = cx.a(3);
    if out != p {
        unsafe { vm::store(out, &vm::bytes(p, 0x48)) };
    }
    put(out + 0x48, [handle, began[0], began[1]]);
    cx.put(5, 0x60u32);
    Ok(SUCCESS)
}

/// The last handle of a registration or a listener is gone.
pub fn closed(id: ObjId) {
    let mut s = state();
    s.providers.retain(|p| p.id != id);
    for i in s.inboxes.values_mut() {
        i.packets.retain(|p| p.0 != id);
    }
    for s in &mut s.sessions {
        s.consumers.retain(|c| c.id != id);
    }
}

/// The event of a process that ended, whose reference is to be given back.
pub fn forget(pid: u32) -> Option<ObjId> {
    state().inboxes.remove(&pid)?.event
}

/// Passes on the buffers whose time has come.
pub fn tick() {
    let (due, now) = (&kernel().trace_due, uptime());
    if due.load(Acquire) > now {
        return;
    }
    let mut s = state();
    due.store(u64::MAX, Release);
    for s in &mut s.sessions {
        if s.due <= now {
            s.pass();
        }
        due.fetch_min(s.due, AcqRel);
    }
}

/// An item of what follows an event's header. `more`: another one comes.
fn item(kind: u16, data: &[u8], more: bool) -> Vec<u8> {
    let size = (8 + data.len()).next_multiple_of(8);
    let b = Blob::default().w(size as u16).w(kind).w(more.into()).w(data.len() as u16);
    let mut b = [&b.0[..], data].concat();
    b.resize(size, 0);
    b
}

/// An event as it is in a buffer.
fn event(head: &[u8], guid: &Guid, items: &[(u16, Vec<u8>)], data: &[u8]) -> Result<Vec<u8>> {
    // It is there, comes from 64 bits, and does not say how much time was used.
    let flags = u16::from_le_bytes([head[4], head[5]]) | 0x40 | 0x10 | u16::from(!items.is_empty());
    let b = Blob::default().w(0).w(0xC013).w(flags).w(u16::from_le_bytes([head[6], head[7]]));
    let b = b.d(thread().tid).d(me().pid).q(0);
    let mut b = [&b.0[..], guid, &head[0x28..0x38], &[0; 8], &head[0x40..0x50]].concat();
    for (i, (kind, data)) in items.iter().enumerate() {
        b.extend(item(*kind, data, i + 1 < items.len()));
    }
    b.extend(data);
    let size = u16::try_from(b.len()).map_err(|_| BUFFER_OVERFLOW)?;
    b[..2].copy_from_slice(&size.to_le_bytes());
    Ok(b)
}

fn trace_event(cx: &mut Cx) -> Result<Status> {
    let (flags, size, p) = (cx.d(1) & 0xFF00, cx.d(2), cx.a(3));
    // Events of the old kind go to sessions by handle, which their providers get only if they
    // are enabled.
    if !matches!(flags, 0x300 | 0x500 | 0x700) || size < PACKET as u32 || p == 0 {
        return Ok(SUCCESS);
    }
    let head: [u8; PACKET] = unsafe { read(p) };
    let word = |at: usize| u64::from_le_bytes(head[at..at + 8].try_into().unwrap());
    // Without a registration the event says itself whose it is.
    let object = if cx.a(0) != 0 && flags == 0x300 { Some(ob::id(cx.a(0))?) } else { None };
    let (level, keyword) = (head[0x2C], word(0x30));
    let (guid, property) = {
        let s = state();
        let guid = match object {
            Some(id) => s.providers.iter().find(|p| p.id == id).ok_or(INVALID_HANDLE)?.guid,
            None => head[0x18..0x28].try_into().unwrap(),
        };
        let all = s.sessions.iter().flat_map(|s| &s.enables);
        let wanted = all.filter(|e| e.guid == guid && e.wants(level, keyword)).map(|e| e.property);
        let Some(property) = wanted.reduce(|a, b| a | b) else { return Ok(SUCCESS) };
        (guid, property)
    };
    let (mut items, mut data) = (vec![], vec![]);
    if head[0x50] != 0 {
        items.push((1, head[0x60..0x70].to_vec()));
    }
    let token = token::effective();
    if property & WITH_SID != 0 {
        items.push((2, token.user.to_vec()));
    }
    if property & WITH_SESSION != 0 {
        items.push((3, me().session.load(Relaxed).to_le_bytes().to_vec()));
    }
    // Their number, and where they are: pointer, size and kind.
    for i in 0..(word(0x50) >> 32).min(128) {
        let d: [u64; 2] = unsafe { read(word(0x58) + 16 * i) };
        let (from, len, kind) = (d[0], d[1] as u32 as usize, (d[1] >> 32) as u8);
        if len == 0 {
            continue;
        }
        if len > 0x1_0000 {
            return Err(BUFFER_OVERFLOW);
        }
        let part = unsafe { vm::slice(from, len) };
        match kind {
            1 => items.push((11, part.to_vec())),
            2 => items.push((12, part.to_vec())),
            _ => data.extend_from_slice(part),
        }
    }
    let event = event(&head, &guid, &items, &data)?;
    let mut s = state();
    let mut done = Ok(SUCCESS);
    for s in &mut s.sessions {
        if s.enabled(&guid).is_some_and(|e| e.wants(level, keyword)) {
            done = s.add(&event).and(done);
        }
    }
    done
}

/// Gives a list, or says how much room it needs.
fn list(cx: &mut Cx, data: &[u8]) -> Result<Status> {
    cx.put(5, data.len() as u32);
    if (cx.d(4) as usize) < data.len() {
        return Err(BUFFER_TOO_SMALL);
    }
    unsafe { vm::store(cx.a(3), &data) };
    Ok(SUCCESS)
}

fn number(cx: &mut Cx, n: u32) -> Result<Status> {
    put(cx.a(3), n);
    cx.put(5, 4u32);
    Ok(SUCCESS)
}

pub const TABLE: &[(&str, Handler)] = &[
    ("NtTraceEvent", trace_event),
    // wow64.dll marks the calls of 32-bit code, whose structures are the same.
    ("NtTraceControl", |cx| match cx.d(0) & !(1 << 31) {
        1 | 2 | 3 | 4 | 5 | 7 => {
            let (p, out) = (cx.a(1), cx.a(3));
            if (cx.d(2) as usize) < LOGGER || (cx.d(4) as usize) < LOGGER || p == 0 || out == 0 {
                return Err(INVALID_PARAMETER);
            }
            if p != out {
                unsafe { vm::store(out, &vm::bytes(p, LOGGER)) };
            }
            cx.put(5, LOGGER as u32);
            if cx.d(0) == 1 { start(out) } else { control(cx.d(0), out) }
        }
        0xB => connect(cx),
        0xE => ob::close(cx.at(1)?).map(|()| SUCCESS),
        // A new activity id, unique among all processes.
        0xC if cx.d(4) >= 16 => {
            static NEXT: AtomicU32 = AtomicU32::new(1);
            put(cx.a(3), [me().pid, NEXT.fetch_add(1, Relaxed), 0x574B, 0]);
            cx.put(5, 16u32);
            Ok(SUCCESS)
        }
        0xF if cx.d(2) >= 0xA0 && cx.d(4) >= 0xA0 => register(cx),
        0x10 => receive(cx),
        0x11 => send(cx),
        0x15 => {
            let all = state().guids().concat();
            list(cx, &all)
        }
        0x16 if cx.d(2) >= 16 => {
            let guid = cx.at(1)?;
            let all = state().describe(&guid).ok_or(GUID_NOT_FOUND)?;
            list(cx, &all)
        }
        // The security authority becomes the provider of the security log.
        0x18 => Ok(SUCCESS),
        // The event that says that there are packets for this process.
        0x1B => {
            let h: u32 = cx.at(1)?;
            let mut t = tables();
            let id = t.handle(ob::holder(), h.into())?.id;
            t.hold(id);
            let old = {
                let mut s = state();
                let i = s.inboxes.entry(me().pid).or_default();
                if !i.packets.is_empty() {
                    set(&mut t, id);
                }
                i.event.replace(id)
            };
            if let Some(e) = old {
                t.unref(e);
            }
            Ok(SUCCESS)
        }
        // How many sessions there can be, and in how many streams of buffers one has its events.
        0x2A if cx.d(4) >= 4 => number(cx, SESSIONS.end.into()),
        0x2C if cx.d(4) >= 4 => number(cx, 1),
        // The providers a session takes nothing from: its id, their number, their GUIDs.
        0x1C => {
            let [id, n]: [u32; 2] = cx.at(1)?;
            if cx.d(2) < 8 || (cx.d(2) as usize - 8) / 16 < n as usize {
                return Err(INVALID_PARAMETER);
            }
            let barred: Vec<Guid> = (0..u64::from(n)).map(|i| unsafe { read(cx.a(1) + 8 + 16 * i) }).collect();
            let mut t = tables();
            let mut s = state();
            let i = s.sessions.iter().position(|s| u32::from(s.id) == id).ok_or(INSTANCE_NOT_FOUND)?;
            let old = std::mem::replace(&mut s.sessions[i].barred, barred.clone());
            old.iter().chain(&barred).for_each(|g| s.tell_wanted(&mut t, g, None, 0));
            Ok(SUCCESS)
        }
        // Describes a provider further, or says which file it is in, for sessions that want to
        // know that. None does, since asking for it (0x29) is refused.
        0x1E | 0x1A => Ok(SUCCESS),
        // The groups of providers, of which there are none.
        0x20 => {
            cx.put(5, 0u32);
            Ok(SUCCESS)
        }
        c => {
            gap!("trace control {c:#x}");
            Err(NOT_SUPPORTED)
        }
    }),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn session(mode: u32) -> Session {
        Session {
            id: 2,
            guid: [1; 16],
            name: "a".into(),
            mode,
            clock: 1,
            size: 0x1000,
            least: 2,
            most: 3,
            flush: 0,
            age: 0,
            flags: 0,
            enables: vec![],
            barred: vec![],
            consumers: vec![],
            began: [1, 2],
            now: vec![],
            due: u64::MAX,
            kept: VecDeque::new(),
            written: 0,
            lost: 0,
            lost_buffers: 0,
            log: None,
            by: [0; 2],
        }
    }

    #[test]
    fn buffers_wait_for_seconds_or_milliseconds() {
        let mut s = session(REAL_TIME);
        assert_eq!(s.patience(), 10_000_000);
        s.flush = 20;
        assert_eq!(s.patience(), 200_000_000);
        s.mode |= MILLISECONDS;
        assert_eq!(s.patience(), 200_000);
    }

    #[test]
    fn a_circular_file_keeps_its_first_buffer() {
        let path = std::env::temp_dir().join(format!("wk-trace-{}", std::process::id()));
        let file = File::options().read(true).write(true).create(true).truncate(true).open(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let mut s = session(CIRCULAR);
        s.log = Some(Log { file, name: "f".into(), number: 1, limit: 3, at: 1 });
        for n in 1..=3 {
            s.now = vec![n; BUFFER_HEADER + 8];
            s.pass();
        }
        let log = s.log.as_ref().unwrap();
        let mut all = [0; 0x3000];
        log.file.read_exact_at(&mut all, 0).unwrap();
        assert_eq!([all[0], all[0x1048], all[0x2048], all[0x1050]], [0, 3, 2, 0xFF]);
        assert!(s.kept.is_empty());
    }

    #[test]
    fn a_session_leaves_its_file() {
        let path = std::env::temp_dir().join(format!("wk-trace-left-{}", std::process::id()));
        let file = File::options().read(true).write(true).create(true).truncate(true).open(&path).unwrap();
        let left = file.try_clone().unwrap();
        let _ = std::fs::remove_file(&path);
        let mut s = session(CIRCULAR);
        s.log = Some(Log { file, name: "f".into(), number: 1, limit: 3, at: 1 });
        s.now = vec![1; BUFFER_HEADER + 8];
        s.to_real_time().unwrap();
        assert_eq!((s.mode, s.log.is_none(), s.kept.len()), (REAL_TIME, true, 0));
        assert_eq!(left.metadata().unwrap().len(), 0x2000);
        s.now = vec![2; BUFFER_HEADER + 8];
        s.pass();
        assert_eq!((s.kept.len(), left.metadata().unwrap().len()), (1, 0x2000));
        // Neither again, nor from memory, nor if somebody listens already.
        assert_eq!(s.to_real_time(), Err(NOT_SUPPORTED));
        assert_eq!(session(IN_MEMORY).to_real_time(), Err(NOT_SUPPORTED));
        s.log = Some(Log { file: left, name: "f".into(), number: 1, limit: 3, at: 1 });
        assert_eq!(s.to_real_time(), Err(NOT_SUPPORTED));
    }

    #[test]
    fn a_full_buffer_is_passed_on() {
        let mut s = session(IN_MEMORY);
        for _ in 0..4 {
            s.add(&[7; 0x501]).unwrap();
        }
        // Three fit into a page with its header.
        let b = &s.kept[0];
        let used = BUFFER_HEADER + 3 * 0x508;
        assert_eq!(b.len(), used);
        assert_eq!(b[0x30..0x34], (used as u32).to_le_bytes());
        assert_eq!(s.now.len(), BUFFER_HEADER + 0x508);
        assert_eq!(s.add(&[0; 0x1000]), Err(BUFFER_OVERFLOW));
        assert_eq!(s.lost, 1);
    }

    #[test]
    fn without_a_listener_the_oldest_stay_or_go() {
        for (mode, first) in [(IN_MEMORY, 2u64), (REAL_TIME, 0)] {
            let mut s = session(mode);
            for _ in 0..5 {
                s.now = vec![0; BUFFER_HEADER];
                s.pass();
            }
            assert_eq!((s.kept.len(), s.lost_buffers), (3, 2));
            assert_eq!(s.kept[0][0x18..0x20], first.to_le_bytes());
        }
    }

    #[test]
    fn sessions_get_what_they_want() {
        let mut e = Enable { guid: [0; 16], level: 4, any: 0b110, all: 0b100, property: 0, filters: (0, vec![]) };
        assert!(e.wants(4, 0b100) && e.wants(0, 0));
        assert!(!e.wants(5, 0b100) && !e.wants(4, 0b010) && !e.wants(4, 0b001));
        e.property = NOT_KEYWORD_0;
        assert!(!e.wants(1, 0));
    }

    #[test]
    fn providers_are_listed_with_their_sessions() {
        let mut s = State::default();
        for (guid, pid) in [([2; 16], 4), ([1; 16], 8), ([2; 16], 12)] {
            s.providers.push(Provider { id: Default::default(), guid, pid, index: 0 });
        }
        s.sessions.push(session(REAL_TIME));
        s.sessions[0].enables.push(Enable { guid: [2; 16], level: 5, any: 1, all: 0, property: 0, filters: (0, vec![]) });
        assert_eq!(s.guids(), [[1; 16], [2; 16]]);
        let d = s.describe(&[2; 16]).unwrap();
        // Two instances of 48 bytes, the second of which is the last.
        assert_eq!((d.len(), d[0], d[8], d[16], d[56], d[64]), (8 + 96, 2, 48, 4, 0, 12));
        assert!(s.describe(&[3; 16]).is_none());
        assert!(s.wanted(&[2; 16], None).is_some());
        s.sessions[0].barred.push([2; 16]);
        assert!(s.wanted(&[2; 16], None).is_none());
    }

    #[test]
    fn a_packet_names_the_registration() {
        let p = packet(SEND, 2, 0x44, &[7; 16], &[1, 0, 0, 0]);
        assert_eq!((p.len(), p[4], &p[0x18..0x20]), (0x4C, 0x4C, &[2, 0, 0, 0, 0, 0, 0, 0][..]));
        assert_eq!((p[0x20], &p[0x28..0x38]), (0x44, &[7; 16][..]));
    }

    #[test]
    fn reads_guids() {
        assert_eq!(guid("{9e814aad-3204-11d2-9a82-006008a86939}"), Some(SYSTEM_TRACE));
        assert_eq!(guid("9e814aad"), None);
    }

    #[test]
    fn items_say_whether_more_come() {
        assert_eq!(item(2, &[9; 5], true), [16, 0, 2, 0, 1, 0, 5, 0, 9, 9, 9, 9, 9, 0, 0, 0]);
    }
}

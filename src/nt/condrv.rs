//! The console driver. It carries the calls of console programs to the console host, a process
//! that has opened the server's end, and the answers back; it knows nothing of what they mean.
//!
//! What a client sends and gets stays on the shared heap in between, so that neither side has
//! to reach into the other's memory.
//!
//! Lock order: the object tables, the clients, then a console.
use super::{
    Attributes, Blob, Cx, device_security,
    io::{self, Call, Device, Io, Request},
    put, reply,
};
use crate::{
    kernel::{Thread, kernel, me, thread},
    lock::Mutex,
    ob::{self, Handle, ObjId, Object, Tables, tables},
    status::*,
    vm,
};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering::*},
    },
};

const READ_IO: u32 = 0x50_0006;
const COMPLETE_IO: u32 = 0x50_000B;
const READ_INPUT: u32 = 0x50_000F;
const WRITE_OUTPUT: u32 = 0x50_0013;
const ISSUE_USER_IO: u32 = 0x50_0016;
const SET_SERVER_INFORMATION: u32 = 0x50_001F;
const GET_SERVER_PID: u32 = 0x50_0023;
const LAUNCH_SERVER: u32 = 0x50_0037;

/// A kind of object.
const SCREEN_BUFFER: u32 = 3;

// What the server is asked to do.
const CONNECT: u32 = 1;
const DISCONNECT: u32 = 2;
const CREATE_OBJECT: u32 = 3;
const CLOSE_OBJECT: u32 = 4;
const RAW_WRITE: u32 = 5;
const RAW_READ: u32 = 6;
const USER_DEFINED: u32 = 7;
const RAW_FLUSH: u32 = 8;

/// The size of what stands before a message's own data.
const HEAD: usize = 40;

/// More than any console call needs; what is asked for beyond is refused.
const LIMIT: usize = 64 << 20;

pub struct Console {
    server: AtomicU32,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    next: u64,
    messages: HashMap<u64, Message>,
    /// Messages the server has not seen.
    queue: VecDeque<u64>,
    /// The server's requests for the next message; then the queue is empty.
    readers: VecDeque<Arc<Request>>,
    /// The server has closed its end.
    gone: bool,
    /// References and clients, which keep the console, and whether there have been any. Who was
    /// only left a buffer does not keep it.
    ends: u32,
    used: bool,
    /// Signaled by the server while there is input.
    event: Option<ObjId>,
}

struct Message {
    function: u32,
    process: u64,
    object: u64,
    input: Vec<u8>,
    room: usize,
    /// Who waits for the answer, if anybody.
    by: Option<Arc<Thread>>,
    output: Pieces,
    result: Option<(Status, u64)>,
}

/// A process as the server knows it.
pub struct Client {
    console: Arc<Console>,
    pid: u32,
    process: u64,
    gone: AtomicBool,
}

enum Role {
    Server,
    /// Keeps the console, and lets processes connect.
    Reference,
    Connection(Arc<Client>),
    /// An input buffer or a screen buffer, by the server's name for it.
    Buffer(Arc<Client>, u64),
}

/// An open file of the console driver.
pub struct End {
    console: Arc<Console>,
    role: Role,
    pub io: Io,
}

type Done = Vec<Arc<Request>>;

impl State {
    /// The next message as the server gets it.
    fn next(&mut self, room: usize) -> Result<Vec<u8>> {
        while let Some(id) = self.queue.pop_front() {
            // Whoever sent it may have given up.
            let Some(m) = self.messages.get(&id) else { continue };
            let b = Blob::default().q(id).q(m.process).q(m.object).d(m.function);
            let mut b = b.d(m.input.len() as u32).d(m.room as u32).d(0).0;
            if matches!(m.function, USER_DEFINED | CREATE_OBJECT) {
                b.extend(&m.input[..m.input.len().min(room - HEAD)]);
            }
            return Ok(b);
        }
        if self.used && self.ends == 0 { Err(PIPE_DISCONNECTED) } else { Err(PENDING) }
    }
    /// Gives the server what it waits for.
    fn serve(&mut self, done: &mut Done) {
        while let Some(r) = self.readers.pop_front() {
            match self.next(r.len) {
                Ok(b) => {
                    if !r.settle(SUCCESS, b.len() as u64, &b) {
                        gap!("the console host cannot be reached: {}", std::io::Error::last_os_error());
                    }
                }
                Err(PENDING) => return self.readers.push_front(r),
                Err(s) => _ = r.settle(s, 0, &[]),
            }
            done.push(r);
        }
    }
    fn send(&mut self, m: Message, done: &mut Done) -> Result<u64> {
        if self.gone {
            return Err(PIPE_DISCONNECTED);
        }
        self.next += 1;
        let id = self.next;
        self.messages.insert(id, m);
        self.queue.push_back(id);
        self.serve(done);
        Ok(id)
    }
    fn message(&mut self, id: u64) -> Result<&mut Message> {
        self.messages.get_mut(&id).filter(|m| m.result.is_none()).ok_or(NOT_FOUND)
    }
    fn complete(&mut self, id: u64, status: Status, info: u64) {
        let Some(m) = self.messages.get_mut(&id) else { return };
        match m.by.clone() {
            None => _ = self.messages.remove(&id),
            Some(t) => {
                m.result = Some((status, info));
                t.bell.ring();
            }
        }
    }
}

impl Message {
    fn new(function: u32, process: u64, object: u64, input: Vec<u8>, room: usize) -> Message {
        Message { function, process, object, input, room, by: None, output: vec![], result: None }
    }
    /// Takes answer data from the memory of the calling server.
    fn fill(&mut self, [data, sizes]: [u64; 2]) -> Result<()> {
        let (n, at) = (sizes as u32 as usize, (sizes >> 32) as usize);
        if at.checked_add(n).is_none_or(|end| end > self.room) {
            return Err(INVALID_PARAMETER);
        }
        if n != 0 {
            self.output.push((at, bytes(data, n).to_vec()));
        }
        Ok(())
    }
}

fn bytes(p: u64, n: usize) -> &'static [u8] {
    unsafe { vm::slice(p, n) }
}

impl Device for Console {
    fn withdraw(&self, r: &Arc<Request>, status: Status) -> Done {
        let mut s = self.state.lock();
        let Some(i) = s.readers.iter().position(|x| Arc::ptr_eq(x, r)) else { return vec![] };
        s.readers.remove(i);
        r.settle(status, 0, &[]);
        vec![r.clone()]
    }
}

/// Pieces of an answer with their places in it.
type Pieces = Vec<(usize, Vec<u8>)>;
type Answer = (Status, u64, Pieces);

impl Console {
    /// Has the server do something and waits until it has.
    fn ask(&self, mut m: Message) -> Result<Answer> {
        let t = thread();
        m.by = Some(t.clone());
        // CONNECT gives back three values instead of data.
        if m.function == CONNECT {
            m.room = 24;
        }
        let mut done = vec![];
        let what = (m.function, m.object, m.input.len(), m.room);
        let api = m.input.first_chunk().map_or(0, |b| u32::from_le_bytes(*b));
        let id = self.state.lock().send(m, &mut done);
        note!("console call {id:x?}: {api:#x}, {what:x?}");
        io::finish(done);
        let id = id?;
        loop {
            let count = t.bell.count();
            {
                let mut s = self.state.lock();
                let ended = s.messages.get(&id).is_none_or(|m| m.result.is_some());
                if ended || t.dying() {
                    let m = s.messages.remove(&id).ok_or(PIPE_DISCONNECTED)?;
                    let (status, info) = m.result.ok_or(THREAD_IS_TERMINATING)?;
                    return Ok((status, info, m.output));
                }
            }
            t.sleep(count, None);
        }
    }
    /// A reference or a client is gone, which may have been the last.
    fn left(&self, done: &mut Done) {
        let mut s = self.state.lock();
        s.ends -= 1;
        s.serve(done);
    }
    /// Tells the server something that it cannot refuse.
    fn tell(&self, m: Message, done: &mut Done) {
        let _ = self.state.lock().send(m, done);
    }
}

impl End {
    fn client(&self) -> Option<&Arc<Client>> {
        match &self.role {
            Role::Connection(c) | Role::Buffer(c, _) => Some(c),
            _ => None,
        }
    }
    /// For whom the caller uses it: itself, or whoever it got the handle from.
    fn user(&self) -> Result<Arc<Client>> {
        let own = own().filter(|c| Arc::ptr_eq(&c.console, &self.console));
        own.or_else(|| self.client().cloned()).ok_or(INVALID_HANDLE)
    }
    /// What a wait for the file is really for.
    pub fn event(&self) -> Option<ObjId> {
        if matches!(self.role, Role::Server) { None } else { self.console.state.lock().event }
    }
    pub fn signaled(&self) -> bool {
        // Without its host, no input will come.
        !matches!(self.role, Role::Server) || self.io.signaled.load(Acquire)
    }
}

fn own() -> Option<Arc<Client>> {
    kernel().consoles.lock().get(&me().pid).cloned()
}

fn disconnect(c: &Client, done: &mut Done) {
    if !c.gone.swap(true, AcqRel) {
        c.console.tell(Message::new(DISCONNECT, c.process, 0, vec![], 0), done);
        c.console.left(done);
    }
}

/// A process has ended.
pub fn exited(t: &mut Tables, pid: u32) {
    let Some(c) = kernel().consoles.lock().remove(&pid) else { return };
    let mut done = vec![];
    disconnect(&c, &mut done);
    done.iter().for_each(|r| io::finish_in(t, r));
}

/// Called with the last handle.
pub fn closed(t: &mut Tables, e: &End) {
    let mut done = vec![];
    match &e.role {
        Role::Server => {
            let mut s = e.console.state.lock();
            s.gone = true;
            s.queue.clear();
            for id in s.messages.keys().copied().collect::<Vec<_>>() {
                s.complete(id, PIPE_DISCONNECTED, 0);
            }
            for r in s.readers.drain(..) {
                r.settle(PIPE_DISCONNECTED, 0, &[]);
                done.push(r);
            }
            let event = s.event.take();
            drop(s);
            event.into_iter().for_each(|e| t.unref(e));
        }
        Role::Connection(c) => {
            disconnect(c, &mut done);
            let mut all = kernel().consoles.lock();
            if all.get(&c.pid).is_some_and(|x| Arc::ptr_eq(x, c)) {
                all.remove(&c.pid);
            }
        }
        Role::Buffer(c, object) => {
            e.console.tell(Message::new(CLOSE_OBJECT, c.process, *object, vec![], 0), &mut done);
        }
        Role::Reference => e.console.left(&mut done),
    }
    done.iter().for_each(|r| io::finish_in(t, r));
}

/// The name below the device, in lower case.
fn below(path: &str) -> Option<String> {
    let low = path.to_ascii_lowercase();
    for p in [r"\??\", r"\dosdevices\", r"\global??\"] {
        match low.strip_prefix(p) {
            Some("con") => return Some("console".into()),
            Some("conin$") => return Some("currentin".into()),
            Some("conout$") => return Some("currentout".into()),
            _ => {}
        }
    }
    low.strip_prefix(r"\device\condrv\").map(Into::into)
}

/// The value of the extended attribute that a new client sends to the server.
fn greeting(p: u64, len: usize) -> Vec<u8> {
    if p == 0 || len < 8 {
        return vec![];
    }
    // Next, flags, length of the name, length of the value, name, zero.
    let (name, n): (u8, u16) = unsafe { (vm::read(p + 5), vm::read(p + 6)) };
    let at = 8 + usize::from(name) + 1;
    if at + usize::from(n) > len { vec![] } else { bytes(p + at as u64, n.into()).to_vec() }
}

fn checked((status, info, output): Answer) -> Result<(u64, Pieces)> {
    if io::is_error(status) { Err(status) } else { Ok((info, output)) }
}

/// NtCreateFile and NtOpenFile; `None` if the name is not one of the console driver.
pub fn open(cx: &mut Cx, options: u32, share: u32, (ea, ea_len): (u64, u32)) -> Result<Option<Status>> {
    let a = Attributes::read(cx.a(2));
    let (from, name) = if a.root == 0 {
        let Some(n) = below(&a.name) else { return Ok(None) };
        (None, n)
    } else {
        let Object::Console(e) = ob::get(a.root)? else { return Ok(None) };
        (Some(e), a.name.trim_start_matches('\\').to_ascii_lowercase())
    };
    let access = cx.d(1);
    note!("console {name}, access {access:#x}");
    let has = if from.is_none() { device_security::admit(&a.name, access)? } else { access };
    let buffer = |kind: u32| {
        let c = match &from {
            Some(e) => e.user()?,
            None => own().ok_or(OBJECT_NAME_NOT_FOUND)?,
        };
        let read = u32::from(access & 0x9000_0001 != 0) << 31;
        let write = u32::from(access & 0x5000_0006 != 0) << 30;
        // The share mode of the caller counts for new screen buffers only; what the console has is
        // open to all its clients.
        let share = if kind == SCREEN_BUFFER { share } else { 3 };
        let input = Blob::default().d(kind).d(share).d(read | write).0;
        let (object, _) = checked(c.console.ask(Message::new(CREATE_OBJECT, c.process, 0, input, 0))?)?;
        Ok::<_, Status>((c.console.clone(), Role::Buffer(c, object)))
    };
    let (console, role) = match name.as_str() {
        "server" => {
            (Arc::new(Console { server: me().pid.into(), state: Mutex::default() }), Role::Server)
        }
        "reference" => (from.as_ref().ok_or(INVALID_HANDLE)?.console.clone(), Role::Reference),
        "connect" => {
            let console = from.as_ref().ok_or(INVALID_HANDLE)?.console.clone();
            let (pid, tid) = (me().pid, thread().tid);
            let m = Message::new(CONNECT, pid.into(), tid.into(), greeting(ea, ea_len as usize), 0);
            let (_, output) = checked(console.ask(m)?)?;
            let process = output.first().and_then(|o| o.1.first_chunk()).ok_or(UNSUCCESSFUL)?;
            let process = u64::from_le_bytes(*process);
            let c = Arc::new(Client { console: console.clone(), pid, process, gone: AtomicBool::new(false) });
            kernel().consoles.lock().insert(pid, c.clone());
            me().owner.store(console.server.load(Relaxed), Relaxed);
            (console, Role::Connection(c))
        }
        "input" | "currentin" => buffer(1)?,
        "output" | "currentout" => buffer(2)?,
        "screenbuffer" => buffer(SCREEN_BUFFER)?,
        "console" => buffer(4)?,
        _ => {
            gap!("console driver name {name}");
            return Err(OBJECT_NAME_NOT_FOUND);
        }
    };
    if matches!(role, Role::Reference | Role::Connection(_)) {
        let mut s = console.state.lock();
        s.ends += 1;
        s.used = true;
    }
    let e = End { console, role, io: Io::new(options) };
    cx.put(0, ob::create_as(Object::Console(e.into()), None, has, a.handle())?.0);
    put(cx.a(3), [0u64, 1]);
    Ok(Some(SUCCESS))
}

/// NtReadFile and NtWriteFile.
pub fn transfer(cx: &mut Cx, c: Call, e: &End, write: bool) -> Result<Status> {
    let (buf, len) = (cx.a(5), cx.d(6) as usize);
    let result = raw(e, buf, len, if write { RAW_WRITE } else { RAW_READ });
    c.end(cx, result)
}
fn raw(e: &End, buf: u64, len: usize, function: u32) -> Result<(Status, u64)> {
    let Role::Buffer(_, object) = e.role else { return Err(INVALID_HANDLE) };
    if len > LIMIT {
        return Err(INVALID_PARAMETER);
    }
    let (input, room) = match function {
        RAW_WRITE => (bytes(buf, len).to_vec(), 0),
        _ => (vec![], len),
    };
    let (status, info, output) = e.console.ask(Message::new(function, e.user()?.process, object, input, room))?;
    for (at, b) in output {
        unsafe { vm::store(buf + at as u64, &b) };
    }
    Ok((status, info))
}

pub fn flush(cx: &mut Cx, e: &End, iosb: u64) -> Result<Status> {
    let c = io::begin_with(cx.a(0), [0, 0, 0, iosb])?;
    let result = raw(e, 0, 0, RAW_FLUSH);
    c.end(cx, result)
}

/// NtDeviceIoControlFile. All but the wait for the next message end at once and leave the
/// state of the file alone: several threads of a server use one handle, and one of them may
/// wait on it.
pub fn control(cx: &mut Cx, e: &End) -> Result<Status> {
    let (code, input, n) = (cx.d(5), cx.a(6), cx.d(7) as usize);
    let (out, room) = (cx.a(8), cx.d(9) as usize);
    let server = matches!(e.role, Role::Server);
    if code == READ_IO && server {
        // It carries the answer to the last message.
        if n >= 40 && let Err(s) = complete(e, input) {
            note!("console answer refused: {s:#x}");
        }
        if room < HEAD {
            return Err(BUFFER_TOO_SMALL);
        }
        return io::begin(cx)?.run(cx, e.console.clone(), (out, room), (None, false), |r| {
            let mut s = e.console.state.lock();
            match s.next(room) {
                Ok(b) => {
                    unsafe { vm::store(out, &b) };
                    Ok((SUCCESS, b.len() as u64))
                }
                Err(s2) => {
                    if s2 == PENDING {
                        s.readers.extend(r.cloned());
                    }
                    Err(s2)
                }
            }
        });
    }
    let result = match code {
        COMPLETE_IO if server && n >= 40 => complete(e, input).map(|()| (SUCCESS, 0)),
        READ_INPUT | WRITE_OUTPUT if server && n >= 24 => {
            let [id, data, sizes]: [u64; 3] = unsafe { vm::read(input) };
            let mut s = e.console.state.lock();
            s.message(id).and_then(|m| {
                if code == WRITE_OUTPUT {
                    return m.fill([data, sizes]);
                }
                let (n, at) = (sizes as u32 as usize, (sizes >> 32) as usize);
                let b = m.input.get(at..).and_then(|b| b.get(..n)).ok_or(INVALID_PARAMETER)?;
                unsafe { vm::store(data, &b[..n]) };
                Ok(())
            })
            .map(|()| (SUCCESS, 0))
        }
        SET_SERVER_INFORMATION if server && n >= 8 => {
            let mut t = tables();
            let h: u64 = unsafe { vm::read(input) };
            t.handle(crate::ob::holder(), h).map(|Handle { id, .. }| {
                t.hold(id);
                let old = e.console.state.lock().event.replace(id);
                old.into_iter().for_each(|o| t.unref(o));
                (SUCCESS, 0)
            })
        }
        ISSUE_USER_IO if !server && n >= 16 => issue(e, input, n),
        GET_SERVER_PID => {
            if room >= 4 {
                put(out, e.console.server.load(Relaxed));
                Ok((SUCCESS, 4))
            } else {
                Err(BUFFER_TOO_SMALL)
            }
        }
        LAUNCH_SERVER if server && n >= 0x400 => {
            let id = tables().handle(ob::holder(), cx.a(0))?.id;
            // All access, as the driver asks for it.
            let end = Handle { id, access: 0x1F_01FF, flags: 0 };
            super::process::start_console_host(input, end).map(|pid| {
                e.console.server.store(pid, Relaxed);
                (SUCCESS, 0)
            })
        }
        _ => {
            gap!("console control {code:#x}");
            Err(INVALID_DEVICE_REQUEST)
        }
    };
    let (status, info) = result?;
    cx.put(4, [u64::from(status), info]);
    if cx.a(1) != 0 {
        ob::update(cx.a(1), super::rights::state::MODIFY, |o| {
            if let Object::Event { signaled, .. } = o {
                *signaled = true;
            }
        })?;
    }
    Ok(status)
}

/// Identifier, status, information, then where the answer is.
fn complete(e: &End, p: u64) -> Result<()> {
    let [id, status, info, data, sizes]: [u64; 5] = unsafe { vm::read(p) };
    note!("console answer {id}: {status:#x} {info:#x}, {} bytes", sizes as u32);
    let mut s = e.console.state.lock();
    let filled = s.message(id)?.fill([data, sizes]);
    s.complete(id, filled.err().unwrap_or(status as u32), info);
    filled
}

/// A console call: a buffer it is about, and any number of pieces of memory to send and to fill.
fn issue(e: &End, p: u64, n: usize) -> Result<(Status, u64)> {
    let (handle, ins, outs): (u64, u32, u32) = unsafe { (vm::read(p), vm::read(p + 8), vm::read(p + 12)) };
    let count = ins as usize + outs as usize;
    if (n - 16) / 16 < count {
        return Err(INVALID_PARAMETER);
    }
    // 32-bit programs give the same, with addresses that they widen as signed numbers.
    let reach = if super::narrow::here() { super::narrow::END - 1 } else { u64::MAX };
    let parts: Vec<(usize, u64)> = (0..count as u64)
        .map(|i| unsafe { (vm::read::<u32>(p + 16 + 16 * i) as usize, vm::read::<u64>(p + 24 + 16 * i) & reach) })
        .collect();
    let (ins, outs) = parts.split_at(ins as usize);
    let room = outs.iter().map(|o| o.0).sum();
    if room > LIMIT || ins.iter().map(|i| i.0).sum::<usize>() > LIMIT {
        return Err(INVALID_PARAMETER);
    }
    let object = match handle {
        // Made on a buffer, it is about that buffer.
        0 => if let Role::Buffer(_, object) = e.role { object } else { 0 },
        h => match ob::get(h)? {
            Object::Console(b) if Arc::ptr_eq(&b.console, &e.console) => match b.role {
                Role::Buffer(_, object) => object,
                _ => return Err(INVALID_HANDLE),
            },
            _ => return Err(INVALID_HANDLE),
        },
    };
    let input: Vec<u8> = ins.iter().flat_map(|(n, p)| bytes(*p, *n)).copied().collect();
    let m = Message::new(USER_DEFINED, e.user()?.process, object, input, room);
    let (status, info, output) = e.console.ask(m)?;
    for (at, b) in output {
        // The pieces are one row of bytes to the server.
        let mut start = 0;
        for (n, p) in outs {
            let (from, to) = (at.max(start), (at + b.len()).min(start + n));
            if from < to {
                unsafe { vm::store(p + (from - start) as u64, &b[from - at..to - at]) };
            }
            start += n;
        }
    }
    Ok((status, info))
}

/// NtQueryInformationFile.
pub fn query(cx: &mut Cx, e: &End) -> Result<Status> {
    let b = Blob::default();
    let b = match cx.d(4) {
        4 => b.zero(32).d(0x80).d(0),
        5 => b.q(0).q(0).d(1).d(0),
        8 => b.d(tables().handle(crate::ob::holder(), cx.a(0))?.access),
        14 => b.q(0),
        16 => b.d(if e.io.sync { 0x20 } else { 0 }),
        41 => b.d(e.io.modes.load(Relaxed)),
        c => {
            note!("console information class {c}");
            return Err(INVALID_DEVICE_REQUEST);
        }
    };
    reply(cx.a(2), cx.d(3), 0, &b.0)?;
    cx.put(1, [0, b.0.len() as u64]);
    Ok(SUCCESS)
}

/// NtQueryVolumeInformationFile.
pub fn volume(cx: &mut Cx) -> Result<Status> {
    // FILE_DEVICE_CONSOLE
    if cx.d(4) != 4 {
        return Err(INVALID_DEVICE_REQUEST);
    }
    reply(cx.a(2), cx.d(3), 0, &Blob::default().d(0x50).d(0).0)?;
    cx.put(1, [0u64, 8]);
    Ok(SUCCESS)
}

//! Named pipes. What is in a pipe is kept on the shared heap, except for writes that exceed
//! the quota: those stay in the memory of the writer, who waits, until the reader takes them
//! from there. A write that meets a waiting reader goes straight into the reader's memory.
//!
//! Lock order: the object tables, the names, then an instance.
use super::{
    Attributes, Blob, Cx, Handler,
    device_security,
    file::needs,
    io::{self, Call, Device, Io, Request},
    put, put_status,
    registry::registry,
    reply,
    rights::file as right,
    security::{Descriptor, of_subject, spelled},
    sync::deadline,
    token::{Token, effective},
};
use crate::{
    kernel::{kernel, me, thread},
    lock::{Guard, Mutex},
    ob::{self, Object, Tables, tables},
    status::*,
    vm,
};
use std::{
    cell::Cell,
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, atomic::{AtomicU64, Ordering::Relaxed}},
};

const SERVER: usize = 0;
const CLIENT: usize = 1;

// Configurations.
const INBOUND: u32 = 0;
const OUTBOUND: u32 = 1;
const DUPLEX: u32 = 2;

// States.
const DISCONNECTED: u32 = 1;
const LISTENING: u32 = 2;
const CONNECTED: u32 = 3;
const CLOSING: u32 = 4;

type Done = Vec<Arc<Request>>;

/// What all instances of a pipe have in common.
struct Pipe {
    /// Lower case and without the device; empty for an anonymous pipe.
    key: String,
    path: String,
    config: u32,
    message: bool,
    max: u32,
    /// How long clients wait for an instance if they do not say.
    timeout: i64,
    security: Mutex<Arc<Descriptor>>,
}

#[derive(Default)]
pub struct Names {
    pipes: HashMap<String, Vec<Arc<Instance>>>,
    dirs: HashSet<String>,
    /// FSCTL_PIPE_WAIT requests with the name they wait for.
    waiters: Vec<(String, Arc<Request>)>,
}

pub struct Instance {
    pipe: Arc<Pipe>,
    state: Mutex<State>,
}

struct State {
    phase: u32,
    /// Counts the connections: a client that was disconnected stays so.
    turn: u32,
    open: [bool; 2],
    /// What each end has yet to read.
    to: [Queue; 2],
    listeners: Vec<Arc<Request>>,
    /// Process, session.
    server: (u32, u32),
    client: (u32, u32),
    /// Whom the server gets to impersonate.
    token: Option<Arc<Token>>,
    /// The process or thread token that `token` was made from, if it follows the client.
    follows: Option<(Arc<Token>, u32)>,
    /// By control code and name.
    attributes: HashMap<(u32, String), Vec<u8>>,
}

#[derive(Default)]
struct Queue {
    quota: usize,
    /// Bytes on the heap.
    used: usize,
    entries: VecDeque<Entry>,
    /// Reads that wait; then there are no entries.
    readers: VecDeque<Arc<Request>>,
    /// Flushes that wait until there are no entries.
    flushers: Vec<Arc<Request>>,
    /// The reader sees messages.
    messages: bool,
    /// Calls of the reading end fail instead of waiting.
    impatient: bool,
}

/// One write, or what is left of it.
struct Entry {
    data: Vec<u8>,
    at: usize,
    len: usize,
    /// The write that waits; the data is still in its buffer.
    by: Option<Arc<Request>>,
}

impl Pipe {
    /// The rights of a new handle to it. They count before it matters whether an instance is free.
    fn admit(&self, want: u32, new: bool) -> Result<u32> {
        let d = self.security.lock().clone();
        let has = device_security::admit_pipe(&d, &self.path, want, new)?;
        let (reads, writes) = (self.config != INBOUND, self.config != OUTBOUND);
        let missing = has & right::READ_DATA != 0 && !reads || has & right::WRITE_DATA != 0 && !writes;
        if missing && !new { Err(ACCESS_DENIED) } else { Ok(has) }
    }
}

/// An open end of a pipe, or the device itself or a directory in it.
pub struct End {
    pub path: String,
    pub io: Io,
    at: Option<Link>,
    /// Kept for who asks, though there is none in a pipe.
    pos: AtomicU64,
}
struct Link {
    pipe: Arc<Instance>,
    side: usize,
    turn: u32,
}

impl Queue {
    fn available(&self) -> usize {
        self.entries.iter().map(|e| e.len - e.at).sum()
    }
    fn fits(&self, n: usize) -> bool {
        n == 0 || self.used + n <= self.quota && self.entries.back().is_none_or(|e| e.by.is_none())
    }

    /// Moves data to a buffer of the calling process: one message, or as much as fits.
    fn take(&mut self, buf: u64, len: usize, done: &mut Done) -> (Status, u64) {
        let (mut n, mut status) = (0, SUCCESS);
        while let Some(e) = self.entries.front_mut() {
            let left = e.len - e.at;
            // An empty write is seen as a read of nothing, so it does not merge with others.
            if n > 0 && left == 0 {
                break;
            }
            let k = left.min(len - n);
            let to = buf + n as u64;
            match &e.by {
                None => unsafe { vm::store(to, &e.data[e.at..][..k]) },
                // The writer has died, or its buffer has gone.
                Some(w) if !w.pull(e.at, to, k) => {
                    w.settle(ACCESS_VIOLATION, 0, &[]);
                    done.push(w.clone());
                    self.entries.pop_front();
                    continue;
                }
                Some(_) => {}
            }
            n += k;
            e.at += k;
            if e.by.is_none() {
                self.used -= k;
            }
            if k < left {
                if self.messages {
                    status = BUFFER_OVERFLOW;
                }
                break;
            }
            let len_written = e.len as u64;
            if let Some(w) = self.entries.pop_front().and_then(|e| e.by) {
                w.settle(SUCCESS, len_written, &[]);
                done.push(w);
            }
            if self.messages || left == 0 || n == len {
                break;
            }
        }
        self.admit(done);
        (status, n as u64)
    }

    /// Ends writes that fit into the quota now, and flushes if all is read.
    fn admit(&mut self, done: &mut Done) {
        for e in self.entries.iter_mut() {
            let left = e.len - e.at;
            let Some(w) = e.by.clone() else { continue };
            if self.used + left > self.quota {
                break;
            }
            self.used += left;
            e.keep(done, &w);
        }
        if self.entries.is_empty() {
            for f in self.flushers.drain(..) {
                f.settle(SUCCESS, 0, &[]);
                done.push(f);
            }
        }
    }

    /// Hands data of the calling process to waiting readers and queues the rest. PENDING if it
    /// exceeds the quota; without a request nothing has been done then. `force` lets it.
    fn give(
        &mut self,
        data: &[u8],
        message: bool,
        (impatient, force): (bool, bool),
        r: Option<&Arc<Request>>,
        done: &mut Done,
    ) -> Result<(Status, u64)> {
        let all = data.len() as u64;
        let rest = data.len() - self.readers.front().map_or(0, |r| r.len.min(data.len()));
        let fits = force || self.fits(rest);
        if !fits && r.is_none() && !impatient {
            return Err(PENDING);
        }
        let (mut sent, mut met) = (0, false);
        while let Some(w) = self.readers.front() {
            if met && sent == data.len() {
                break;
            }
            let k = w.len.min(data.len() - sent);
            let s = if self.messages && k < data.len() - sent { BUFFER_OVERFLOW } else { SUCCESS };
            if w.settle(s, k as u64, &data[sent..sent + k]) {
                sent += k;
                met = true;
            }
            done.extend(self.readers.pop_front());
        }
        let left = data.len() - sent;
        if met && left == 0 {
            return Ok((SUCCESS, all));
        }
        if impatient && !fits {
            // A stream takes what there is room for, a message goes whole or not at all.
            let k = if message || !self.fits(1) { 0 } else { left.min(self.quota - self.used) };
            if k > 0 {
                self.push(&data[sent..sent + k]);
            }
            return Ok((SUCCESS, (sent + k) as u64));
        }
        if let Some(r) = r && !force && !self.fits(left) {
            self.entries.push_back(Entry { data: vec![], at: sent, len: data.len(), by: Some(r.clone()) });
            return Err(PENDING);
        }
        self.push(&data[sent..]);
        Ok((SUCCESS, all))
    }
    fn push(&mut self, data: &[u8]) {
        self.used += data.len();
        self.entries.push_back(Entry { data: data.to_vec(), at: 0, len: data.len(), by: None });
    }

    /// Ends all calls and drops the data.
    fn clear(&mut self, status: Status, done: &mut Done) {
        let writers = self.entries.drain(..).filter_map(|e| e.by);
        for r in writers.chain(self.readers.drain(..)).chain(self.flushers.drain(..)) {
            r.settle(status, 0, &[]);
            done.push(r);
        }
        self.used = 0;
    }
}

impl Entry {
    /// Takes the data over from the writer, whose call ends.
    fn keep(&mut self, done: &mut Done, w: &Arc<Request>) {
        let (n, all) = (self.len - self.at, self.len as u64);
        let mut data = Vec::with_capacity(n);
        let ok = w.pull(self.at, data.as_mut_ptr() as u64, n);
        // What cannot be read any more is read as zeros.
        if ok { unsafe { data.set_len(n) } } else { data.resize(n, 0) }
        *self = Entry { data, at: 0, len: n, by: None };
        w.settle(if ok { SUCCESS } else { ACCESS_VIOLATION }, if ok { all } else { 0 }, &[]);
        done.push(w.clone());
    }
}

impl Device for Instance {
    fn withdraw(&self, r: &Arc<Request>, status: Status) -> Done {
        let mut done = vec![];
        let mut s = self.state.lock();
        let s = &mut *s;
        let is = |x: &Arc<Request>| Arc::ptr_eq(x, r);
        let mut found = false;
        let mut other = |x: &Arc<Request>| {
            found |= is(x);
            !is(x)
        };
        s.listeners.retain(&mut other);
        for q in &mut s.to {
            q.readers.retain(&mut other);
            q.flushers.retain(&mut other);
            q.entries.retain(|e| e.by.as_ref().is_none_or(&mut other));
        }
        if found {
            r.settle(status, 0, &[]);
            done.push(r.clone());
            s.to.iter_mut().for_each(|q| q.admit(&mut done));
        }
        done
    }
}

/// Those who wait for an instance with a certain name.
struct Waits;
impl Device for Waits {
    fn withdraw(&self, r: &Arc<Request>, status: Status) -> Done {
        let mut n = kernel().pipes.lock();
        let Some(i) = n.waiters.iter().position(|w| Arc::ptr_eq(&w.1, r)) else { return vec![] };
        n.waiters.swap_remove(i);
        r.settle(status, 0, &[]);
        vec![r.clone()]
    }
}

/// Whether a name is one of those in a REG_MULTI_SZ.
fn lists(data: &[u8], name: &str) -> bool {
    let text: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    text.split(|c| *c == 0).any(|t| !t.is_empty() && String::from_utf16_lossy(t).eq_ignore_ascii_case(name))
}

/// The pipe that is meant by a name without one of its own: the registry lists such names by
/// the pipe they stand for.
fn meant(key: String) -> String {
    if kernel().pipes.lock().pipes.contains_key(&key) {
        return key;
    }
    let path = wk_registry::utf16(r"\Registry\Machine\System\CurrentControlSet\Services\Npfs\Aliases");
    let mut r = registry();
    let Ok(k) = r.open_key(None, &path, false) else { return key };
    let mut all = (0..).map_while(|i| r.enum_value(k, i).ok());
    let to = all.find(|v| lists(&v.data, &key));
    to.map_or(key, |v| String::from_utf16_lossy(&v.name).to_lowercase())
}

impl Names {
    /// Tells waiting clients that an instance listens.
    fn announce(&mut self, key: &str) -> Done {
        let (now, rest) = std::mem::take(&mut self.waiters).into_iter().partition(|w| w.0 == key);
        self.waiters = rest;
        now.into_iter()
            .map(|(_, r)| {
                r.settle(SUCCESS, 0, &[]);
                r
            })
            .collect()
    }
}

/// What a name means to the pipe file system.
enum Place {
    /// Below the device, as it is written.
    Name(String),
    /// The other end of a server's instance.
    Peer(Arc<End>),
}

/// The place an object name denotes, if it is one of the pipe file system.
fn place(a: &Attributes) -> Result<Option<Place>> {
    if a.root != 0 {
        let Object::Pipe(e) = ob::get(a.root)? else { return Ok(None) };
        let name = a.name.trim_start_matches('\\');
        return match below(&e.path) {
            _ if e.at.is_some() && name.is_empty() => Ok(Some(Place::Peer(e))),
            _ if e.at.is_some() => Err(OBJECT_NAME_INVALID),
            Some("") => Ok(Some(Place::Name(name.into()))),
            dir => Ok(Some(Place::Name(format!("{}\\{name}", dir.unwrap_or_default())))),
        };
    }
    Ok(below(&a.name).map(|n| Place::Name(n.into())))
}
fn below(path: &str) -> Option<&str> {
    let low = path.to_ascii_lowercase();
    for p in [r"\device\namedpipe", r"\??\pipe", r"\dosdevices\pipe", r"\global??\pipe"] {
        if low.starts_with(p) && matches!(low.as_bytes().get(p.len()), None | Some(b'\\')) {
            return Some(path[p.len()..].trim_start_matches('\\'));
        }
    }
    None
}

fn new_end(cx: &Cx, path: String, options: u32, access: u32, at: Option<Link>) -> Result<()> {
    let e = End { path, io: Io::new(options), at, pos: AtomicU64::new(0) };
    let flags = Attributes::read(cx.a(2)).handle();
    cx.put(0, ob::create_as(Object::Pipe(e.into()), None, access, flags)?.0);
    Ok(())
}

/// NtCreateFile and NtOpenFile; `None` if the name is not one of a pipe.
pub fn open(cx: &mut Cx, disposition: u32, options: u32) -> Result<Option<Status>> {
    let a = Attributes::read(cx.a(2));
    let Some(place) = place(&a)? else { return Ok(None) };
    let access = cx.d(1);
    let opened = |info: u64| {
        put(cx.a(3), [0, info]);
        Ok(Some(SUCCESS))
    };
    let name = match place {
        Place::Peer(e) => {
            let l = e.at.as_ref().ok_or(OBJECT_NAME_INVALID)?;
            if l.side != SERVER {
                return Err(INVALID_PARAMETER);
            }
            let mut done = vec![];
            let has = l.pipe.pipe.admit(access, false)?;
            let r = connect(&l.pipe, &a, &mut done);
            io::finish(done);
            new_end(cx, e.path.clone(), options, has, Some(r?))?;
            return opened(1);
        }
        Place::Name(n) => n,
    };
    note!("pipe {name}");
    // What is relative to a handle has passed the device with that.
    let of_device = if a.root == 0 { device_security::admit(&a.name, access)? } else { spelled("File", access) };
    let mut key = name.trim_end_matches('\\').to_lowercase();
    if options & 1 == 0 && !key.is_empty() {
        key = meant(key);
    }
    let mut names = kernel().pipes.lock();
    let known = key.is_empty() || names.dirs.contains(&key);
    if known || options & 1 != 0 {
        if known && disposition == 2 && !key.is_empty() {
            return Err(OBJECT_NAME_COLLISION);
        }
        if !known {
            if matches!(disposition, 1 | 4) {
                return Err(OBJECT_NAME_NOT_FOUND);
            }
            // A prefix as a whole, not a directory in another: csrss makes
            // `Sessions\0\AppContainerNamedObjects` with nothing above it.
            names.dirs.insert(key);
        }
        drop(names);
        let path = format!(r"\Device\NamedPipe\{}", name.trim_end_matches('\\'));
        new_end(cx, path, options, of_device, None)?;
        return opened(if known { 1 } else { 2 });
    }
    let all = names.pipes.get(&key).ok_or(OBJECT_NAME_NOT_FOUND)?;
    let has = all[0].pipe.admit(access, false)?;
    let mut done = vec![];
    let mut result = Err(PIPE_NOT_AVAILABLE);
    for i in all {
        result = connect(i, &a, &mut done);
        if result != Err(PIPE_NOT_AVAILABLE) {
            break;
        }
    }
    let path = all[0].pipe.path.clone();
    drop(names);
    io::finish(done);
    new_end(cx, path, options, has, Some(result?))?;
    opened(1)
}

impl PartialEq for Link {
    fn eq(&self, other: &Link) -> bool {
        Arc::ptr_eq(&self.pipe, &other.pipe) && self.side == other.side && self.turn == other.turn
    }
}

/// Makes the caller the client of an instance that listens.
fn connect(i: &Arc<Instance>, a: &Attributes, done: &mut Done) -> Result<Link> {
    let mut s = i.state.lock();
    if s.phase != LISTENING {
        return Err(PIPE_NOT_AVAILABLE);
    }
    // Quality of service: length, impersonation level, whether the server sees changes.
    let (level, dynamic) = match a.quality {
        0 => (2, false),
        q => unsafe { (vm::read::<u32>(q + 4), vm::read::<u8>(q + 8) != 0) },
    };
    let own = effective();
    s.token = (!dynamic).then(|| own.copy(2, own.at_most(level)).into());
    s.follows = dynamic.then_some((own, level));
    s.phase = CONNECTED;
    s.turn += 1;
    s.open[CLIENT] = true;
    s.client = (me().pid, me().session.load(Relaxed));
    s.attributes.retain(|k, _| k.0 == GET_PIPE_ATTRIBUTE);
    // A client starts with a stream that waits, whatever the last one had.
    (s.to[CLIENT].messages, s.to[CLIENT].impatient) = (false, false);
    for r in s.listeners.drain(..) {
        r.settle(SUCCESS, 0, &[]);
        done.push(r);
    }
    Ok(Link { pipe: i.clone(), side: CLIENT, turn: s.turn })
}

fn create(cx: &mut Cx) -> Result<Status> {
    let a = Attributes::read(cx.a(2));
    let (access, share, disposition, options) = (cx.d(1), cx.d(4), cx.d(5), cx.d(6));
    let (message, messages, impatient) = (cx.d(7) & 1 != 0, cx.d(8) & 1 != 0, cx.d(9) & 1 != 0);
    let (max, inbound, outbound) = (cx.d(10), cx.d(11) as usize, cx.d(12) as usize);
    let Some(Place::Name(name)) = place(&a)? else { return Err(OBJECT_NAME_INVALID) };
    note!("pipe {name}, share {share}, message {message} {messages}, at most {max}");
    let config = match share & 3 {
        1 => OUTBOUND,
        2 => INBOUND,
        3 => DUPLEX,
        _ => return Err(INVALID_PARAMETER),
    };
    if (messages && !message) || max == 0 {
        return Err(INVALID_PARAMETER);
    }
    if a.root == 0 {
        device_security::admit(&a.name, access)?;
    }
    let key = name.to_lowercase();
    let timeout = if cx.a(13) == 0 { -500_000 } else { cx.at(13)? };
    let mut names = kernel().pipes.lock();
    let first = names.pipes.get(&key).and_then(|v| v.first());
    let created = first.is_none();
    let (pipe, has) = match first {
        Some(i) => {
            let p = &i.pipe;
            let has = p.admit(access, true)?;
            // FILE_CREATE asks to be the first.
            if disposition == 2 || p.config != config || p.message != message {
                return Err(ACCESS_DENIED);
            }
            if names.pipes[&key].len() >= p.max as usize {
                return Err(INSTANCE_NOT_AVAILABLE);
            }
            (p.clone(), has)
        }
        None if disposition == 1 => return Err(OBJECT_NAME_NOT_FOUND),
        None => {
            if names.dirs.contains(&key) {
                return Err(OBJECT_NAME_INVALID);
            }
            let path = format!(r"\Device\NamedPipe\{name}");
            device_security::admit_new_pipe(&name)?;
            // Who makes it gets what he wants.
            let security = Mutex::new(of_subject("File", a.security, &effective(), 0));
            (Arc::new(Pipe { key: key.clone(), path, config, message, max, timeout, security }), spelled("File", access))
        }
    };
    let queue = |quota, messages, impatient| Queue { quota, messages, impatient, ..Default::default() };
    let i = Arc::new(Instance {
        pipe: pipe.clone(),
        state: Mutex::new(State {
            // A client can come before the server asks for one, unless this end is there only
            // to keep the name.
            phase: if cx.d(1) & 0xF200_0003 != 0 { LISTENING } else { DISCONNECTED },
            turn: 0,
            open: [true, false],
            to: [queue(inbound, messages, impatient), queue(outbound, false, false)],
            listeners: vec![],
            server: (me().pid, me().session.load(Relaxed)),
            client: (0, 0),
            token: None,
            follows: None,
            attributes: HashMap::new(),
        }),
    });
    let mut done = vec![];
    if !key.is_empty() {
        names.pipes.entry(key.clone()).or_default().push(i.clone());
        if i.state.lock().phase == LISTENING {
            done = names.announce(&key);
        }
    }
    drop(names);
    io::finish(done);
    new_end(cx, pipe.path.clone(), options, has, Some(Link { pipe: i, side: SERVER, turn: 0 }))?;
    cx.put(3, [0u64, if created { 2 } else { 1 }]);
    Ok(SUCCESS)
}

/// The descriptor of the pipe that an end is of: all its instances have the same.
pub fn security(e: &End) -> Option<&Mutex<Arc<Descriptor>>> {
    e.at.as_ref().map(|l| &l.pipe.pipe.security)
}

/// Called with the last handle: the other end can read what is there, then it is broken.
pub fn closed(t: &mut Tables, e: &End) {
    let Some(l) = &e.at else { return };
    let mut done = vec![];
    {
        // Nobody finds the instance from here on.
        let mut names = kernel().pipes.lock();
        let key = &l.pipe.pipe.key;
        if l.side == SERVER && let Some(v) = names.pipes.get_mut(key) {
            v.retain(|i| !Arc::ptr_eq(i, &l.pipe));
            if v.is_empty() {
                names.pipes.remove(key);
            }
        }
    }
    {
        let mut s = l.pipe.state.lock();
        let s = &mut *s;
        // A client that was disconnected has nothing left to do with the instance.
        if l.side == CLIENT && l.turn != s.turn {
            return;
        }
        s.open[l.side] = false;
        for r in s.listeners.drain(..) {
            r.settle(PIPE_BROKEN, 0, &[]);
            done.push(r);
        }
        s.to[l.side].clear(PIPE_BROKEN, &mut done);
        let out = &mut s.to[1 - l.side];
        if s.open[1 - l.side] && s.phase == CONNECTED {
            s.phase = CLOSING;
            for e in out.entries.iter_mut() {
                if let Some(w) = e.by.clone() {
                    out.used += e.len - e.at;
                    e.keep(&mut done, &w);
                }
            }
            for r in out.readers.drain(..).chain(out.flushers.drain(..)) {
                r.settle(PIPE_BROKEN, 0, &[]);
                done.push(r);
            }
        } else {
            out.clear(PIPE_BROKEN, &mut done);
            if s.phase == LISTENING {
                s.phase = DISCONNECTED;
            }
        }
    }
    for r in done {
        io::finish_in(t, &r);
    }
}

impl Link {
    fn state(&self) -> Result<Guard<'_, State>> {
        let s = self.pipe.state.lock();
        let valid = s.open[self.side] && (self.side == SERVER || self.turn == s.turn);
        if valid { Ok(s) } else { Err(PIPE_DISCONNECTED) }
    }
    /// Runs a change of the state, and then makes known what has ended because of it.
    fn change<R>(&self, f: impl FnOnce(&mut State, &mut Done) -> Result<R>) -> Result<R> {
        let mut done = vec![];
        let r = f(&mut *self.state()?, &mut done);
        io::finish(done);
        r
    }

    fn read(&self, r: Option<&Arc<Request>>, buf: u64, len: usize) -> Result<(Status, u64)> {
        self.change(|s, done| {
            match s.phase {
                DISCONNECTED => return Err(PIPE_DISCONNECTED),
                LISTENING => return Err(PIPE_LISTENING),
                _ => {}
            }
            let q = &mut s.to[self.side];
            if !q.entries.is_empty() {
                return Ok(q.take(buf, len, done));
            }
            if s.phase == CLOSING {
                return Err(PIPE_BROKEN);
            }
            if q.impatient {
                return Err(PIPE_EMPTY);
            }
            q.readers.extend(r.cloned());
            Err(PENDING)
        })
    }

    fn write(&self, r: Option<&Arc<Request>>, buf: u64, len: usize, force: bool) -> Result<(Status, u64)> {
        let data: &[u8] = unsafe { vm::slice(buf, len) };
        self.change(|s, done| {
            match s.phase {
                DISCONNECTED => return Err(PIPE_DISCONNECTED),
                LISTENING => return Err(PIPE_LISTENING),
                CLOSING => return Err(PIPE_CLOSING),
                _ => {}
            }
            if self.side == CLIENT && let Some((from, level)) = &mut s.follows {
                let own = effective();
                if s.token.is_none() || !Arc::ptr_eq(&own, from) {
                    s.token = Some(own.copy(2, own.at_most(*level)).into());
                    *from = own;
                }
            }
            let impatient = s.to[self.side].impatient;
            s.to[1 - self.side].give(data, self.pipe.pipe.message, (impatient, force), r, done)
        })
    }

    /// Whether the end may read or write at all.
    fn may(&self, write: bool) -> bool {
        let config = self.pipe.pipe.config;
        config == DUPLEX || (config == INBOUND) == ((self.side == CLIENT) == write)
    }
}

/// NtReadFile and NtWriteFile.
pub fn transfer(cx: &mut Cx, c: Call, e: &End, write: bool) -> Result<Status> {
    let (buf, len) = (cx.a(5), cx.d(6) as usize);
    let l = e.at.as_ref().ok_or(INVALID_PARAMETER)?;
    needs(c.access, if write { right::WRITE_DATA } else { right::READ_DATA })?;
    if !l.may(write) {
        return Err(INVALID_PARAMETER);
    }
    c.run(cx, l.pipe.clone(), (buf, len), (None, false), |r| match write {
        true => l.write(r, buf, len, false),
        false => l.read(r, buf, len),
    })
}

/// NtFlushBuffersFile waits until the other end has read everything.
pub fn flush(cx: &mut Cx, e: &End, iosb: u64) -> Result<Status> {
    let c = io::begin_with(cx.a(0), [0, 0, 0, iosb])?;
    let Some(l) = &e.at else { return c.end(cx, Ok((SUCCESS, 0))) };
    needs(c.access, right::WRITE_DATA)?;
    drain(cx, c, l, true)
}
fn drain(cx: &mut Cx, c: Call, l: &Link, waits: bool) -> Result<Status> {
    c.run(cx, l.pipe.clone(), (0, 0), (None, waits), |r| {
        l.change(|s, _| {
            match s.phase {
                DISCONNECTED => return Err(PIPE_DISCONNECTED),
                LISTENING => return Err(PIPE_LISTENING),
                CLOSING => return Err(PIPE_CLOSING),
                _ => {}
            }
            let q = &mut s.to[1 - l.side];
            if q.entries.is_empty() {
                return Ok((SUCCESS, 0));
            }
            q.flushers.extend(r.cloned());
            Err(PENDING)
        })
    })
}

const DISCONNECT: u32 = 0x11_0004;
const LISTEN: u32 = 0x11_0008;
const PEEK: u32 = 0x11_400C;
const WAIT: u32 = 0x11_0018;
const IMPERSONATE: u32 = 0x11_001C;
const SET_CLIENT_PROCESS: u32 = 0x11_0020;
const QUERY_CLIENT_PROCESS: u32 = 0x11_0024;
const GET_PIPE_ATTRIBUTE: u32 = 0x11_0028;
const SET_PIPE_ATTRIBUTE: u32 = 0x11_002C;
const GET_CONNECTION_ATTRIBUTE: u32 = 0x11_0030;
const SET_CONNECTION_ATTRIBUTE: u32 = 0x11_0034;
const GET_HANDLE_ATTRIBUTE: u32 = 0x11_0038;
const SET_HANDLE_ATTRIBUTE: u32 = 0x11_003C;
/// The same as NtFlushBuffersFile.
const FLUSH: u32 = 0x11_8040;
const QUERY_CLIENT_PROCESS_V2: u32 = 0x11_0054;
const TRANSCEIVE: u32 = 0x11_C017;

/// NtFsControlFile.
pub fn control(cx: &mut Cx, c: Call, e: &End) -> Result<Status> {
    let (code, input, n) = (cx.d(5), cx.a(6), cx.d(7) as usize);
    let (out, room) = (cx.a(8), cx.d(9) as usize);
    for right in right::to_control(code) {
        needs(c.access, right)?;
    }
    let Some(l) = &e.at else {
        return if code == WAIT { wait(cx, c, input, n) } else { Err(INVALID_DEVICE_REQUEST) };
    };
    let server = |ok: bool| if ok { Ok(()) } else { Err(ILLEGAL_FUNCTION) };
    match code {
        LISTEN => {
            server(l.side == SERVER)?;
            return c.run(cx, l.pipe.clone(), (0, 0), (None, false), |r| listen(l, r));
        }
        FLUSH => return drain(cx, c, l, false),
        TRANSCEIVE => {
            let sent = Cell::new(false);
            return c.run(cx, l.pipe.clone(), (out, room), (None, false), |r| {
                if !sent.get() {
                    {
                        let s = l.state()?;
                        let q = &s.to[l.side];
                        match s.phase {
                            CONNECTED => {}
                            CLOSING => return Err(PIPE_BROKEN),
                            _ => return Err(INVALID_PIPE_STATE),
                        }
                        if l.pipe.pipe.config != DUPLEX || !q.messages {
                            return Err(INVALID_READ_MODE);
                        }
                        if !q.entries.is_empty() || !q.readers.is_empty() {
                            return Err(PIPE_BUSY);
                        }
                    }
                    l.write(None, input, n, true)?;
                    sent.set(true);
                }
                l.read(r, out, room)
            });
        }
        _ => {}
    }
    let result = match code {
        DISCONNECT => server(l.side == SERVER).and_then(|()| disconnect(l)),
        PEEK => peek(l, out, room),
        IMPERSONATE => server(l.side == SERVER).and_then(|()| {
            let s = l.state()?;
            if s.phase < CONNECTED {
                return Err(PIPE_DISCONNECTED);
            }
            let token = s.token.clone().ok_or(CANNOT_IMPERSONATE)?;
            thread().impersonate(Some(token));
            Ok(0)
        }),
        SET_CLIENT_PROCESS => {
            if n < 16 {
                return Err(INVALID_PARAMETER);
            }
            let [session, pid]: [u64; 2] = unsafe { vm::read(input) };
            l.change(|s, _| {
                s.client = (pid as u32, session as u32);
                Ok(0)
            })
        }
        QUERY_CLIENT_PROCESS | QUERY_CLIENT_PROCESS_V2 => {
            let (pid, session) = l.state()?.client;
            reply(out, room as u32, 0, &Blob::default().q(session.into()).q(pid.into()).0).map(|_| 16)
        }
        GET_PIPE_ATTRIBUTE | GET_CONNECTION_ATTRIBUTE | GET_HANDLE_ATTRIBUTE => {
            let name = text(input, n).0;
            let s = l.state()?;
            let id = |v: u32| u64::from(v).to_le_bytes()[..if room >= 8 { 8 } else { 4 }].to_vec();
            let value = match (code, name.as_str()) {
                (_, "ServerProcessId") => id(s.server.0),
                (_, "ServerSessionId") => id(s.server.1),
                (GET_CONNECTION_ATTRIBUTE, "ClientProcessId") => id(s.client.0),
                (GET_CONNECTION_ATTRIBUTE, "ClientSessionId") => id(s.client.1),
                _ => s.attributes.get(&(code, name)).cloned().ok_or(NOT_FOUND)?,
            };
            if value.len() > room {
                return Err(BUFFER_TOO_SMALL);
            }
            unsafe { vm::store(out, &value) };
            Ok(value.len() as u64)
        }
        SET_PIPE_ATTRIBUTE | SET_CONNECTION_ATTRIBUTE | SET_HANDLE_ATTRIBUTE => {
            let (name, value) = text(input, n);
            l.change(|s, _| {
                s.attributes.insert((code - 4, name), value.to_vec());
                Ok(0)
            })
        }
        _ => {
            gap!("pipe control {code:#x} on {}", e.path);
            Err(INVALID_DEVICE_REQUEST)
        }
    };
    let result = match result {
        // Peek has more to show than fits.
        Ok(n) if n >> 32 != 0 => Ok((BUFFER_OVERFLOW, n & 0xFFFF_FFFF)),
        r => r.map(|n| (SUCCESS, n)),
    };
    c.end(cx, result)
}

/// A name that ends with a zero, and the value behind it.
fn text(p: u64, n: usize) -> (String, &'static [u8]) {
    let b: &[u8] = unsafe { vm::slice(p, n) };
    let end = b.iter().position(|c| *c == 0).unwrap_or(n);
    (String::from_utf8_lossy(&b[..end]).into_owned(), b.get(end + 1..).unwrap_or_default())
}

fn listen(l: &Link, r: Option<&Arc<Request>>) -> Result<(Status, u64)> {
    let mut names = kernel().pipes.lock();
    let mut done = vec![];
    let result = {
        let mut s = l.state()?;
        match s.phase {
            CONNECTED => return Err(PIPE_CONNECTED),
            CLOSING => return Err(PIPE_CLOSING),
            DISCONNECTED => {
                s.phase = LISTENING;
                done = names.announce(&l.pipe.pipe.key);
            }
            _ => {}
        }
        if s.to[SERVER].impatient {
            Err(PIPE_LISTENING)
        } else {
            s.listeners.extend(r.cloned());
            Err(PENDING)
        }
    };
    drop(names);
    io::finish(done);
    result
}

fn disconnect(l: &Link) -> Result<u64> {
    l.change(|s, done| {
        if s.phase == DISCONNECTED {
            return Err(PIPE_DISCONNECTED);
        }
        for r in s.listeners.drain(..) {
            r.settle(PIPE_DISCONNECTED, 0, &[]);
            done.push(r);
        }
        s.to.iter_mut().for_each(|q| q.clear(PIPE_DISCONNECTED, done));
        s.phase = DISCONNECTED;
        s.turn += 1;
        s.open[CLIENT] = false;
        (s.token, s.follows) = (None, None);
        Ok(0)
    })
}

/// The size of what is returned; the upper half is set if there was more.
fn peek(l: &Link, out: u64, room: usize) -> Result<u64> {
    if room < 16 {
        return Err(INVALID_PARAMETER);
    }
    let s = l.state()?;
    let q = &s.to[l.side];
    match s.phase {
        CONNECTED => {}
        CLOSING if !q.entries.is_empty() => {}
        CLOSING => return Err(PIPE_BROKEN),
        DISCONNECTED => return Err(PIPE_DISCONNECTED),
        _ => return Err(INVALID_PIPE_STATE),
    }
    let (mut n, mut more) = (0, false);
    for e in &q.entries {
        let k = (e.len - e.at).min(room - 16 - n);
        let to = out + 16 + n as u64;
        match &e.by {
            None => unsafe { vm::store(to, &e.data[e.at..][..k]) },
            Some(w) => _ = w.pull(e.at, to, k),
        }
        n += k;
        more = k < e.len - e.at;
        if q.messages || more {
            break;
        }
    }
    let message = l.pipe.pipe.message;
    let count = if message { q.entries.len() as u32 } else { 0 };
    let first = q.entries.front().filter(|_| message).map_or(0, |e| (e.len - e.at) as u32);
    put(out, [s.phase, q.available() as u32, count, first]);
    Ok((16 + n) as u64 | u64::from(more && q.messages) << 32)
}

/// FSCTL_PIPE_WAIT: until an instance of the named pipe listens.
fn wait(cx: &mut Cx, c: Call, input: u64, n: usize) -> Result<Status> {
    if n < 14 {
        return Err(INVALID_PARAMETER);
    }
    let (len, given): (u32, u8) = unsafe { (vm::read(input + 8), vm::read(input + 12)) };
    if len as usize > n - 14 {
        return Err(INVALID_PARAMETER);
    }
    let w: Vec<u16> = (0..u64::from(len / 2)).map(|i| unsafe { vm::read(input + 14 + 2 * i) }).collect();
    let key = String::from_utf16_lossy(&w).trim_start_matches('\\').to_lowercase();
    let key = meant(key);
    let timeout: i64 = match kernel().pipes.lock().pipes.get(&key) {
        None => return Err(OBJECT_NAME_NOT_FOUND),
        Some(_) if given != 0 => unsafe { vm::read(input) },
        Some(v) => v[0].pipe.timeout,
    };
    let until = deadline(&raw const timeout as u64);
    c.run(cx, Arc::new(Waits), (0, 0), (until, false), |r| {
        let mut names = kernel().pipes.lock();
        let all = names.pipes.get(&key).ok_or(OBJECT_NAME_NOT_FOUND)?;
        if all.iter().any(|i| i.state.lock().phase == LISTENING) {
            return Ok((SUCCESS, 0));
        }
        names.waiters.extend(r.map(|r| (key.clone(), r.clone())));
        Err(PENDING)
    })
}

/// NtQueryInformationFile.
pub fn query(cx: &mut Cx, e: &End) -> Result<Status> {
    let (iosb, buf, len, class) = (cx.a(1), cx.a(2), cx.d(3), cx.d(4));
    let has = tables().handle(ob::holder(), cx.a(0))?.access;
    if matches!(class, 4 | 18 | 23 | 24 | 25) {
        needs(has, right::READ_ATTRIBUTES)?;
    }
    let b = Blob::default();
    let name = || format!("\\{}", below(&e.path).unwrap_or_default());
    let b = match (class, &e.at) {
        (4, _) => b.zero(32).d(0x80).d(0),
        (5, Some(l)) => {
            let s = l.state()?;
            let q = &s.to[l.side];
            b.q((q.quota + s.to[1 - l.side].quota) as u64).q(q.available() as u64).d(1).b(1).b(0).w(0)
        }
        (5, None) => b.q(0).q(0).d(1).b(0).b(1).w(0),
        (6, _) => b.q(e as *const End as u64),
        (7, _) => b.d(0),
        (8, _) => b.d(has),
        (9, _) => {
            let n = name();
            b.d(n.encode_utf16().count() as u32 * 2).wide(&n)
        }
        (14, _) => b.q(e.pos.load(Relaxed)),
        (16, _) => b.d(if e.io.sync { 0x20 } else { 0 }),
        (17, _) => b.d(0),
        (23, Some(l)) => {
            let s = l.state()?;
            b.d(s.to[l.side].messages.into()).d(s.to[l.side].impatient.into())
        }
        (24, Some(l)) => {
            let p = &l.pipe.pipe;
            // The names come before an instance in the lock order.
            let count = kernel().pipes.lock().pipes.get(&p.key).map_or(1, |v| v.len() as u32);
            let s = l.state()?;
            let (mine, other) = (&s.to[l.side], &s.to[1 - l.side]);
            b.d(p.message.into())
                .d(p.config)
                .d(p.max)
                .d(count)
                .d(s.to[SERVER].quota as u32)
                .d(mine.available() as u32)
                .d(s.to[CLIENT].quota as u32)
                .d(other.quota.saturating_sub(other.used) as u32)
                .d(s.phase)
                .d(l.side as u32 ^ 1)
        }
        (25, Some(_)) => b.zero(16),
        (41, _) => b.d(e.io.modes.load(Relaxed)),
        _ => {
            note!("pipe information class {class}");
            return Err(INVALID_PARAMETER);
        }
    };
    let n = b.0.len();
    if class == 9 && (8..n).contains(&(len as usize)) {
        unsafe { vm::store(buf, &b.0[..len as usize]) };
        put_status(iosb, BUFFER_OVERFLOW, len.into());
        return Ok(BUFFER_OVERFLOW);
    }
    reply(buf, len, 0, &b.0)?;
    put_status(iosb, SUCCESS, n as u64);
    Ok(SUCCESS)
}

/// NtSetInformationFile.
pub fn set(cx: &mut Cx, e: &End) -> Result<Status> {
    let (buf, len, class) = (cx.a(2), cx.d(3), cx.d(4));
    if matches!(class, 4 | 23 | 25) {
        needs(tables().handle(ob::holder(), cx.a(0))?.access, right::WRITE_ATTRIBUTES)?;
    }
    match (class, &e.at) {
        (23, Some(l)) => {
            if len < 8 {
                return Err(INFO_LENGTH_MISMATCH);
            }
            let [mode, completion]: [u32; 2] = unsafe { vm::read(buf) };
            if mode > 1 || completion > 1 {
                return Err(INVALID_PARAMETER);
            }
            if mode == 1 && !l.pipe.pipe.message {
                return Err(INVALID_PARAMETER);
            }
            l.change(|s, _| {
                (s.to[l.side].messages, s.to[l.side].impatient) = (mode == 1, completion == 1);
                Ok(())
            })?;
        }
        (14, _) => {
            if len < 8 {
                return Err(INFO_LENGTH_MISMATCH);
            }
            let to: u64 = unsafe { vm::read(buf) };
            if !e.io.sync || to >> 63 != 0 {
                return Err(INVALID_PARAMETER);
            }
            e.pos.store(to, Relaxed);
        }
        // Times, collection of remote data, priority hint.
        (4 | 25 | 43, _) => {}
        _ => {
            gap!("NtSetInformationFile class {class} on a pipe");
            return Err(INVALID_PARAMETER);
        }
    }
    cx.put(1, [0u64; 2]);
    Ok(SUCCESS)
}

/// NtQueryVolumeInformationFile.
pub fn volume(cx: &mut Cx) -> Result<Status> {
    let b = Blob::default();
    let b = match cx.d(4) {
        1 => b.q(0).d(0).d(18).w(0).wide("NamedPipe"),
        3 => b.q(0).q(0).d(1).d(1),
        // FILE_DEVICE_NAMED_PIPE
        4 => b.d(0x11).d(0),
        5 => b.d(2).d(1024).d(8).wide("NPFS"),
        7 => b.q(0).q(0).q(0).d(1).d(1),
        _ => return Err(INVALID_INFO_CLASS),
    };
    reply(cx.a(2), cx.d(3), 0, &b.0)?;
    cx.put(1, [0, b.0.len() as u64]);
    Ok(SUCCESS)
}

pub const TABLE: &[(&str, Handler)] = &[("NtCreateNamedPipeFile", create)];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_are_listed_whole() {
        let list: Vec<u8> = "netlogon\0lsarpc\0\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(lists(&list, "LSARPC"));
        assert!(!lists(&list, "lsa") && !lists(&list, ""));
    }
}

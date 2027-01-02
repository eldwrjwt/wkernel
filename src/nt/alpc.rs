//! Local procedure calls: ALPC ports, and the older LPC calls on top of them.
//!
//! A server makes a named connection port. Each client that connects gets a client port,
//! and the server a communication port that stands for that client. What clients send
//! arrives in the queue of the connection port; what the server sends without being asked
//! arrives in the queue of the client port. The reply to a synchronous request goes to the
//! waiting thread directly.
//!
//! Lock order: the object tables come before a port's state, and no two states are held at
//! the same time.
use super::{
    Attributes, Blob, Cx, Handler, put, reply,
    sync::deadline,
    message::{self, Form, HEADER, Raw},
    rights, security,
    token::{Token, effective},
    ustr,
};
use crate::{
    kernel::{self, Thread, me, thread},
    lock::Mutex,
    ob::{self, Handle, ObjId, Object, Section, Tables, tables},
    status::*,
    vm::{self, *},
};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::*},
    },
    time::Instant,
};

pub const SYSTEM_PROCESS: u32 = 4;

const REQUEST: u16 = 1;
const REPLY: u16 = 2;
const DATAGRAM: u16 = 3;
const PORT_CLOSED: u16 = 5;
const THREAD_ENDED: u16 = 6;
const CONNECTION_REQUEST: u16 = 10;
const CONNECTION_REPLY: u16 = 11;
/// In place of the kind of a message whose sender has left or does not want an answer any more.
const CANCELED: u16 = 12;
/// A server does not want a client. That is no message, but how its receive ends.
const REFUSAL: u16 = 0xFF;
/// There has to be an answer.
const CONTINUATION: u16 = 0x2000;

const RELEASE_MESSAGE: u32 = 0x1_0000;
const SYNC_REQUEST: u32 = 0x2_0000;
const WAIT_ALERTABLE: u32 = 0x20_0000;
/// Port attributes. Without the first a client only gets answers.
const TAKES_REQUESTS: u32 = 0x2_0000;
const SEVERAL_HANDLES: u32 = 0x200_0000;
const LPC_PORT: u32 = 0x1000;
const WAITABLE_PORT: u32 = 0x4_0000;

const ATTR_SECURITY: u32 = 1 << 31;
const ATTR_VIEW: u32 = 1 << 30;
const ATTR_CONTEXT: u32 = 1 << 29;
const ATTR_HANDLE: u32 = 1 << 28;
const ATTR_TOKEN: u32 = 1 << 27;
/// In the order they have in memory.
const ATTRIBUTES: [(u32, u64); 7] = [
    (ATTR_SECURITY, 0x18),
    (ATTR_VIEW, 0x20),
    (ATTR_CONTEXT, 0x20),
    (ATTR_HANDLE, 0x18),
    (ATTR_TOKEN, 0x18),
    (1 << 26, 8),
    (1 << 25, 8),
];

/// The sender is a driver.
const FROM_KERNEL: u16 = 0x8000;
const DISCONNECTED: Status = 0xC000_0037;
const REFUSED: Status = 0xC000_0041;
const MISMATCH: Status = 0xC000_021F;
const PORT_IS_CLOSED: Status = 0xC000_0700;
const MESSAGE_LOST: Status = 0xC000_0701;
const INVALID_MESSAGE: Status = 0xC000_0702;
const REQUEST_CANCELED: Status = 0xC000_0703;
const REQUESTS_NOT_ALLOWED: Status = 0xC000_0707;
/// A message is canceled that the receiver has read already.
const READ_ALREADY: Status = 0x4000_002E;
const MESSAGE_TOO_LONG: Status = 0xC000_002F;
/// SecurityIdentification: a server may see who the client is, but not act as it.
const IDENTIFICATION: u32 = 1;
/// SecurityImpersonation: a server may do all on this machine that the client may.
const IMPERSONATION: u32 = 2;
/// In place of the number of a security context: who the sender is now.
const SENDER_NOW: u64 = -2i64 as u64;

/// What of the kernel listens on a port.
#[derive(Clone, Copy, PartialEq)]
enum Service {
    /// The security reference monitor, which takes commands of the local security authority.
    Security,
    /// The power manager, which tells its service in user mode about changes. Here none ever happen.
    Power,
}

pub struct Port {
    /// 0 before there is an object, and when it is gone.
    id: AtomicU64,
    pub pid: u32,
    max: usize,
    /// Its owner waits for the port itself to be signaled, never in a receive.
    waitable: AtomicBool,
    /// Its owner asks for the handles of a message one by one and is only told how many there are.
    fetches: AtomicBool,
    /// It has a name where the endpoints of RPC are.
    endpoint: AtomicBool,
    /// A client that only gets answers.
    quiet: AtomicBool,
    /// Disconnected: no more messages come in or go out. Set under the lock of the queue that the
    /// messages for this port are in, so that none is counted afterwards.
    cut: AtomicBool,
    /// There is no handle any more. Set under the same lock.
    closed: AtomicBool,
    /// A communication port has the connection port, whose queue it uses.
    of: Option<Arc<Port>>,
    /// The server is this kernel, which answers at once in the thread that asks.
    kernel: Option<Service>,
    context: AtomicU64,
    /// How many messages there were for this port, whichever queue they are in. The RPC library
    /// gives up what belongs to a port once it has received that many, so each that is counted can
    /// be received, and each completion belongs to one that is counted.
    messages: AtomicU32,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    queue: VecDeque<Arc<Message>>,
    /// Threads waiting for a message; the last one is woken first.
    readers: Vec<Arc<Thread>>,
    /// Messages that were received and can be replied to.
    pending: HashMap<u32, Arc<Message>>,
    completion: Option<(ObjId, u64)>,
    /// A callback object of a driver, and what to tell it.
    callback: Option<(u64, u64)>,
    /// The other end. Weak, since both know each other. Until a client is accepted it is the port
    /// that it asked.
    peer: Weak<Port>,
    connected: bool,
    sections: HashMap<u64, Arc<Section>>,
    views: HashMap<u64, View>,
    /// The views that came with messages, by message.
    received: HashMap<u32, u64>,
    /// Those that came with messages, by message, until the receiver has fetched them: handle, kind
    /// and access.
    handles: HashMap<u32, Vec<[u32; 3]>>,
    next: u64,
    /// The client as the server may take its place.
    client: Client,
    /// Clients of messages that name them, by number.
    contexts: HashMap<u64, Arc<Token>>,
}

/// Who a server acts as when it takes the place of its client, and how far that goes.
struct Client {
    level: u32,
    /// Who the client was when it connected, if the server does not see later changes.
    token: Option<Arc<Token>>,
}
impl Default for Client {
    fn default() -> Self {
        Client { level: IMPERSONATION, token: None }
    }
}
impl Client {
    /// As SECURITY_QUALITY_OF_SERVICE says: length, level, whether changes are seen.
    fn new(quality: u64) -> Client {
        if quality == 0 {
            return Client::default();
        }
        let (level, dynamic) = unsafe { (vm::read::<u32>(quality + 4), vm::read::<u8>(quality + 8) != 0) };
        Client { level, token: (!dynamic).then(|| acting(&effective(), level)) }
    }
}
/// Who this thread acts as, for a server as ALPC_SECURITY_ATTR says: flags, quality of service and
/// the number of the context.
fn security_context(a: u64) -> Arc<Token> {
    let level = match unsafe { vm::read::<u64>(a + 8) } {
        0 => IMPERSONATION,
        quality => unsafe { vm::read(quality + 4) },
    };
    acting(&effective(), level)
}
/// A token for a thread that takes the place of who has `token`, with no more than `level`.
fn acting(token: &Arc<Token>, level: u32) -> Arc<Token> {
    // One with a descriptor of its own is not for others.
    let fits = token.kind == 2 && token.level <= level && token.security.lock().is_none();
    if fits { token.clone() } else { token.copy(2, level).into() }
}

#[derive(Clone)]
struct View {
    /// The port that it was made for, whose end is the end of this note at the other side.
    of: Weak<Port>,
    section: Arc<Section>,
    offset: u64,
    size: u64,
}

struct Message {
    id: u32,
    kind: u16,
    canceled: AtomicBool,
    data: Vec<u8>,
    from: (u32, u32),
    /// The sender's port.
    port: Arc<Port>,
    /// The one it is for: a server's messages are in the queue that it listens on, but each is for
    /// the port that stands for the client.
    to: Arc<Port>,
    context: u64,
    /// The thread that waits for the reply.
    waiter: Option<Arc<Thread>>,
    answer: Mutex<Option<Result<Answer>>>,
    view: Option<View>,
    /// Where the receiver has the view.
    remote: AtomicU64,
    handles: Mutex<Vec<Handle>>,
    token: Arc<Token>,
    /// How far the receiver may go in the sender's place.
    level: u32,
    /// Its number among the messages for that port.
    number: AtomicU32,
}
struct Answer {
    number: u32,
    kind: u16,
    data: Vec<u8>,
    from: (u32, u32),
    handles: Vec<Handle>,
    view: Option<View>,
}

impl Drop for Message {
    fn drop(&mut self) {
        for h in self.handles.lock().drain(..) {
            // Dropping may happen under the lock of the tables.
            leak_later(h);
        }
    }
}
/// References of messages that were never received.
fn leak_later(h: Handle) {
    note!("a handle in an unread message stays open: object {}", h.id.0);
}

impl Message {
    fn new(id: u32, kind: u16, data: Vec<u8>, port: &Arc<Port>, to: &Arc<Port>) -> Message {
        Message {
            id,
            kind,
            canceled: AtomicBool::new(false),
            data,
            from: (port.pid, 0),
            port: port.clone(),
            to: to.clone(),
            context: 0,
            waiter: None,
            answer: Mutex::new(None),
            view: None,
            remote: AtomicU64::new(0),
            handles: Mutex::default(),
            token: Arc::new(Token::system()),
            level: IMPERSONATION,
            number: AtomicU32::new(0),
        }
    }
    /// The kind that its receiver sees.
    fn kind(&self) -> u16 {
        if self.canceled.load(Relaxed) { CANCELED } else { self.kind }
    }
    /// Whether there has to be an answer.
    fn asks(&self) -> bool {
        matches!(self.kind & 0xFF, REQUEST | CONNECTION_REQUEST)
    }
    /// The receiver does not get the handles.
    fn give_up(&self, t: &mut Tables) {
        self.handles.lock().drain(..).for_each(|h| t.unref(h.id));
    }
    /// Ends the wait for an answer, if nothing else has. Without a thread that waits, the request
    /// itself has to go back to its sender, and this is what gets there.
    fn fail(&self, r: Status) -> Option<Arc<Message>> {
        let mut answer = self.answer.lock();
        if !self.asks() || answer.is_some() {
            return None;
        }
        *answer = Some(Err(r));
        if let Some(w) = &self.waiter {
            w.bell.ring();
            return None;
        }
        let mut back = Message::new(self.id, CANCELED, self.data.clone(), &self.to, &self.port);
        back.context = self.context;
        Some(back.into())
    }
}

fn message_id() -> u32 {
    // Ids of messages have to be unique among all processes.
    kernel::kernel().next_message.fetch_add(4, Relaxed)
}

impl State {
    /// The next message, if there is one and it is not too long.
    fn take(&mut self, room: Option<u64>) -> Result<Option<Arc<Message>>> {
        let Some(m) = self.queue.front() else { return Ok(None) };
        if room.is_some_and(|r| r < (HEADER + m.data.len()) as u64) {
            return Err(BUFFER_TOO_SMALL);
        }
        if m.asks() && !m.canceled.load(Relaxed) {
            self.pending.insert(m.id, m.clone());
        }
        let m = self.queue.pop_front();
        if m.as_ref().is_some_and(|m| m.kind == REFUSAL) { Err(REFUSED) } else { Ok(m) }
    }
}

/// Who has to hear that a message is in a queue now.
struct News {
    queue: Arc<Port>,
    reader: Option<Arc<Thread>>,
    completion: Option<(ObjId, u64)>,
    callback: Option<(u64, u64)>,
}
impl News {
    fn tell(self, t: &mut Tables) {
        if let Some(r) = self.reader {
            r.bell.ring();
        }
        if let Some((object, context)) = self.callback {
            crate::km::notify_later(object, context);
        }
        if let Some((port, key)) = self.completion {
            t.post(port, [key, 0, 0, 0]);
        } else if let Some(id) = self.queue.id() {
            t.changed(id);
        }
    }
}

/// Puts a message into the queue that its receiver reads, where it is counted.
fn enqueue(m: &Arc<Message>) -> Result<News> {
    let queue = m.to.queue().clone();
    let mut s = queue.state.lock();
    let gone = [&queue, &m.to].iter().any(|p| p.cut.load(Acquire));
    match m.kind & 0xFF {
        // What comes back to its sender belongs to what there was before that left.
        CANCELED if queue.closed.load(Acquire) || m.to.closed.load(Acquire) => return Err(DISCONNECTED),
        CANCELED => {}
        REPLY | CONNECTION_REPLY | PORT_CLOSED | REFUSAL if gone => return Err(REQUEST_CANCELED),
        REPLY | CONNECTION_REPLY | PORT_CLOSED | REFUSAL => {}
        _ if gone || m.port.cut.load(Acquire) => return Err(DISCONNECTED),
        _ if m.to.quiet.load(Acquire) => return Err(REQUESTS_NOT_ALLOWED),
        _ => {}
    }
    m.number.store(m.to.count(), Relaxed);
    s.queue.push_back(m.clone());
    let (reader, completion, callback) = (s.readers.pop(), s.completion, s.callback);
    drop(s);
    Ok(News { queue, reader, completion, callback })
}

impl Port {
    fn new(max: usize, of: Option<Arc<Port>>) -> Arc<Port> {
        Port::with_owner(me().pid, max, of)
    }
    fn with_owner(pid: u32, max: usize, of: Option<Arc<Port>>) -> Arc<Port> {
        Arc::new(Port {
            id: AtomicU64::new(0),
            waitable: AtomicBool::new(false),
            fetches: AtomicBool::new(false),
            pid,
            endpoint: AtomicBool::new(false),
            quiet: AtomicBool::new(false),
            cut: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            max,
            kernel: of.as_ref().and_then(|p| p.kernel),
            // Servers may also accept a client through the port for another one.
            of: of.map(|p| p.queue().clone()),
            context: AtomicU64::new(0),
            messages: AtomicU32::new(0),
            state: Mutex::default(),
        })
    }
    /// The number of one more message for this port.
    fn count(&self) -> u32 {
        self.messages.fetch_add(1, AcqRel) + 1
    }
    fn id(&self) -> Option<ObjId> {
        self.id.load(Acquire).checked_sub(1).map(|i| ObjId(i as u32))
    }
    /// The port whose queue is read through this one.
    fn queue(self: &Arc<Self>) -> &Arc<Port> {
        self.of.as_ref().unwrap_or(self)
    }
    pub fn ready(self: &Arc<Self>) -> bool {
        let q = self.queue();
        !q.state.lock().queue.is_empty() || q.closed.load(Acquire)
    }
    /// The next message, if it fits; waits for one.
    fn pop(&self, room: Option<u64>, until: Option<Instant>, alertable: bool) -> Result<Arc<Message>> {
        let t = thread();
        loop {
            let count = t.bell.count();
            {
                let mut s = self.state.lock();
                s.readers.retain(|r| r.tid != t.tid);
                if let Some(m) = s.take(room)? {
                    return Ok(m);
                }
                if self.closed.load(Acquire) {
                    return Err(PORT_IS_CLOSED);
                }
                // Whoever is told of messages in another way comes for them only.
                if s.completion.is_some() || self.waitable.load(Acquire) {
                    return Err(UNSUCCESSFUL);
                }
                if until.is_none_or(|u| u > Instant::now()) && !t.dying() {
                    s.readers.push(t.clone());
                }
            }
            let leave = |r| {
                self.state.lock().readers.retain(|r| r.tid != t.tid);
                Err(r)
            };
            if t.dying() {
                return leave(THREAD_IS_TERMINATING);
            }
            if alertable && t.alerted_by_apc() {
                return leave(USER_APC);
            }
            if !t.sleep(count, until) {
                let mut s = self.state.lock();
                s.readers.retain(|r| r.tid != t.tid);
                return s.take(room)?.ok_or(TIMEOUT);
            }
        }
    }
}

/// Sends a message on its way to `m.to`.
fn push(m: &Arc<Message>) -> Result<()> {
    if let Some(s) = m.to.kernel {
        s.take(&m.data);
        return Ok(());
    }
    let mut news = enqueue(m).inspect_err(|_| m.give_up(&mut tables()))?;
    let callback = news.callback.take();
    match news.reader.take() {
        // Who waits in a receive needs neither.
        Some(r) if news.completion.is_none() => r.bell.ring(),
        r => News { reader: r, ..news }.tell(&mut tables()),
    }
    if let Some((object, context)) = callback {
        crate::km::callback::notify(object, context, 0);
    }
    Ok(())
}

/// The ports of the kernel, with their names.
pub fn services() -> [(Arc<Port>, &'static str); 2] {
    [(Service::Security, 0x200, r"\SeRmCommandPort"), (Service::Power, 0x1000, r"\PowerPort")].map(|(s, max, name)| {
        let mut p = Arc::into_inner(Port::with_owner(SYSTEM_PROCESS, max, None)).unwrap();
        p.kernel = Some(s);
        (p.into(), name)
    })
}

/// Connects `client` to a port of the kernel. The reference monitor in turn becomes a client
/// of the authority, which waits for that.
fn join(server: &Arc<Port>, client: &Arc<Port>) -> Result<()> {
    let own = Port::new(server.max, Some(server.clone()));
    link(&own, client)?;
    if server.kernel != Some(Service::Security) {
        kernel::kernel().ports.lock().push(own);
        return Ok(());
    }
    let back = Port::new(0x200, None);
    let (m, _) = connect(&back, r"\SeLsaCommandPort", true, vec![0; 0x18], Cargo::default(), false, None)?;
    note!("the reference monitor asks for a connection, message {}", m.id);
    // Ends only know each other weakly, and these have no handles.
    kernel::kernel().ports.lock().extend([own, back]);
    Ok(())
}

impl Service {
    /// Takes a message and returns the reply, in case one is waited for.
    fn take(self, data: &[u8]) -> Vec<u8> {
        let head = &data[..data.len().min(32)];
        match self {
            // The audit policy, and the end of logon sessions.
            Service::Security => note!("command to the reference monitor: {head:02x?}"),
            Service::Power => gap!("message to the power manager: {head:02x?}"),
        }
        vec![0; data.len()]
    }
}

/// The ports that a process has as endpoints of RPC.
pub fn endpoints(pid: u32) -> Vec<Arc<Port>> {
    tables().ports(pid).into_iter().filter(|p| p.endpoint.load(Acquire)).collect()
}

/// A connection of the kernel's own to a server. That may see who asks, but not take his place: it
/// would be the system itself.
pub struct Line(Arc<Port>);
impl Line {
    pub fn new(server: &Arc<Port>, until: Instant) -> Result<Line> {
        let p = Port::new(0x1000, None);
        p.quiet.store(true, Release);
        p.state.lock().client.level = IDENTIFICATION;
        // If it cannot be reached, it is disconnected there.
        reach(&p, server, vec![], Cargo::default(), true, Some(until))?;
        Ok(Line(p))
    }
    /// Sends a request and waits for the answer.
    pub fn ask(&self, data: Vec<u8>, until: Instant) -> Result<Vec<u8>> {
        let raw = Raw { id: 0, kind: 0, data };
        call(&self.0, raw, Cargo::default(), Some(until)).map(|r| r.2.data)
    }
}
impl Drop for Line {
    fn drop(&mut self) {
        // As when the last handle is closed: the server hears of it.
        closed(&mut tables(), &self.0);
    }
}

/// Makes `server` the other end of a client, unless that has left.
fn link(server: &Arc<Port>, client: &Arc<Port>) -> Result<()> {
    for (a, b) in [(server, client), (client, server)] {
        let mut s = a.state.lock();
        if a.cut.load(Acquire) {
            return Err(REQUEST_CANCELED);
        }
        s.peer = Arc::downgrade(b);
        s.connected = true;
    }
    Ok(())
}

/// Nobody waits any more for an answer to what was sent through `p`, and whoever reads it from now
/// on finds it canceled. It stays in its queue, since it was counted. Returns what goes back.
fn cancel(p: &Arc<Port>) -> Vec<Arc<Message>> {
    let Some(peer) = p.state.lock().peer.upgrade() else { return vec![] };
    let s = peer.queue().state.lock();
    let ours = |m: &&Arc<Message>| Arc::ptr_eq(&m.port, p);
    s.queue.iter().filter(ours).for_each(|m| m.canceled.store(true, Relaxed));
    let lost: Vec<_> = s.queue.iter().chain(s.pending.values()).filter(ours).cloned().collect();
    drop(s);
    lost.iter().filter_map(|m| m.fail(MESSAGE_LOST)).collect()
}

/// Lets no more messages through. What was sent to this port can still be read, and the other end is
/// not told before the port is closed.
fn disconnect(p: &Arc<Port>) {
    let s = p.queue().state.lock();
    p.cut.store(true, Release);
    drop(s);
    for m in cancel(p) {
        let _ = push(&m);
    }
}

/// The views that `peer` got through `p` are its own affair from now on: a server may have unmapped
/// them without a word to ALPC, as csrss does, and the port it listens on would keep their memory.
fn forget_views(p: &Arc<Port>, peer: &Arc<Port>) {
    let gone: Vec<_> = peer.queue().state.lock().views.extract_if(|_, v| v.of.as_ptr() == Arc::as_ptr(p)).collect();
    drop(gone);
}

/// Called when the last handle to a port is gone.
pub fn closed(t: &mut Tables, p: &Arc<Port>) {
    // The id may soon be another object's.
    p.id.store(0, Release);
    let (lost, mut readers) = {
        let mut s = p.queue().state.lock();
        p.cut.store(true, Release);
        p.closed.store(true, Release);
        let own = |m: &Arc<Message>| p.of.is_none() || Arc::ptr_eq(&m.to, p);
        let (mut lost, kept): (VecDeque<_>, _) = std::mem::take(&mut s.queue).into_iter().partition(own);
        s.queue = kept;
        lost.extend(s.pending.extract_if(|_, m| own(m)).map(|(_, m)| m));
        (lost, s.readers.clone())
    };
    let (peer, connected) = {
        let mut s = p.state.lock();
        s.sections.clear();
        readers.append(&mut s.readers);
        (s.peer.upgrade(), s.connected)
    };
    readers.iter().for_each(|r| r.bell.ring());
    if let Some(peer) = &peer {
        forget_views(p, peer);
    }
    let mut news = vec![];
    for m in lost {
        m.give_up(t);
        news.extend(m.fail(if m.kind & 0xFF == CONNECTION_REQUEST { REFUSED } else { MESSAGE_LOST }));
    }
    // What goes back to a client that is gone is told of, but cannot be read.
    let completion = p.state.lock().completion;
    for _ in cancel(p) {
        if let Some((port, key)) = completion {
            t.post(port, [key, 0, 0, 0]);
        }
    }
    if let Some(peer) = peer
        && connected
        && !peer.quiet.load(Acquire)
    {
        news.insert(0, Message::new(message_id(), PORT_CLOSED, vec![0; 8], p, &peer).into());
    }
    news.iter().filter_map(|m| enqueue(m).ok()).for_each(|n| n.tell(t));
}

/// Tells the port for the errors of its process that a thread ends. csrss keeps a process and its
/// first thread until then. To be called while the process has its handles.
pub fn thread_ends(t: &mut Tables, p: &kernel::Process, th: &Thread) {
    let port = p.errors.lock().clone();
    if let Some(port) = port
        && !th.told.swap(true, AcqRel)
        && let Ok(news) = ended(&port, message_id(), (th.pid, th.tid), th.started)
    {
        news.tell(t);
    }
}
/// The thread is named by its ids and by the time when it began.
fn ended(port: &Arc<Port>, id: u32, thread: (u32, u32), began: u64) -> Result<News> {
    let mut m = Message::new(id, THREAD_ENDED, began.to_le_bytes().into(), port, &other_end(port)?);
    m.from = thread;
    enqueue(&m.into())
}

pub fn port(h: u64) -> Result<Arc<Port>> {
    match ob::get(h)? {
        Object::Port(p) => Ok(p),
        _ => Err(OBJECT_TYPE_MISMATCH),
    }
}

/// A handle for a port of the calling process.
fn publish(p: &Arc<Port>, name: Option<String>, flags: u32, given: Option<security::Descriptor>) -> Result<u64> {
    const ALL: u32 = 0x1F_0001;
    let (h, _) = ob::create_with(Object::Port(p.clone()), name, ALL, flags | ob::NEW, given)?;
    let id = tables().find(h, 0)?;
    p.id.store(u64::from(id.0) + 1, Release);
    Ok(h)
}

impl Port {
    /// Takes over what port attributes say. A port that serves old callers too waits all the same.
    fn set(&self, attrs: u64) {
        let flags: u32 = if attrs == 0 { 0 } else { unsafe { vm::read(attrs) } };
        self.waitable.store(flags & (WAITABLE_PORT | LPC_PORT) == WAITABLE_PORT, Release);
        self.fetches.store(flags & SEVERAL_HANDLES != 0, Release);
    }
}

fn create(oa: u64, max: u64, attrs: u64) -> Result<u64> {
    let a = Attributes::read(oa);
    let name = a.full()?;
    note!("port {name:?} messages of {max:#x}");
    let p = Port::new(max as usize, None);
    p.set(attrs);
    let endpoint = name.as_ref().is_some_and(|n| n.to_lowercase().starts_with(r"\rpc control\"));
    p.endpoint.store(endpoint, Release);
    publish(&p, name, a.handle(), a.descriptor())
}

/// Where an attribute is in ALPC_MESSAGE_ATTRIBUTES, if there is room for it.
fn attribute(p: u64, which: u32) -> Option<u64> {
    if p == 0 {
        return None;
    }
    let allocated: u32 = unsafe { vm::read(p) };
    let mut at = p + 8;
    for (bit, size) in ATTRIBUTES {
        if bit == which {
            return (allocated & bit != 0).then_some(at);
        }
        if allocated & bit != 0 {
            at += size;
        }
    }
    None
}
fn sent(p: u64, which: u32) -> Option<u64> {
    attribute(p, which).filter(|_| unsafe { vm::read::<u32>(p + 4) } & which != 0)
}

/// What a message carries besides its data, taken from the sender's attributes.
#[derive(Default)]
struct Cargo {
    context: u64,
    view: Option<View>,
    handles: Vec<Handle>,
    /// Whose message it is, if not the sender's own.
    token: Option<Arc<Token>>,
}
fn cargo(p: &Arc<Port>, attrs: u64) -> Result<Cargo> {
    let mut c = Cargo::default();
    if let Some(a) = sent(attrs, ATTR_CONTEXT) {
        c.context = unsafe { vm::read(a + 8) };
    }
    if let Some(a) = sent(attrs, ATTR_SECURITY) {
        let n: u64 = unsafe { vm::read(a + 0x10) };
        c.token = if n == SENDER_NOW { Some(security_context(a)) } else { p.state.lock().contexts.get(&n).cloned() };
        if c.token.is_none() {
            gap!("ALPC security context {n:#x} is not one of the port's");
        }
    }
    if let Some(a) = sent(attrs, ATTR_VIEW) {
        let base: u64 = unsafe { vm::read(a + 0x10) };
        c.view = p.state.lock().views.get(&base).cloned();
        if c.view.is_none() && base != 0 {
            gap!("ALPC view {base:#x} is not one of the port's");
        }
    }
    if let Some(a) = sent(attrs, ATTR_HANDLE) {
        let (flags, h, count, access): (u32, u64, u32, u32) =
            unsafe { (vm::read(a), vm::read(a + 8), vm::read(a + 0x10), vm::read(a + 0x14)) };
        // Several are in an array of flags, handle, kind and access; its length is where a single
        // one has its kind.
        let all = if flags & 0x4_0000 != 0 {
            (0..u64::from(count)).map(|i| unsafe { vm::read::<[u32; 4]>(h + 16 * i) }).map(|[f, h, _, a]| (f, h.into(), a)).collect()
        } else {
            vec![(flags, h, access)]
        };
        let mut t = tables();
        for (flags, h, access) in all.into_iter().filter(|a| a.1 != 0) {
            let mut own = match t.handle(crate::ob::holder(), h) {
                Ok(h) => h,
                Err(e) => {
                    c.handles.iter().for_each(|h| t.unref(h.id));
                    return Err(e);
                }
            };
            if flags & 0x1_0000 == 0 && access != 0 {
                own.access = access;
            }
            own.flags = 0;
            t.hold(own.id);
            c.handles.push(own);
        }
    }
    Ok(c)
}

/// How the kind of an object is named in messages.
fn kind_code(o: &Object) -> u32 {
    const KINDS: [&str; 12] =
        ["File", "", "Thread", "Semaphore", "Event", "Process", "Mutant", "Section", "Key", "Token", "Composition", "Job"];
    KINDS.iter().position(|k| *k == o.kind()).map_or(0, |i| 1 << i)
}

/// What the receiver asks about a message it has.
fn query(p: &Arc<Port>, message: u64, class: u32, to: u64, room: usize) -> Result<usize> {
    let data = match class {
        0 | 1 => {
            let token = &held(p, message)?.token;
            if class == 0 { token.user.clone() } else { token.id.to_le_bytes().to_vec() }
        }
        3 if room >= 20 => {
            let id = message::id(message);
            let mut s = p.queue().state.lock();
            let all = s.handles.get(&id).ok_or(INVALID_MESSAGE)?;
            let i: u32 = unsafe { vm::read(to) };
            let [h, kind, access] = *all.get(i as usize).ok_or(INVALID_PARAMETER)?;
            // They belong to the receiver once it has seen them all.
            if i as usize + 1 == all.len() {
                s.handles.remove(&id);
            }
            [i, 0, h, kind, access].into_iter().flat_map(u32::to_le_bytes).collect()
        }
        3 => return Ok(20),
        _ => {
            gap!("NtAlpcQueryInformationMessage class {class}");
            return Err(INVALID_INFO_CLASS);
        }
    };
    if data.len() <= room {
        unsafe { vm::store(to, &data) };
    }
    Ok(data.len())
}

/// Fills in the attributes a receiver asked for.
fn deliver(
    attrs: u64,
    p: &Arc<Port>,
    context: (u64, u64, u32, u32),
    view: Option<&View>,
    handles: Vec<Handle>,
    token: Option<&Token>,
) -> Result<u64> {
    let mut remote = 0;
    let mut valid = 0;
    if let Some(a) = attribute(attrs, ATTR_CONTEXT) {
        put(a, [context.0, context.1]);
        put(a + 16, [context.3, context.2, 0, 0]);
        valid |= ATTR_CONTEXT;
    }
    if let (Some(a), Some(v)) = (attribute(attrs, ATTR_VIEW), view) {
        remote = super::section::map_view(&v.section, 0, v.offset, v.size, PAGE_READWRITE)?;
        let mut s = p.queue().state.lock();
        s.views.insert(remote, v.clone());
        s.received.insert(context.2, remote);
        drop(s);
        put(a, 0u64);
        put(a + 8, [0, remote, v.size]);
        valid |= ATTR_VIEW;
    }
    if !handles.is_empty() {
        if let Some(a) = attribute(attrs, ATTR_HANDLE) {
            // 0 for one that a driver refuses.
            let new = handles.iter().map(|h| {
                let made = ob::hand(tables(), ob::holder(), *h, ob::Why::Duplicate).unwrap_or(0);
                [made as u32, kind_code(tables().object(h.id)), h.access]
            });
            let new: Vec<_> = new.collect();
            let [h, kind, access] = new[0];
            put(a, 0u64);
            if p.fetches.load(Acquire) {
                put(a + 8, [0, 0, new.len() as u32, 0]);
                p.queue().state.lock().handles.insert(context.2, new);
            } else {
                put(a + 8, [h, 0, kind, access]);
            }
            valid |= ATTR_HANDLE;
        }
        let mut t = tables();
        handles.iter().for_each(|h| t.unref(h.id));
    }
    if let (Some(a), Some(k)) = (attribute(attrs, ATTR_TOKEN), token) {
        put(a, [k.id, k.logon, k.id]);
        valid |= ATTR_TOKEN;
    }
    if attrs != 0 {
        put(attrs + 4, valid);
    }
    Ok(remote)
}

fn new_message(p: &Arc<Port>, to: &Arc<Port>, kind: u16, data: Vec<u8>, c: Cargo, wait: bool) -> Arc<Message> {
    let t = thread();
    let (level, always) = {
        let s = p.state.lock();
        (s.client.level, s.client.token.clone())
    };
    let kind = if crate::km::is_guest() { kind } else { kind | FROM_KERNEL };
    let mut m = Message::new(message_id(), kind, data, p, to);
    m.from = (t.pid, t.tid);
    m.context = c.context;
    m.waiter = wait.then(|| t.clone());
    m.view = c.view;
    m.handles = Mutex::new(c.handles);
    m.level = c.token.as_ref().map_or(level, |t| t.level);
    m.token = c.token.or(always).unwrap_or_else(effective);
    m.into()
}

/// Waits for the answer to a synchronous request.
fn answer(m: &Message, until: Option<Instant>) -> Result<Answer> {
    let t = thread();
    loop {
        let count = t.bell.count();
        let mut a = m.answer.lock();
        match &*a {
            // It stays, so that nobody answers after that.
            Some(Err(e)) => return Err(*e),
            Some(Ok(_)) => return a.take().unwrap(),
            None => drop(a),
        }
        if t.dying() {
            return give_up(m, THREAD_IS_TERMINATING);
        }
        if !t.sleep(count, until) {
            return give_up(m, TIMEOUT);
        }
    }
}

/// Stops waiting for an answer, unless it has just come.
fn give_up(m: &Message, r: Status) -> Result<Answer> {
    if let Some(a) = m.answer.lock().replace(Err(r)) {
        return a;
    }
    let s = m.to.queue().state.lock();
    s.queue.iter().filter(|o| o.id == m.id).for_each(|m| m.canceled.store(true, Relaxed));
    Err(r)
}

/// The port that a message sent through `p` is for. It may also be written straight to the port that
/// a server listens on: drivers do it, and servers that want to hear from themselves.
fn other_end(p: &Arc<Port>) -> Result<Arc<Port>> {
    let s = p.state.lock();
    match s.peer.upgrade() {
        Some(peer) if s.connected => Ok(peer),
        None if p.of.is_none() && !s.connected => Ok(p.clone()),
        _ => Err(DISCONNECTED),
    }
}

/// Answers a message that was received through `p`.
fn respond(p: &Arc<Port>, raw: Raw, c: Cargo) -> Result<()> {
    let m = p.queue().state.lock().pending.remove(&raw.id).ok_or(MISMATCH)?;
    let t = thread();
    let mut answer = m.answer.lock();
    if answer.is_some() {
        drop(answer);
        c.handles.iter().for_each(|h| tables().unref(h.id));
        return Err(if m.waiter.is_some() && m.port.closed.load(Acquire) { INVALID_MESSAGE } else { REQUEST_CANCELED });
    }
    if let Some(w) = &m.waiter {
        *answer = Some(Ok(Answer {
            number: m.port.count(),
            kind: REPLY,
            data: raw.data,
            from: (t.pid, t.tid),
            handles: c.handles,
            view: c.view,
        }));
        w.bell.ring();
        return Ok(());
    }
    drop(answer);
    let mut a = Message::new(m.id, REPLY, raw.data, p, &m.port);
    a.from = (t.pid, t.tid);
    a.context = m.context;
    a.view = c.view;
    a.handles = Mutex::new(c.handles);
    a.token = effective();
    push(&a.into())
}

/// Sends a request and waits for the reply to it.
fn call(p: &Arc<Port>, raw: Raw, c: Cargo, until: Option<Instant>) -> Result<(u32, u64, Answer)> {
    let context = c.context;
    let to = other_end(p)?;
    if let Some(s) = to.kernel {
        let a = Answer { number: p.count(), kind: REPLY, data: s.take(&raw.data), from: (SYSTEM_PROCESS, 0), handles: vec![], view: None };
        return Ok((message_id(), context, a));
    }
    let m = new_message(p, &to, REQUEST | CONTINUATION, raw.data, c, true);
    push(&m)?;
    Ok((m.id, context, answer(&m, until)?))
}

/// Receives a message into the guest's buffer, from the queue of `q`.
fn receive(p: &Arc<Port>, q: &Arc<Port>, form: Form, buf: u64, room: Option<u64>, attrs: u64, until: Option<Instant>, alertable: bool) -> Result<(Arc<Message>, u64)> {
    let m = q.pop(form.room(room), until, alertable)?;
    let kind = m.kind();
    let size = message::write(buf, form, room, m.id, kind, m.from, &m.data)?;
    if kind == CANCELED {
        m.give_up(&mut tables());
    }
    let handles = std::mem::take(&mut *m.handles.lock());
    // Only servers learn about tokens. Clients that ask do not even leave room for it: the RPC
    // library would have its stack overwritten.
    let server = p.of.is_some() || p.state.lock().peer.ptr_eq(&Weak::new());
    let token = server.then_some(&*m.token);
    let remote = deliver(attrs, p, (m.to.context.load(Acquire), m.context, m.id, m.number.load(Relaxed)), m.view.as_ref().filter(|_| kind != CANCELED), handles, token)?;
    if remote != 0 {
        m.remote.store(remote, Release);
    }
    note!("message {} type {:#x} of {:?}, {} bytes", m.id, kind, m.from, m.data.len());
    Ok((m, size))
}

fn fits(p: &Arc<Port>, raw: &Raw) -> Result<()> {
    if raw.data.len() + HEADER > p.max.max(0x1000) { Err(MESSAGE_TOO_LONG) } else { Ok(()) }
}

/// Sends the message at `at` without waiting for anything.
fn post(p: &Arc<Port>, flags: u32, at: u64, raw: Raw, attrs: u64) -> Result<()> {
    fits(p, &raw)?;
    note!("send {} bytes, id {} {:02x?}", raw.data.len(), raw.id, &raw.data[..raw.data.len().min(64)]);
    // A view attribute with this flag gives back the view that came with the message.
    let done = sent(attrs, ATTR_VIEW).is_some_and(|a| unsafe { vm::read::<u32>(a) } & 0x1_0000 != 0);
    let (answers, view) = {
        let mut s = p.queue().state.lock();
        let view = if done { s.received.remove(&raw.id) } else { None };
        if let Some(v) = view {
            s.views.remove(&v);
        }
        (raw.id != 0 && s.pending.contains_key(&raw.id), view)
    };
    if let Some(v) = view {
        kernel::vm().release(v, 0)?;
    }
    // A message that needs no answer any more is given back; whoever got a view or a handle
    // with a reply does that.
    if raw.id != 0 && !answers {
        return Ok(());
    }
    let c = cargo(p, attrs)?;
    if answers {
        return respond(p, raw, c);
    }
    let kind = if flags & RELEASE_MESSAGE != 0 { DATAGRAM } else { REQUEST | CONTINUATION };
    let m = new_message(p, &other_end(p)?, kind, raw.data, c, false);
    message::set_id(at, m.id);
    // What the sender needs to cancel it. The RPC library waits for the number to appear.
    if let Some(a) = sent(attrs, ATTR_CONTEXT) {
        put(a + 16, [0, m.id, 0]);
    }
    push(&m)
}

/// Takes back a message that was sent through `p` and has no answer yet. One that the other side has
/// read already cannot be answered any more.
fn withdraw(p: &Arc<Port>, id: u32) -> Result<Status> {
    let to = other_end(p)?;
    let (m, r) = {
        let s = to.queue().state.lock();
        let ours = |m: &&Arc<Message>| m.id == id && Arc::ptr_eq(&m.port, p);
        if let Some(m) = s.queue.iter().find(ours) {
            m.canceled.store(true, Relaxed);
            (m.clone(), SUCCESS)
        } else {
            // The answer is on its way or has been read.
            (s.pending.get(&id).filter(ours).cloned().ok_or(INVALID_MESSAGE)?, READ_ALREADY)
        }
    };
    m.answer.lock().get_or_insert(Err(CANCELLED));
    if let Some(w) = &m.waiter {
        w.bell.ring();
    }
    Ok(r)
}

/// Sends a message of a driver's without waiting for anything.
pub fn notify(p: &Arc<Port>, at: u64) -> Result<()> {
    let raw = message::read(at);
    note!("driver sends {} bytes", raw.data.len());
    push(&new_message(p, &other_end(p)?, DATAGRAM, raw.data, Cargo::default(), false))
}

/// Sends a driver's request and writes the answer to `recv`, where `size` says there is room.
pub fn request(p: &Arc<Port>, at: u64, recv: u64, size: u64, until: Option<Instant>) -> Result<()> {
    let raw = message::read(at);
    note!("driver asks with {} bytes {:02x?}", raw.data.len(), &raw.data[..raw.data.len().min(64)]);
    let room = (size != 0).then(|| unsafe { vm::read::<u64>(size) });
    let m = new_message(p, &other_end(p)?, REQUEST | CONTINUATION, raw.data, Cargo::default(), true);
    push(&m)?;
    let a = answer(&m, until)?;
    let n = message::write(recv, Form::WIDE, room, m.id, a.kind, a.from, &a.data);
    put(size, (HEADER + a.data.len()) as u64);
    n.map(|_| ())
}

/// What a pool's worker left to be sent when it comes back for more work.
pub fn send_deferred(h: u64, flags: u32, at: u64) -> Result<()> {
    post(&port(h)?, flags, at, message::read(at), 0)
}

fn transact(cx: &mut Cx) -> Result<Status> {
    let p = port(cx.a(0))?;
    let (flags, send, sattrs) = (cx.d(1), cx.a(2), cx.a(3));
    let (recv, psize, rattrs, until) = (cx.a(4), cx.a(5), cx.a(6), deadline(cx.a(7)));
    let room = (psize != 0).then(|| unsafe { vm::read::<u64>(psize) });
    let form = Form::of(flags);
    let (sattrs, rattrs) = (message::Attributes::new(form, sattrs), message::Attributes::new(form, rattrs));
    if send != 0 {
        let raw = message::read(send);
        if flags & SYNC_REQUEST != 0 && !(raw.id != 0 && p.queue().state.lock().pending.contains_key(&raw.id)) {
            fits(&p, &raw)?;
            let c = cargo(&p, sattrs.at())?;
            note!("request of {} bytes", raw.data.len());
            let (id, context, a) = call(&p, raw, c, until)?;
            let n = message::write(recv, form, room, id, a.kind, a.from, &a.data);
            put(psize, (form.header + a.data.len()) as u64);
            n?;
            deliver(rattrs.at(), &p, (0, context, id, a.number), a.view.as_ref(), a.handles, None)?;
            rattrs.give();
            return Ok(SUCCESS);
        }
        post(&p, flags, send, raw, sattrs.at())?;
        sattrs.give();
    }
    if recv != 0 {
        // Who is called for each message never waits for one.
        let until = if p.state.lock().callback.is_some() { Some(Instant::now()) } else { until };
        match receive(&p, &p, form, recv, room, rattrs.at(), until, flags & WAIT_ALERTABLE != 0) {
            Ok((_, n)) => {
                put(psize, n);
                rattrs.give();
            }
            Err(s @ (TIMEOUT | USER_APC)) => return Ok(s),
            Err(BUFFER_TOO_SMALL) => {
                let n = p.state.lock().queue.front().map_or(0, |m| form.header + m.data.len());
                put(psize, n as u64);
                return Err(BUFFER_TOO_SMALL);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(SUCCESS)
}

/// Connects `p` to a named port. Returns the request, which is answered or will be. The caller must
/// be one who may, unless it is for the kernel's `own`.
fn connect(p: &Arc<Port>, name: &str, own: bool, data: Vec<u8>, c: Cargo, wait: bool, until: Option<Instant>) -> Result<(Arc<Message>, Option<Answer>)> {
    note!("connect to {name}");
    let server = {
        let mut t = tables();
        let path = t.follow(name, true);
        if !own {
            security::pass(&mut t, &path, "", None)?;
        }
        let id = t.lookup(&path).ok_or(OBJECT_NAME_NOT_FOUND)?;
        let Object::Port(p) = t.object(id).clone() else { return Err(OBJECT_TYPE_MISMATCH) };
        if !own {
            security::admit(&mut t, id, rights::port::CONNECT)?;
        }
        p
    };
    reach(p, &server, data, c, wait, until)
}

/// Connects a client to a port that was found.
fn reach(p: &Arc<Port>, server: &Arc<Port>, data: Vec<u8>, c: Cargo, wait: bool, until: Option<Instant>) -> Result<(Arc<Message>, Option<Answer>)> {
    let kind = CONNECTION_REQUEST | CONTINUATION;
    if server.kernel.is_some() {
        join(server, p)?;
        let m = Message::new(message_id(), kind, vec![], p, server);
        let a = Answer { number: p.count(), kind: CONNECTION_REPLY, data, from: (SYSTEM_PROCESS, 0), handles: vec![], view: None };
        return Ok((m.into(), wait.then_some(a)));
    }
    p.state.lock().peer = Arc::downgrade(server);
    let m = new_message(p, server, kind, data, c, wait);
    let a = push(&m).and_then(|_| if wait { answer(&m, until).map(Some) } else { Ok(None) });
    // Who gave up cannot be accepted any more.
    Ok((m, a.inspect_err(|_| disconnect(p))?))
}

fn accept(cx: &mut Cx, server: &Arc<Port>, form: Form, request: u64, context: Option<u64>, yes: bool) -> Result<Option<Arc<Port>>> {
    let raw = message::read(request);
    let m = server.queue().state.lock().pending.remove(&raw.id).ok_or(MISMATCH)?;
    let t = thread();
    let end = |port: &Arc<Port>, r: Result<Vec<u8>>| {
        let from = (t.pid, t.tid);
        if let Some(w) = &m.waiter {
            let mut answer = m.answer.lock();
            if answer.is_none() {
                let reply = |data| Answer { number: m.port.count(), kind: CONNECTION_REPLY, data, from, handles: vec![], view: None };
                *answer = Some(r.map(reply));
            }
            w.bell.ring();
            return;
        }
        let (kind, data) = r.map_or((REFUSAL, vec![]), |data| (CONNECTION_REPLY, data));
        let mut a = Message::new(m.id, kind, data, port, &m.port);
        a.from = from;
        a.context = m.context;
        a.token = effective();
        // A client that has left since then does not need it.
        let _ = push(&a.into());
    };
    if !yes {
        end(server, Err(REFUSED));
        return Ok(None);
    }
    let p = Port::new(server.max, Some(server.clone()));
    p.fetches.store(server.fetches.load(Acquire), Release);
    p.context.store(context.unwrap_or(0), Release);
    link(&p, &m.port)?;
    let h = publish(&p, None, 0, None)?;
    if context.is_none() {
        p.context.store(h, Release);
    }
    if form.narrow { cx.put(0, h as u32) } else { cx.put(0, h) }
    end(&p, Ok(raw.data));
    Ok(Some(p))
}

/// NtAlpcConnectPort and its extended form, which differ in how names are given.
fn alpc_connect(cx: &mut Cx, name: String, attrs: u64) -> Result<Status> {
    let (flags, msg, psize) = (cx.d(4), cx.a(6), cx.a(7));
    let (form, until) = (Form::of(flags), deadline(cx.a(10)));
    let [out, back] = [8, 9].map(|i| message::Attributes::new(form, cx.a(i)));
    let max: u64 = if attrs == 0 { 0x1000 } else { unsafe { vm::read(attrs + 0x10) } };
    let wide = cx.name == "NtAlpcConnectPortEx";
    let room = (psize != 0).then(|| unsafe {
        if wide { vm::read::<u64>(psize) } else { vm::read::<u32>(psize).into() }
    });
    let data = if msg == 0 { vec![] } else { message::read(msg).data };
    let c = match sent(out.at(), ATTR_CONTEXT) {
        Some(a) => Cargo { context: unsafe { vm::read(a + 8) }, ..Default::default() },
        None => Cargo::default(),
    };
    let wait = flags & SYNC_REQUEST != 0;
    let p = Port::new(max as usize, None);
    p.set(attrs);
    p.quiet.store(attrs == 0 || unsafe { vm::read::<u32>(attrs) } & TAKES_REQUESTS == 0, Release);
    p.state.lock().client = Client::new(if attrs == 0 { 0 } else { attrs + 4 });
    let (m, a) = connect(&p, &name, false, data, c, wait, until)?;
    if let Some(a) = a {
        let n = message::write(msg, form, room.filter(|_| msg != 0), m.id, a.kind, a.from, &a.data)?;
        if wide { put(psize, n) } else { put(psize, n as u32) }
        deliver(back.at(), &p, (0, m.context, m.id, a.number), None, vec![], None)?;
        back.give();
    }
    cx.put(0, publish(&p, None, super::Attributes::read(cx.a(2)).handle(), None)?);
    Ok(SUCCESS)
}

/// NtConnectPort: views of both sides and connection data.
fn lpc_connect(cx: &mut Cx, server_view: usize) -> Result<Status> {
    let name = ustr(cx.a(1));
    let (cv, sv) = (cx.a(3), cx.a(server_view));
    let (pmax, info, plen) = (cx.a(server_view + 1), cx.a(server_view + 2), cx.a(server_view + 3));
    let len = if plen == 0 { 0 } else { unsafe { vm::read::<u32>(plen) } };
    let data = if info == 0 {
        vec![]
    } else {
        unsafe { vm::bytes(info, len as usize) }
    };
    let p = Port::new(0x1000, None);
    let mut c = Cargo::default();
    let mut base = 0;
    if cv != 0 {
        let (h, offset, size): (u64, u32, u64) =
            unsafe { (vm::read(cv + 8), vm::read(cv + 0x10), vm::read(cv + 0x18)) };
        let Object::Section(section) = ob::get(h)? else { return Err(OBJECT_TYPE_MISMATCH) };
        base = super::section::map_view(&section, 0, offset.into(), size, PAGE_READWRITE)?;
        c.view = Some(View { of: Arc::downgrade(&p), section, offset: offset.into(), size });
    }
    if sv != 0 {
        put(sv + 8, [0u64, 0]);
    }
    p.state.lock().client = Client::new(cx.a(2));
    let (m, a) = connect(&p, &name, false, data, c, true, None)?;
    if cv != 0 {
        put(cv + 0x20, [base, m.remote.load(Acquire)]);
    }
    let a = a.unwrap();
    let n = a.data.len().min(len as usize);
    if info != 0 {
        unsafe { vm::store(info, &a.data[..n]) };
    }
    put(plen, n as u32);
    put(pmax, 0x148u32);
    cx.put(0, publish(&p, None, 0, None)?);
    Ok(SUCCESS)
}

/// NtAcceptConnectPort(port, context, request, accept, server's view, client's view)
fn lpc_accept(cx: &mut Cx) -> Result<Status> {
    let (context, request, yes) = (cx.a(1), cx.a(2), cx.d(3) & 0xFF != 0);
    let (own, theirs) = (cx.a(4), cx.a(5));
    // The request itself says which port it came to.
    let pid = thread().pid;
    let ports = tables().ports(pid);
    let (server, m) = ports.into_iter().find_map(|p| held(&p, request).ok().map(|m| (p, m))).ok_or(MISMATCH)?;
    if yes && own != 0 {
        gap!("a view of the server's in NtAcceptConnectPort");
        return Err(NOT_IMPLEMENTED);
    }
    if yes && theirs != 0 {
        let (mut base, mut size) = (0, 0);
        if let Some(v) = &m.view {
            (base, size) = (super::section::map_view(&v.section, 0, v.offset, v.size, PAGE_READWRITE)?, v.size);
            m.remote.store(base, Release);
        }
        put(theirs + 8, [size, base]);
    }
    // Without a context the handle stands for the client.
    accept(cx, &server, Form::WIDE, request, (context != 0).then_some(context), yes)?;
    Ok(SUCCESS)
}

fn lpc_receive(cx: &mut Cx, until: Option<Instant>) -> Result<Status> {
    let p = port(cx.a(0))?;
    let (context, answer, buf) = (cx.a(1), cx.a(2), cx.a(3));
    if answer != 0 {
        respond(&p, message::read(answer), Cargo::default())?;
    }
    match receive(&p, p.queue(), Form::WIDE, buf, None, 0, until, false) {
        Ok((m, _)) => {
            // Servers of the old kind, such as dwm, know the plain types only.
            put(buf + 4, m.kind() & !CONTINUATION);
            put(context, m.to.context.load(Acquire));
            Ok(SUCCESS)
        }
        Err(TIMEOUT) => Ok(TIMEOUT),
        Err(e) => Err(e),
    }
}

/// The message a server holds, by the id in the guest's copy.
fn held(p: &Arc<Port>, msg: u64) -> Result<Arc<Message>> {
    let id = message::id(msg);
    p.queue().state.lock().pending.get(&id).cloned().ok_or(MISMATCH)
}

pub const TABLE: &[(&str, Handler)] = &[
    ("NtAlpcCreatePort", |cx| {
        let max = if cx.a(2) == 0 { 0x1000 } else { unsafe { vm::read(cx.a(2) + 0x10) } };
        cx.put(0, create(cx.a(1), max, cx.a(2))?);
        Ok(SUCCESS)
    }),
    ("NtAlpcConnectPort", |cx| alpc_connect(cx, ustr(cx.a(1)), cx.a(3))),
    ("NtAlpcConnectPortEx", |cx| {
        let name = Attributes::read(cx.a(1)).full()?.ok_or(OBJECT_NAME_INVALID)?;
        alpc_connect(cx, name, cx.a(3))
    }),
    ("NtAlpcAcceptConnectPort", |cx| {
        let p = port(cx.a(1))?;
        let (context, request, yes) = (cx.a(5), cx.a(6), cx.d(8) & 0xFF != 0);
        accept(cx, &p, Form::of(cx.d(2)), request, Some(context), yes)?;
        Ok(SUCCESS)
    }),
    ("NtAlpcSendWaitReceivePort", transact),
    ("NtAlpcDisconnectPort", |cx| {
        disconnect(&port(cx.a(0))?);
        Ok(SUCCESS)
    }),
    ("NtAlpcSetInformation", |cx| {
        let p = port(cx.a(0))?;
        match cx.d(1) {
            // Completion key and port.
            2 => {
                let [key, h]: [u64; 2] = cx.at(2)?;
                let id = if h == 0 { None } else {
                    let mut t = tables();
                    let id = t.find(h, super::rights::state::MODIFY)?;
                    t.hold(id);
                    Some(id)
                };
                let waiting = {
                    let mut s = p.state.lock();
                    s.completion = id.map(|i| (i, key));
                    s.queue.len()
                };
                if let Some(i) = id {
                    let mut t = tables();
                    (0..waiting).for_each(|_| t.post(i, [key, 0, 0, 0]));
                }
            }
            // A driver wants to be called for each message: object and context.
            9 if !crate::km::is_guest() => {
                let [object, context]: [u64; 2] = cx.at(2)?;
                p.state.lock().callback = Some((object, context));
            }
            c => {
                gap!("NtAlpcSetInformation class {c}");
                return Err(INVALID_INFO_CLASS);
            }
        }
        Ok(SUCCESS)
    }),
    ("NtAlpcQueryInformation", |cx| {
        let (class, buf, len, ret) = (cx.d(1), cx.a(2), cx.d(3), cx.a(4));
        match class {
            0 => {
                let p = port(cx.a(0))?;
                let b = Blob::default().d(0).d(p.messages.load(Acquire)).q(p.context.load(Acquire));
                reply(buf, len, ret, &b.0)
            }
            // Who is at the other end.
            3 => {
                let peer = port(cx.a(0))?.state.lock().peer.upgrade().ok_or(INVALID_PARAMETER)?;
                let user = if peer.kernel.is_some() {
                    Token::system().user
                } else {
                    let process = tables().processes.get(&peer.pid).cloned().ok_or(INVALID_PARAMETER)?;
                    process.token.lock().user.clone()
                };
                reply(buf, len, ret, &user)
            }
            // Session and process of the server.
            12 => {
                let p = port(cx.a(0))?;
                let (peer, connected) = {
                    let s = p.state.lock();
                    (s.peer.clone(), s.connected)
                };
                let server = if p.of.is_some() || peer.ptr_eq(&Weak::new()) {
                    p
                } else {
                    peer.upgrade().filter(|_| connected).ok_or(INVALID_PARAMETER)?
                };
                let pid = if server.kernel.is_some() { 4 } else { server.pid };
                let session = tables().processes.get(&pid).map_or(0, |p| p.session.load(Relaxed));
                if len < 8 {
                    put(ret, 8u32);
                    return Err(INFO_LENGTH_MISMATCH);
                }
                reply(buf, len, ret, &Blob::default().d(session).d(pid).0)
            }
            1 | 2 | 4..=11 | 13..=15 => Err(INVALID_PARAMETER),
            c => {
                gap!("NtAlpcQueryInformation class {c}");
                Err(INVALID_INFO_CLASS)
            }
        }
    }),
    ("NtAlpcQueryInformationMessage", |cx| {
        let p = port(cx.a(0))?;
        let room = cx.d(4) as usize;
        let n = query(&p, cx.a(1), cx.d(2), cx.a(3), room)?;
        put(cx.a(5), n as u32);
        if n > room { Err(BUFFER_TOO_SMALL) } else { Ok(SUCCESS) }
    }),
    ("NtAlpcCancelMessage", |cx| {
        let p = port(cx.a(0))?;
        // The attribute for a context, whose addresses come first.
        let narrow = cx.d(1) & 4 != 0 && super::narrow::here();
        let id: u32 = unsafe { vm::read(cx.a(2) + if narrow { 0xC } else { 0x14 }) };
        let Some(m) = p.queue().state.lock().pending.remove(&id) else { return withdraw(&p, id) };
        m.fail(CANCELLED);
        Ok(SUCCESS)
    }),
    ("NtAlpcCreatePortSection", |cx| {
        let p = port(cx.a(0))?;
        let (h, size) = (cx.a(2), cx.a(3));
        let section = if h != 0 {
            match ob::get(h)? {
                Object::Section(s) => s,
                _ => return Err(OBJECT_TYPE_MISMATCH),
            }
        } else {
            super::section::anonymous(size)?.into()
        };
        let mut s = p.state.lock();
        s.next += 0x10;
        let id = s.next;
        let size = section.size;
        s.sections.insert(id, section);
        cx.put(4, id);
        cx.put(5, size);
        Ok(SUCCESS)
    }),
    ("NtAlpcDeletePortSection", |cx| {
        port(cx.a(0))?.state.lock().sections.remove(&cx.a(2));
        Ok(SUCCESS)
    }),
    ("NtAlpcCreateSectionView", |cx| {
        let p = port(cx.a(0))?;
        let a = cx.a(2);
        let [id, _, size]: [u64; 3] = unsafe { vm::read(a + 8) };
        let section = p.state.lock().sections.get(&id).cloned().ok_or(INVALID_HANDLE)?;
        let size = if size == 0 { section.size } else { align_up(size, PAGE) };
        // Each view gets its own part, so that messages under way do not overlap.
        let offset = {
            let s = p.state.lock();
            let used = |at: u64| {
                s.views.values().any(|v| Arc::ptr_eq(&v.section, &section) && at < v.offset + v.size && v.offset < at + size)
            };
            (0..section.size.saturating_sub(size) / GRAIN + 1)
                .map(|i| i * GRAIN)
                .find(|at| !used(*at))
                .ok_or(NO_MEMORY)?
        };
        let base = super::section::map_view(&section, 0, offset, size, PAGE_READWRITE)?;
        p.state.lock().views.insert(base, View { of: Arc::downgrade(&p), section, offset, size });
        put(a + 0x10, [base, size]);
        Ok(SUCCESS)
    }),
    ("NtAlpcDeleteSectionView", |cx| {
        let p = port(cx.a(0))?;
        let base = cx.a(2);
        let mut s = p.queue().state.lock();
        s.views.remove(&base);
        s.received.retain(|_, v| *v != base);
        drop(s);
        kernel::vm().release(base, 0)?;
        Ok(SUCCESS)
    }),
    ("NtAlpcCreateResourceReserve", |cx| {
        cx.put(3, 1u32);
        Ok(SUCCESS)
    }),
    ("NtAlpcDeleteResourceReserve", |_| Ok(SUCCESS)),
    ("NtAlpcCreateSecurityContext", |cx| {
        let (p, a) = (port(cx.a(0))?, cx.a(2));
        let new = security_context(a);
        let mut s = p.state.lock();
        s.next += 0x10;
        let n = s.next;
        s.contexts.insert(n, new);
        drop(s);
        put(a + 0x10, n);
        Ok(SUCCESS)
    }),
    ("NtAlpcDeleteSecurityContext", |cx| {
        let old = port(cx.a(0))?.state.lock().contexts.remove(&cx.a(2));
        old.map(|_| SUCCESS).ok_or(INVALID_PARAMETER)
    }),
    ("NtAlpcRevokeSecurityContext", |_| Ok(SUCCESS)),
    ("NtAlpcImpersonateClientOfPort", |cx| {
        let m = held(&port(cx.a(0))?, cx.a(1))?;
        thread().impersonate(Some(acting(&m.token, m.level)));
        Ok(SUCCESS)
    }),
    ("NtAlpcOpenSenderProcess", |cx| {
        let [pid, _] = message::sender(cx.a(2));
        let p = tables().processes.get(&pid).cloned().ok_or(NO_SUCH_PROCESS)?;
        cx.put(0, ob::process_handle(&p, cx.d(4), 0)?);
        Ok(SUCCESS)
    }),
    ("NtAlpcOpenSenderThread", |cx| {
        let [_, tid] = message::sender(cx.a(2));
        let t = tables().threads.get(&tid).cloned().ok_or(NO_SUCH_PROCESS)?;
        cx.put(0, ob::thread_handle(&t, cx.d(4), 0)?);
        Ok(SUCCESS)
    }),
    ("NtCreatePort", |cx| {
        cx.put(0, create(cx.a(1), cx.a(3) & 0xFFFF_FFFF, 0)?);
        Ok(SUCCESS)
    }),
    ("NtCreateWaitablePort", |cx| {
        cx.put(0, create(cx.a(1), cx.a(3) & 0xFFFF_FFFF, 0)?);
        Ok(SUCCESS)
    }),
    ("NtConnectPort", |cx| lpc_connect(cx, 4)),
    ("NtSecureConnectPort", |cx| lpc_connect(cx, 5)),
    ("NtListenPort", |cx| {
        let p = port(cx.a(0))?;
        receive(&p, p.queue(), Form::WIDE, cx.a(1), None, 0, None, false)?;
        Ok(SUCCESS)
    }),
    ("NtAcceptConnectPort", lpc_accept),
    ("NtCompleteConnectPort", |_| Ok(SUCCESS)),
    ("NtRequestWaitReplyPort", |cx| {
        let p = port(cx.a(0))?;
        let (id, _, a) = call(&p, message::read(cx.a(1)), Cargo::default(), None)?;
        message::write(cx.a(2), Form::WIDE, None, id, a.kind, a.from, &a.data)?;
        Ok(SUCCESS)
    }),
    ("NtRequestPort", |cx| {
        let p = port(cx.a(0))?;
        let raw = message::read(cx.a(1));
        push(&new_message(&p, &other_end(&p)?, DATAGRAM, raw.data, Cargo::default(), false)).map(|_| SUCCESS)
    }),
    ("NtReplyPort", |cx| {
        respond(&port(cx.a(0))?, message::read(cx.a(1)), Cargo::default())?;
        Ok(SUCCESS)
    }),
    ("NtReplyWaitReceivePort", |cx| lpc_receive(cx, None)),
    ("NtReplyWaitReceivePortEx", |cx| lpc_receive(cx, deadline(cx.a(4)))),
    ("NtImpersonateClientOfPort", |cx| {
        let m = held(&port(cx.a(0))?, cx.a(1))?;
        thread().impersonate(Some(acting(&m.token, m.level)));
        Ok(SUCCESS)
    }),
];

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clients_accepted_through_others_share_the_queue() {
        let port = |of| Port::with_owner(1, 0x1000, of);
        let listening = port(None);
        let first = port(Some(listening.clone()));
        let (second, client) = (port(Some(first)), port(None));
        link(&second, &client).unwrap();
        assert!(Arc::ptr_eq(other_end(&client).unwrap().queue(), &listening));
    }
    #[test]
    fn a_closed_client_leaves_no_view_at_the_listening_port() {
        let port = |of| Port::with_owner(1, 0x1000, of);
        let listening = port(None);
        let (server, first, second) = (port(Some(listening.clone())), port(None), port(None));
        link(&server, &first).unwrap();
        let mut sections = vec![];
        for (base, p) in [(0x1_0000, &first), (0x2_0000, &second)] {
            let section: Arc<Section> = crate::nt::section::anonymous(0x1000).unwrap().into();
            sections.push(Arc::downgrade(&section));
            let view = View { of: Arc::downgrade(p), section, offset: 0, size: 0x1000 };
            listening.state.lock().views.insert(base, view);
        }
        forget_views(&first, &other_end(&first).unwrap());
        assert_eq!(sections.iter().map(|s| s.strong_count()).collect::<Vec<_>>(), [0, 1]);
    }
    /// The port may be one that the server listens on, or that of a client of it.
    #[test]
    fn the_end_of_a_thread_goes_to_the_server() {
        let new = |of| Port::with_owner(1, 0, of);
        let listening = new(None);
        let (server, client) = (new(Some(listening.clone())), new(None));
        link(&server, &client).unwrap();
        for p in [&listening, &client] {
            assert!(ended(p, 1, (8, 12), 0x1234).is_ok());
            let m = listening.state.lock().take(None).unwrap().unwrap();
            assert_eq!((m.kind(), m.from, &m.data[..]), (THREAD_ENDED, (8, 12), &0x1234u64.to_le_bytes()[..]));
        }
        disconnect(&server);
        assert!(ended(&client, 2, (8, 12), 0).is_err());
    }
    #[test]
    fn kinds_in_messages() {
        assert_eq!(["File", "Event", "Process", "Token", "Job", "Timer"].map(|k| kind_code(&Object::Opaque(k))), [1, 0x10, 0x20, 0x200, 0x800, 0]);
    }

    /// The RPC library gives up what belongs to a port once it has received as many messages as were
    /// counted when it disconnected, so there is no completion without a counted message, and none
    /// is counted that cannot be received.
    #[test]
    fn what_is_told_of_is_counted_and_stays() {
        let new = |of| Port::with_owner(1, 0, of);
        let listening = new(None);
        let pair = || {
            let (server, client) = (new(Some(listening.clone())), new(None));
            link(&server, &client).unwrap();
            (server, client)
        };
        let send = |from: &Arc<Port>, kind| enqueue(&Message::new(4, kind, vec![], from, &other_end(from).unwrap()).into());
        let kinds = |p: &Arc<Port>| {
            let mut s = p.state.lock();
            std::iter::from_fn(|| s.take(None).unwrap()).map(|m| (m.kind(), m.number.load(Relaxed))).collect::<Vec<_>>()
        };
        let counted = |p: &Arc<Port>| p.messages.load(Relaxed);
        listening.state.lock().completion = Some((ObjId(1), 7));
        let (a, client) = pair();
        let (b, other) = pair();

        // Each port has its own numbers, and each message in the queue has somebody told of it.
        for p in [&client, &other, &client, &client] {
            assert!(send(p, DATAGRAM).unwrap().completion.is_some());
        }
        assert_eq!((counted(&a), counted(&b), listening.state.lock().queue.len()), (3, 1, 4));
        disconnect(&a);
        assert_eq!(send(&client, DATAGRAM).err(), Some(DISCONNECTED));
        assert_eq!(send(&a, DATAGRAM).err(), Some(DISCONNECTED));
        assert_eq!(counted(&a), 3);
        assert_eq!(kinds(&listening), [(DATAGRAM, 1), (DATAGRAM, 1), (DATAGRAM, 2), (DATAGRAM, 3)]);

        // What a client sent before it left is read as canceled.
        send(&other, DATAGRAM).unwrap();
        disconnect(&other);
        assert_eq!(kinds(&listening), [(CANCELED, 2)]);

        // A request comes back to who left, as part of what was counted by then.
        let (c, last) = pair();
        send(&last, REQUEST).unwrap();
        send(&last, REQUEST).unwrap();
        let first = listening.state.lock().take(None).unwrap().unwrap();
        last.cut.store(true, Relaxed);
        assert!(cancel(&last).iter().all(|m| enqueue(m).is_ok()));
        assert_eq!((kinds(&last), kinds(&listening)), (vec![(CANCELED, 1), (CANCELED, 2)], vec![(CANCELED, 2)]));
        assert!(first.answer.lock().is_some());
        assert_eq!(send(&c, REPLY).err(), Some(REQUEST_CANCELED));
        assert_eq!((counted(&c), counted(&last)), (2, 2));
    }

    #[test]
    fn a_message_that_is_too_long_stays() {
        let p = Port::with_owner(1, 0, None);
        enqueue(&Message::new(4, REQUEST, vec![0; 8], &p, &p).into()).unwrap();
        let mut s = p.state.lock();
        assert_eq!(s.take(Some(0x2F)).err(), Some(BUFFER_TOO_SMALL));
        assert!(s.pending.is_empty());
        assert_eq!(s.take(Some(0x30)).unwrap().unwrap().id, 4);
        assert!(s.pending.contains_key(&4));
    }
}

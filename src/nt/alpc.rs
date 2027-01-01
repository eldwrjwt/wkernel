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

const HEADER: usize = 0x28;
pub const SYSTEM_PROCESS: u32 = 4;

const REQUEST: u16 = 1;
const REPLY: u16 = 2;
const DATAGRAM: u16 = 3;
const PORT_CLOSED: u16 = 5;
const CONNECTION_REQUEST: u16 = 10;
const CONNECTION_REPLY: u16 = 11;
/// The sender waits, so there has to be an answer.
const CONTINUATION: u16 = 0x2000;

const RELEASE_MESSAGE: u32 = 0x1_0000;
const SYNC_REQUEST: u32 = 0x2_0000;
const WAIT_ALERTABLE: u32 = 0x20_0000;
/// Port attributes.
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
const INVALID_MESSAGE: Status = 0xC000_0702;
const MESSAGE_TOO_LONG: Status = 0xC000_002F;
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
    /// A communication port has the connection port, whose queue it uses.
    of: Option<Arc<Port>>,
    /// The server is this kernel, which answers at once in the thread that asks.
    kernel: Option<Service>,
    context: AtomicU64,
    /// How many messages have come out of this port, whichever queue they were in.
    received: Arc<AtomicU32>,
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
    /// The other end. Weak, since both know each other.
    peer: Weak<Port>,
    connected: bool,
    closed: bool,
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
    if token.kind == 2 && token.level <= level { token.clone() } else { token.copy(2, level).into() }
}

#[derive(Clone)]
struct View {
    section: Arc<Section>,
    offset: u64,
    size: u64,
}

struct Message {
    id: u32,
    kind: u16,
    data: Vec<u8>,
    from: (u32, u32),
    /// The sender's port and, for a client's message, the server's port for that client.
    port: Arc<Port>,
    context: u64,
    /// What the receiver calls the port it came through.
    port_context: u64,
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
    /// What counts the messages of the port this one is for, and its number there, which it gets
    /// when it is taken from the queue.
    count: Arc<AtomicU32>,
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

/// The number of the next message of a port. The RPC library knows from the number of the last one
/// how many others are still being worked on, and keeps what belongs to the port until then.
fn next(count: &AtomicU32) -> u32 {
    count.fetch_add(1, AcqRel) + 1
}

fn message_id() -> u32 {
    // Ids of messages have to be unique among all processes.
    kernel::kernel().next_message.fetch_add(4, Relaxed)
}

impl State {
    /// The next message, if there is one. Numbered under the lock, so that the last one of a port
    /// has the highest number. One that did not fit and was put back keeps its number.
    fn take(&mut self) -> Option<Arc<Message>> {
        let m = self.queue.pop_front()?;
        if m.number.load(Relaxed) == 0 {
            m.number.store(next(&m.count), Relaxed);
        }
        Some(m)
    }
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
            max,
            kernel: of.as_ref().and_then(|p| p.kernel),
            // Servers may also accept a client through the port for another one.
            of: of.map(|p| p.queue().clone()),
            context: AtomicU64::new(0),
            received: Arc::default(),
            state: Mutex::default(),
        })
    }
    /// The server's port for a client knows the server's name for it.
    fn peer_context(&self) -> u64 {
        self.state.lock().peer.upgrade().map_or(0, |p| p.context.load(Acquire))
    }
    /// What counts the messages sent through this port.
    fn counter(&self) -> Arc<AtomicU32> {
        self.state.lock().peer.upgrade().map_or_else(|| self.received.clone(), |p| p.received.clone())
    }
    fn id(&self) -> Option<ObjId> {
        self.id.load(Acquire).checked_sub(1).map(|i| ObjId(i as u32))
    }
    /// The port whose queue is read through this one.
    fn queue(self: &Arc<Self>) -> &Arc<Port> {
        self.of.as_ref().unwrap_or(self)
    }
    pub fn ready(self: &Arc<Self>) -> bool {
        let s = self.queue().state.lock();
        !s.queue.is_empty() || s.closed
    }
    fn push(self: &Arc<Self>, m: Arc<Message>) {
        if let Some(s) = self.kernel {
            s.take(&m.data);
            return;
        }
        let (reader, completion, callback) = {
            let mut s = self.state.lock();
            if s.closed {
                drop(s);
                if let Some(w) = &m.waiter {
                    *m.answer.lock() = Some(Err(DISCONNECTED));
                    w.bell.ring();
                }
                return;
            }
            s.queue.push_back(m);
            (s.readers.pop(), s.completion, s.callback)
        };
        let direct = reader.is_some();
        if let Some(r) = reader {
            r.bell.ring();
        }
        if let Some((port, key)) = completion {
            tables().post(port, [key, 0, 0, 0]);
        } else if !direct {
            // It may be closed at any time without this lock.
            let mut t = tables();
            if let Some(id) = self.id() {
                t.changed(id);
            }
        }
        if let Some((object, context)) = callback {
            crate::km::callback::notify(object, context, 0);
        }
    }
    /// The next message; waits for one.
    fn pop(&self, until: Option<Instant>, alertable: bool) -> Result<Arc<Message>> {
        let t = thread();
        loop {
            let count = t.bell.count();
            {
                let mut s = self.state.lock();
                s.readers.retain(|r| r.tid != t.tid);
                if let Some(m) = s.take() {
                    return Ok(m);
                }
                if s.closed {
                    return Err(DISCONNECTED);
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
                return s.take().ok_or(TIMEOUT);
            }
        }
    }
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
    link(&own, client);
    if server.kernel != Some(Service::Security) {
        kernel::kernel().ports.lock().push(own);
        return Ok(());
    }
    let (back, m, _) = connect(r"\SeLsaCommandPort", 0x200, 0, vec![0; 0x18], Cargo::default(), false, None)?;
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

fn link(a: &Arc<Port>, b: &Arc<Port>) {
    for (a, b) in [(a, b), (b, a)] {
        let mut s = a.state.lock();
        s.peer = Arc::downgrade(b);
        s.connected = true;
    }
}

/// Called when the last handle to a port is gone.
pub fn closed(t: &mut Tables, p: &Arc<Port>) {
    // The id may soon be another object's.
    p.id.store(0, Release);
    let (peer, readers, unread, pending) = {
        let mut s = p.state.lock();
        s.closed = true;
        s.connected = false;
        let peer = std::mem::take(&mut s.peer).upgrade();
        let (q, h) = (std::mem::take(&mut s.queue), std::mem::take(&mut s.pending));
        s.sections.clear();
        (peer, std::mem::take(&mut s.readers), q, h)
    };
    readers.iter().for_each(|r| r.bell.ring());
    let fail = |m: &Message| {
        if let Some(w) = &m.waiter {
            let mut a = m.answer.lock();
            if a.is_none() {
                *a = Some(Err(if m.kind & 0xFF == CONNECTION_REQUEST { REFUSED } else { DISCONNECTED }));
            }
            w.bell.ring();
        }
    };
    unread.iter().for_each(|m| fail(m));
    pending.values().for_each(|m| fail(m));
    let Some(peer) = peer else { return };
    // Requests of the client that the server holds are answered by nobody any more.
    if let Some(of) = &p.of {
        let lost: Vec<_> = {
            let mut s = of.state.lock();
            let ids: Vec<u32> =
                s.pending.iter().filter(|(_, m)| Arc::ptr_eq(&m.port, &peer)).map(|(i, _)| *i).collect();
            let mut lost: Vec<_> = ids.iter().filter_map(|i| s.pending.remove(i)).collect();
            s.queue.retain(|m| {
                let own = Arc::ptr_eq(&m.port, &peer);
                if own {
                    lost.push(m.clone());
                }
                !own
            });
            lost
        };
        lost.iter().for_each(|m| fail(m));
    }
    // A client that has left by itself is not told that the server left too: it may have given
    // up what its messages are for.
    if peer.of.is_none() && peer.state.lock().closed {
        return;
    }
    let m = Arc::new(Message {
        id: message_id(),
        kind: PORT_CLOSED,
        data: vec![0; 8],
        from: (p.pid, 0),
        port: p.clone(),
        context: 0,
        port_context: peer.context.load(Acquire),
        waiter: None,
        answer: Mutex::new(None),
        view: None,
        remote: AtomicU64::new(0),
        handles: Mutex::default(),
        token: Arc::new(Token::system()),
        level: IMPERSONATION,
        count: peer.received.clone(),
        number: AtomicU32::new(0),
    });
    let to = peer.queue();
    let (reader, completion) = {
        let mut s = to.state.lock();
        if peer.of.is_none() {
            s.connected = false;
        }
        s.queue.push_back(m);
        if let Some((object, context)) = s.callback {
            crate::km::notify_later(object, context);
        }
        (s.readers.pop(), s.completion)
    };
    if let Some(r) = reader {
        r.bell.ring();
    }
    if let Some((port, key)) = completion {
        t.post(port, [key, 0, 0, 0]);
    } else if let Some(id) = to.id() {
        t.changed(id);
    }
}

fn port(h: u64) -> Result<Arc<Port>> {
    match ob::get(h)? {
        Object::Port(p) => Ok(p),
        _ => Err(OBJECT_TYPE_MISMATCH),
    }
}

/// A handle for a port of the calling process.
fn publish(p: &Arc<Port>, name: Option<String>, access: u32, flags: u32) -> Result<u64> {
    if let Some(n) = &name
        && ob::exists(n)
    {
        return Err(OBJECT_NAME_COLLISION);
    }
    let (h, _) = ob::create_as(Object::Port(p.clone()), name, access, flags)?;
    let id = tables().find(h)?;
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
    let h = publish(&p, name.clone(), 0x1F_0001, a.handle())?;
    super::security::assign(h, &a, name.as_deref())?;
    Ok(h)
}

/// A message of the guest: number, type and payload.
struct Raw {
    id: u32,
    kind: u16,
    data: Vec<u8>,
}
fn read_message(p: u64) -> Raw {
    unsafe {
        let n = vm::read::<u16>(p) as usize;
        let data = vm::bytes(p + HEADER as u64, n);
        Raw { id: vm::read(p + 0x18), kind: vm::read(p + 4), data }
    }
}

/// Writes a message into a buffer of `room` bytes, or fails and says how much it takes.
fn write_message(p: u64, room: Option<u64>, id: u32, kind: u16, from: (u32, u32), data: &[u8]) -> Result<u64> {
    let total = (HEADER + data.len()) as u64;
    if room.is_some_and(|r| r < total) {
        return Err(BUFFER_TOO_SMALL);
    }
    if p != 0 {
        let b = Blob::default().w(data.len() as u16).w(total as u16).w(kind).w(0);
        let b = b.q(from.0.into()).q(from.1.into()).d(id).d(0).q(0).0;
        unsafe {
            vm::store(p, &b);
            vm::store(p + HEADER as u64, data);
        }
    }
    Ok(total)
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
            let id: u32 = unsafe { vm::read(message + 0x18) };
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
        let mut t = tables();
        if let Some(a) = attribute(attrs, ATTR_HANDLE) {
            let new: Vec<_> = handles.iter().map(|h| [t.give(crate::ob::holder(), *h) as u32, kind_code(t.object(h.id)), h.access]).collect();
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

fn new_message(p: &Arc<Port>, kind: u16, data: Vec<u8>, c: Cargo, wait: bool) -> Arc<Message> {
    let t = thread();
    let (level, always) = {
        let s = p.state.lock();
        (s.client.level, s.client.token.clone())
    };
    let level = c.token.as_ref().map_or(level, |t| t.level);
    Arc::new(Message {
        id: message_id(),
        kind: if crate::km::is_guest() { kind } else { kind | FROM_KERNEL },
        data,
        from: (t.pid, t.tid),
        port: p.clone(),
        context: c.context,
        port_context: p.peer_context(),
        waiter: wait.then(|| t.clone()),
        answer: Mutex::new(None),
        view: c.view,
        remote: AtomicU64::new(0),
        handles: Mutex::new(c.handles),
        token: c.token.or(always).unwrap_or_else(effective),
        level,
        count: p.counter(),
        number: AtomicU32::new(0),
    })
}

/// Waits for the answer to a synchronous request.
fn answer(m: &Message, until: Option<Instant>) -> Result<Answer> {
    let t = thread();
    loop {
        let count = t.bell.count();
        if let Some(a) = m.answer.lock().take() {
            return a;
        }
        if t.dying() {
            return Err(THREAD_IS_TERMINATING);
        }
        if !t.sleep(count, until) {
            return m.answer.lock().take().unwrap_or(Err(TIMEOUT));
        }
    }
}

/// The port that a message sent through `p` is queued on.
fn destination(p: &Port) -> Result<Arc<Port>> {
    let s = p.state.lock();
    if !s.connected {
        return Err(DISCONNECTED);
    }
    let peer = s.peer.upgrade().ok_or(DISCONNECTED)?;
    Ok(peer.of.clone().unwrap_or(peer))
}

/// Answers a message that was received through `p`.
fn respond(p: &Arc<Port>, raw: Raw, c: Cargo) -> Result<()> {
    let m = p.queue().state.lock().pending.remove(&raw.id).ok_or(MISMATCH)?;
    let t = thread();
    if let Some(w) = &m.waiter {
        let a = Answer { number: next(&m.port.received), kind: REPLY, data: raw.data, from: (t.pid, t.tid), handles: c.handles, view: c.view };
        *m.answer.lock() = Some(Ok(a));
        w.bell.ring();
        return Ok(());
    }
    let answer = Arc::new(Message {
        id: m.id,
        kind: REPLY,
        data: raw.data,
        from: (t.pid, t.tid),
        port: p.clone(),
        context: m.context,
        port_context: p.peer_context(),
        waiter: None,
        answer: Mutex::new(None),
        view: c.view,
        remote: AtomicU64::new(0),
        handles: Mutex::new(c.handles),
        token: effective(),
        level: IMPERSONATION,
        count: m.port.received.clone(),
        number: AtomicU32::new(0),
    });
    m.port.queue().push(answer);
    Ok(())
}

/// Sends a request and waits for the reply to it.
fn call(p: &Arc<Port>, raw: Raw, c: Cargo, until: Option<Instant>) -> Result<(u32, u64, Answer)> {
    let to = inbox(p)?;
    let context = c.context;
    if let Some(s) = to.kernel {
        let a = Answer { number: next(&p.received), kind: REPLY, data: s.take(&raw.data), from: (SYSTEM_PROCESS, 0), handles: vec![], view: None };
        return Ok((message_id(), context, a));
    }
    let m = new_message(p, REQUEST | CONTINUATION, raw.data, c, true);
    to.push(m.clone());
    Ok((m.id, context, answer(&m, until)?))
}

/// Receives a message into the guest's buffer.
fn receive(p: &Arc<Port>, buf: u64, room: Option<u64>, attrs: u64, until: Option<Instant>, alertable: bool) -> Result<(Arc<Message>, u64)> {
    let q = p.queue();
    let m = q.pop(until, alertable)?;
    let size = match write_message(buf, room, m.id, m.kind, m.from, &m.data) {
        Ok(n) => n,
        Err(e) => {
            put_size_back(q, m.clone());
            return Err(e);
        }
    };
    let handles = std::mem::take(&mut *m.handles.lock());
    // Only servers learn about tokens. Clients that ask do not even leave room for it: the RPC
    // library would have its stack overwritten.
    let server = p.of.is_some() || p.state.lock().peer.ptr_eq(&Weak::new());
    let token = server.then_some(&*m.token);
    let remote = deliver(attrs, p, (m.port_context, m.context, m.id, m.number.load(Relaxed)), m.view.as_ref(), handles, token)?;
    if remote != 0 {
        m.remote.store(remote, Release);
    }
    if m.waiter.is_some() || m.kind & !FROM_KERNEL == REQUEST || m.kind & 0xFF == CONNECTION_REQUEST {
        q.state.lock().pending.insert(m.id, m.clone());
    }
    note!("message {} type {:#x} of {:?}, {} bytes", m.id, m.kind, m.from, m.data.len());
    Ok((m, size))
}
fn put_size_back(q: &Port, m: Arc<Message>) {
    q.state.lock().queue.push_front(m);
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
    let kind = if flags & RELEASE_MESSAGE != 0 { DATAGRAM } else { REQUEST };
    let to = inbox(p)?;
    let m = new_message(p, kind, raw.data, c, false);
    put(at + 0x18, m.id);
    // What the sender needs to cancel it. The RPC library waits for the number to appear.
    if let Some(a) = sent(attrs, ATTR_CONTEXT) {
        put(a + 16, [0, m.id, 0]);
    }
    to.push(m);
    Ok(())
}

/// Takes back a message that was sent through `p` and has no answer yet. The answer to one that the
/// other side has read already goes nowhere.
fn withdraw(p: &Arc<Port>, id: u32) -> Option<Arc<Message>> {
    let to = inbox(p).ok()?;
    let mut s = to.queue().state.lock();
    let ours = |m: &Arc<Message>| m.id == id && Arc::ptr_eq(&m.port, p);
    if let Some(i) = s.queue.iter().position(ours) {
        return s.queue.remove(i);
    }
    if s.pending.get(&id).is_some_and(ours) { s.pending.remove(&id) } else { None }
}

/// Where a message goes that may also be written straight to the port that a server listens
/// on: drivers do it, and servers that want to hear from themselves.
fn inbox(p: &Arc<Port>) -> Result<Arc<Port>> {
    match destination(p) {
        Err(_) if p.of.is_none() && p.state.lock().peer.upgrade().is_none() => Ok(p.clone()),
        r => r,
    }
}

/// Sends a message of a driver's without waiting for anything.
pub fn notify(p: &Arc<Port>, at: u64) -> Result<()> {
    let raw = read_message(at);
    note!("driver sends {} bytes", raw.data.len());
    inbox(p)?.push(new_message(p, DATAGRAM, raw.data, Cargo::default(), false));
    Ok(())
}

/// Sends a driver's request and writes the answer to `recv`, where `size` says there is room.
pub fn request(p: &Arc<Port>, at: u64, recv: u64, size: u64, until: Option<Instant>) -> Result<()> {
    let raw = read_message(at);
    note!("driver asks with {} bytes {:02x?}", raw.data.len(), &raw.data[..raw.data.len().min(64)]);
    let room = (size != 0).then(|| unsafe { vm::read::<u64>(size) });
    let m = new_message(p, REQUEST | CONTINUATION, raw.data, Cargo::default(), true);
    inbox(p)?.push(m.clone());
    let a = answer(&m, until)?;
    let n = write_message(recv, room, m.id, a.kind, a.from, &a.data);
    put(size, (HEADER + a.data.len()) as u64);
    n.map(|_| ())
}

/// What a pool's worker left to be sent when it comes back for more work.
pub fn send_deferred(h: u64, flags: u32, at: u64) -> Result<()> {
    post(&port(h)?, flags, at, read_message(at), 0)
}

fn transact(cx: &mut Cx) -> Result<Status> {
    let p = port(cx.a(0))?;
    let (flags, send, sattrs) = (cx.d(1), cx.a(2), cx.a(3));
    let (recv, psize, rattrs, until) = (cx.a(4), cx.a(5), cx.a(6), deadline(cx.a(7)));
    let room = (psize != 0).then(|| unsafe { vm::read::<u64>(psize) });
    if send != 0 {
        let raw = read_message(send);
        if flags & SYNC_REQUEST != 0 && !(raw.id != 0 && p.queue().state.lock().pending.contains_key(&raw.id)) {
            fits(&p, &raw)?;
            let c = cargo(&p, sattrs)?;
            note!("request of {} bytes", raw.data.len());
            let (id, context, a) = call(&p, raw, c, until)?;
            let n = write_message(recv, room, id, a.kind, a.from, &a.data);
            put(psize, (HEADER + a.data.len()) as u64);
            n?;
            deliver(rattrs, &p, (0, context, id, a.number), a.view.as_ref(), a.handles, None)?;
            return Ok(SUCCESS);
        }
        post(&p, flags, send, raw, sattrs)?;
    }
    if recv != 0 {
        // Who is called for each message never waits for one.
        let until = if p.state.lock().callback.is_some() { Some(Instant::now()) } else { until };
        match receive(&p, recv, room, rattrs, until, flags & WAIT_ALERTABLE != 0) {
            Ok((_, n)) => put(psize, n),
            Err(s @ (TIMEOUT | USER_APC)) => return Ok(s),
            Err(BUFFER_TOO_SMALL) => {
                let n = p.queue().state.lock().queue.front().map_or(0, |m| HEADER + m.data.len());
                put(psize, n as u64);
                return Err(BUFFER_TOO_SMALL);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(SUCCESS)
}

/// Connects to a named port. Returns the client port and the request, which is answered or
/// will be.
fn connect(name: &str, max: u64, quality: u64, data: Vec<u8>, c: Cargo, wait: bool, until: Option<Instant>) -> Result<(Arc<Port>, Arc<Message>, Option<Answer>)> {
    note!("connect to {name}");
    let server = {
        let mut t = tables();
        let path = t.follow(name, true);
        let id = t.lookup(&path).ok_or(OBJECT_NAME_NOT_FOUND)?;
        match t.object(id) {
            Object::Port(p) => p.clone(),
            _ => return Err(OBJECT_TYPE_MISMATCH),
        }
    };
    let p = Port::new(max as usize, None);
    p.state.lock().client = Client::new(quality);
    if server.kernel.is_some() {
        join(&server, &p)?;
        let m = new_message(&p, CONNECTION_REQUEST, vec![], Cargo::default(), false);
        let a = Answer { number: next(&p.received), kind: CONNECTION_REPLY, data, from: (SYSTEM_PROCESS, 0), handles: vec![], view: None };
        return Ok((p, m, wait.then_some(a)));
    }
    let m = new_message(&p, CONNECTION_REQUEST | if wait { CONTINUATION } else { 0 }, data, c, wait);
    server.push(m.clone());
    let a = if wait { Some(answer(&m, until)?) } else { None };
    Ok((p, m, a))
}

fn accept(cx: &mut Cx, server: &Arc<Port>, request: u64, context: Option<u64>, yes: bool) -> Result<Option<Arc<Port>>> {
    let raw = read_message(request);
    let m = server.queue().state.lock().pending.remove(&raw.id).ok_or(MISMATCH)?;
    let t = thread();
    let end = |r: Result<Answer>| match &m.waiter {
        Some(w) => {
            *m.answer.lock() = Some(r);
            w.bell.ring();
        }
        None => {
            let (kind, data) = match r {
                Ok(a) => (a.kind, a.data),
                Err(_) => (PORT_CLOSED, vec![]),
            };
            m.port.push(Arc::new(Message {
                id: m.id,
                kind,
                data,
                from: (t.pid, t.tid),
                port: server.clone(),
                context: m.context,
                port_context: 0,
                waiter: None,
                answer: Mutex::new(None),
                view: None,
                remote: AtomicU64::new(0),
                handles: Mutex::default(),
                token: effective(),
                level: IMPERSONATION,
                count: m.port.received.clone(),
                number: AtomicU32::new(0),
            }));
        }
    };
    if !yes {
        end(Err(REFUSED));
        return Ok(None);
    }
    let p = Port::new(server.max, Some(server.clone()));
    p.fetches.store(server.fetches.load(Acquire), Release);
    let h = publish(&p, None, 0x1F_0001, 0)?;
    p.context.store(context.unwrap_or(h), Release);
    link(&p, &m.port);
    cx.put(0, h);
    let number = if m.waiter.is_some() { next(&m.port.received) } else { 0 };
    end(Ok(Answer { number, kind: CONNECTION_REPLY, data: raw.data, from: (t.pid, t.tid), handles: vec![], view: None }));
    Ok(Some(p))
}

/// NtAlpcConnectPort and its extended form, which differ in how names are given.
fn alpc_connect(cx: &mut Cx, name: String, attrs: u64) -> Result<Status> {
    let (flags, msg, psize) = (cx.d(4), cx.a(6), cx.a(7));
    let (out, back, until) = (cx.a(8), cx.a(9), deadline(cx.a(10)));
    let max = if attrs == 0 { 0x1000 } else { unsafe { vm::read(attrs + 0x10) } };
    let wide = cx.name == "NtAlpcConnectPortEx";
    let room = (psize != 0).then(|| unsafe {
        if wide { vm::read::<u64>(psize) } else { vm::read::<u32>(psize).into() }
    });
    let data = if msg == 0 { vec![] } else { read_message(msg).data };
    let c = match sent(out, ATTR_CONTEXT) {
        Some(a) => Cargo { context: unsafe { vm::read(a + 8) }, ..Default::default() },
        None => Cargo::default(),
    };
    let wait = flags & SYNC_REQUEST != 0;
    let (p, m, a) = connect(&name, max, if attrs == 0 { 0 } else { attrs + 4 }, data, c, wait, until)?;
    p.set(attrs);
    if let Some(a) = a {
        let n = write_message(msg, room.filter(|_| msg != 0), m.id, a.kind, a.from, &a.data)?;
        if wide { put(psize, n) } else { put(psize, n as u32) }
        deliver(back, &p, (0, m.context, m.id, a.number), None, vec![], None)?;
    }
    cx.put(0, publish(&p, None, 0x1F_0001, super::Attributes::read(cx.a(2)).handle())?);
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
    let mut c = Cargo::default();
    let mut base = 0;
    if cv != 0 {
        let (h, offset, size): (u64, u32, u64) =
            unsafe { (vm::read(cv + 8), vm::read(cv + 0x10), vm::read(cv + 0x18)) };
        let Object::Section(section) = ob::get(h)? else { return Err(OBJECT_TYPE_MISMATCH) };
        base = super::section::map_view(&section, 0, offset.into(), size, PAGE_READWRITE)?;
        c.view = Some(View { section, offset: offset.into(), size });
    }
    if sv != 0 {
        put(sv + 8, [0u64, 0]);
    }
    let (p, m, a) = connect(&name, 0x1000, cx.a(2), data, c, true, None)?;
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
    cx.put(0, publish(&p, None, 0x1F_0001, 0)?);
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
    accept(cx, &server, request, (context != 0).then_some(context), yes)?;
    Ok(SUCCESS)
}

fn lpc_receive(cx: &mut Cx, until: Option<Instant>) -> Result<Status> {
    let p = port(cx.a(0))?;
    let (context, answer, buf) = (cx.a(1), cx.a(2), cx.a(3));
    if answer != 0 {
        respond(&p, read_message(answer), Cargo::default())?;
    }
    match receive(&p, buf, None, 0, until, false) {
        Ok((m, _)) => {
            // Servers of the old kind, such as dwm, know the plain types only.
            put(buf + 4, m.kind & !CONTINUATION);
            put(context, m.port_context);
            Ok(SUCCESS)
        }
        Err(TIMEOUT) => Ok(TIMEOUT),
        Err(e) => Err(e),
    }
}

/// The message a server holds, by the id in the guest's copy.
fn held(p: &Arc<Port>, msg: u64) -> Result<Arc<Message>> {
    let id: u32 = unsafe { vm::read(msg + 0x18) };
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
        accept(cx, &p, request, Some(context), yes)?;
        Ok(SUCCESS)
    }),
    ("NtAlpcSendWaitReceivePort", transact),
    ("NtAlpcDisconnectPort", |cx| {
        let p = port(cx.a(0))?;
        closed(&mut tables(), &p);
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
                    let id = t.find(h)?;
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
                let b = Blob::default().d(0).d(p.received.load(Acquire)).q(p.context.load(Acquire));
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
        let id: u32 = unsafe { vm::read(cx.a(2) + 0x14) };
        let received = p.queue().state.lock().pending.remove(&id);
        let Some(m) = received.or_else(|| withdraw(&p, id)) else {
            // The answer is on its way or has been read.
            return Err(INVALID_MESSAGE);
        };
        if let Some(w) = &m.waiter {
            *m.answer.lock() = Some(Err(0xC000_0120));
            w.bell.ring();
        }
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
        p.state.lock().views.insert(base, View { section, offset, size });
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
        let pid: u64 = unsafe { vm::read(cx.a(2) + 8) };
        let p = tables().processes.get(&(pid as u32)).cloned().ok_or(NO_SUCH_PROCESS)?;
        cx.put(0, ob::process_handle(&p, cx.d(4), 0)?);
        Ok(SUCCESS)
    }),
    ("NtAlpcOpenSenderThread", |cx| {
        let tid: u64 = unsafe { vm::read(cx.a(2) + 0x10) };
        let t = tables().threads.get(&(tid as u32)).cloned().ok_or(NO_SUCH_PROCESS)?;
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
        receive(&p, cx.a(1), None, 0, None, false)?;
        Ok(SUCCESS)
    }),
    ("NtAcceptConnectPort", lpc_accept),
    ("NtCompleteConnectPort", |_| Ok(SUCCESS)),
    ("NtRequestWaitReplyPort", |cx| {
        let p = port(cx.a(0))?;
        let (id, _, a) = call(&p, read_message(cx.a(1)), Cargo::default(), None)?;
        write_message(cx.a(2), None, id, a.kind, a.from, &a.data)?;
        Ok(SUCCESS)
    }),
    ("NtRequestPort", |cx| {
        let p = port(cx.a(0))?;
        let raw = read_message(cx.a(1));
        destination(&p)?.push(new_message(&p, DATAGRAM, raw.data, Cargo::default(), false));
        Ok(SUCCESS)
    }),
    ("NtReplyPort", |cx| {
        respond(&port(cx.a(0))?, read_message(cx.a(1)), Cargo::default())?;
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
        link(&second, &client);
        assert!(Arc::ptr_eq(&destination(&client).unwrap(), &listening));
    }
    #[test]
    fn kinds_in_messages() {
        assert_eq!(["File", "Event", "Process", "Token", "Job", "Timer"].map(|k| kind_code(&Object::Opaque(k))), [1, 0x10, 0x20, 0x200, 0x800, 0]);
    }

    /// The count that the RPC library waits for before it gives up what belongs to a port.
    #[test]
    fn messages_are_numbered_when_taken() {
        let (server, a, b) = (Port::with_owner(1, 0, None), Port::with_owner(1, 0, None), Port::with_owner(1, 0, None));
        let message = |to: &Arc<Port>| {
            Arc::new(Message {
                id: 4,
                kind: DATAGRAM,
                data: vec![],
                from: (1, 1),
                port: server.clone(),
                context: 0,
                port_context: 0,
                waiter: None,
                answer: Mutex::new(None),
                view: None,
                remote: AtomicU64::new(0),
                handles: Mutex::default(),
                token: Arc::new(Token::system()),
                level: IMPERSONATION,
                count: to.received.clone(),
                number: AtomicU32::new(0),
            })
        };
        let mut s = server.state.lock();
        s.queue.extend([message(&a), message(&b), message(&a), message(&a)]);
        // One that is withdrawn is not missed, and one that is put back is not counted again.
        s.queue.remove(2);
        let first = s.take().unwrap();
        s.queue.push_front(first);
        let numbers: Vec<_> = std::iter::from_fn(|| s.take()).map(|m| m.number.load(Relaxed)).collect();
        assert_eq!(numbers, [1, 1, 2]);
        assert_eq!((a.received.load(Relaxed), b.received.load(Relaxed)), (2, 1));
    }
}

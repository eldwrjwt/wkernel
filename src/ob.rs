//! Objects, their names and the handles of every process.
use crate::{
    kernel::{Process, Thread, kernel, me, uptime},
    lock::{Guard, wake_later, wake_now},
    nt::{
        io::{Io, Request},
        rights,
        security::{self, Descriptor},
    },
    status::*,
};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    ops::{Deref, DerefMut},
    os::fd::OwnedFd,
    sync::{Arc, atomic::Ordering::*},
    time::Instant,
};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct ObjId(pub u32);

/// An I/O completion entry: key, APC context, status, information.
pub type Entry = [u64; 4];

#[derive(Clone)]
pub enum Object {
    File(Arc<File>),
    /// An end of a named pipe, which to the guest is a file.
    Pipe(Arc<crate::nt::pipe::End>),
    /// A file of the console driver.
    Console(Arc<crate::nt::condrv::End>),
    Socket(Arc<crate::nt::afd::Socket>),
    /// A file of the keyboard or the mouse.
    Input(Arc<crate::nt::input::End>),
    /// A search for devices.
    Query(Arc<crate::nt::devquery::Query>),
    Software(Arc<crate::nt::swdevice::Maker>),
    /// A file of the filtering platform.
    Filters(Arc<crate::nt::wfp::Handle>),
    Section(Arc<Section>),
    Event { manual: bool, signaled: bool },
    Mutant { owner: u32, count: u32, abandoned: bool },
    Semaphore { count: i32, max: i32 },
    /// `due` is in uptime units, `period` in milliseconds.
    Timer { manual: bool, signaled: bool, due: Option<u64>, period: u32 },
    Completion(Arc<Completion>),
    /// A wait completion packet: posts an entry to a port when another object is signaled.
    Packet(Packet),
    Factory(Arc<Factory>),
    Directory { path: String },
    Link { target: String },
    Thread(Arc<Thread>),
    Process(Arc<Process>),
    /// Keeps threads suspended.
    Held(&'static str, Arc<crate::nt::thread::Held>),
    Job(Arc<crate::nt::job::Job>),
    Port(Arc<crate::nt::alpc::Port>),
    /// A registry key, by its id in the registry.
    Key(u32),
    /// A key whose changes belong to a transaction.
    TransactedKey(u32, Arc<crate::nt::keywatch::Transaction>),
    /// A key in a hive that stays only while it is used.
    AppKey(u32, Arc<crate::nt::apphive::Use>),
    Transaction(Arc<crate::nt::keywatch::Transaction>),
    Token(Arc<crate::nt::token::Token>),
    /// A query for performance counters.
    Counters(Arc<crate::nt::pcw::Query>),
    /// A counter set that a program offers, and who asks for one.
    Provider(Arc<crate::nt::counterset::Provider>),
    Notifier(Arc<crate::nt::counterset::Notifier>),
    /// A registration with event tracing, or one who listens to a session.
    Trace(&'static str),
    /// A kind that exists only so that the guest has a handle to it.
    Opaque(&'static str),
    /// A block of data of WMI.
    Block(crate::nt::wmi::Block),
    /// One that a driver keeps, in its `body`.
    Driver(&'static str),
}

impl Object {
    pub fn kind(&self) -> &'static str {
        match self {
            Object::File(_)
            | Object::Pipe(_)
            | Object::Console(_)
            | Object::Socket(_)
            | Object::Input(_)
            | Object::Query(_)
            | Object::Software(_)
            | Object::Filters(_) => "File",
            Object::Section(_) => "Section",
            Object::Event { .. } => "Event",
            Object::Mutant { .. } => "Mutant",
            Object::Semaphore { .. } => "Semaphore",
            Object::Timer { .. } => "Timer",
            Object::Completion(_) => "IoCompletion",
            Object::Packet(_) => "WaitCompletionPacket",
            Object::Factory(_) => "TpWorkerFactory",
            Object::Directory { .. } => "Directory",
            Object::Link { .. } => "SymbolicLink",
            Object::Thread(_) => "Thread",
            Object::Process(_) => "Process",
            Object::Job(_) => "Job",
            Object::Port(_) => "ALPC Port",
            Object::Key(_) | Object::TransactedKey(..) | Object::AppKey(..) => "Key",
            Object::Transaction(t) => t.kind(),
            Object::Token(_) => "Token",
            Object::Counters(_) | Object::Provider(_) | Object::Notifier(_) => crate::nt::pcw::KIND,
            Object::Block(_) => crate::nt::wmi::KIND,
            Object::Opaque(k) | Object::Driver(k) | Object::Trace(k) | Object::Held(k, _) => k,
        }
    }
    /// What file objects have for input and output.
    pub fn io(&self) -> Option<&Io> {
        match self {
            Object::File(f) => Some(&f.io),
            Object::Pipe(e) => Some(&e.io),
            Object::Console(e) => Some(&e.io),
            Object::Socket(s) => Some(&s.io),
            Object::Input(e) => Some(&e.io),
            Object::Query(q) => Some(&q.io),
            Object::Software(m) => Some(&m.io),
            Object::Filters(h) => Some(&h.io),
            _ => None,
        }
    }
}

pub struct File {
    pub fd: crate::fs::Opened,
    /// Path in the NT namespace, `\??\C:\...`.
    pub path: String,
    pub host: crate::fs::Host,
    pub dir: bool,
    pub pos: crate::lock::Mutex<u64>,
    pub append: bool,
    /// What wkernel was started with. Others read and write it too, so the host keeps the position.
    pub shared: bool,
    /// Entries of a directory enumeration in progress.
    pub listing: crate::lock::Mutex<Option<(Vec<String>, usize)>>,
    /// Whether changes in the directory are of interest to who opened it.
    pub watcher: crate::lock::Mutex<Option<Arc<crate::nt::watch::Watcher>>>,
    /// How it goes if it is deleted, as far as that is a matter of this handle.
    pub doomed: std::sync::atomic::AtomicU8,
    /// Set if it is open for writing.
    pub writer: Option<Arc<crate::nt::section::Writer>>,
    /// Released when the last handle to the file closes.
    /// That is done with the tables locked, so nothing that takes them may run under this lock, nor
    /// anything slow: only a look or a mark at a time.
    pub share: crate::lock::Mutex<Option<crate::nt::file::Share>>,
    pub io: Io,
}

pub struct Section {
    pub file: Option<Arc<File>>,
    pub memfd: Option<OwnedFd>,
    pub size: u64,
    pub protect: u32,
    pub attributes: u32,
    pub image: Option<Arc<crate::nt::section::Image>>,
    /// Set if it is of a file and no image.
    pub data: Option<Arc<crate::nt::section::Data>>,
}

#[derive(Default)]
pub struct Completion {
    pub state: crate::lock::Mutex<CompletionState>,
}
#[derive(Default)]
pub struct CompletionState {
    /// Each with the packet that it came from, if it did.
    pub queue: VecDeque<(Entry, Option<ObjId>)>,
    /// Threads blocked on the port; the longest wait first.
    pub threads: Vec<Arc<Thread>>,
    pub factory: Option<Arc<Factory>>,
}

/// Queues an entry on a port once an object is signaled.
#[derive(Clone, Default)]
pub struct Packet {
    /// The port, what it waits for, and the entry. It has references to both.
    armed: Option<(ObjId, ObjId, Entry)>,
    /// Where it queued its last entry.
    last: Option<Arc<Completion>>,
}

impl Packet {
    fn queued(&self, me: ObjId) -> bool {
        self.last.as_ref().is_some_and(|c| c.state.lock().queue.iter().any(|e| e.1 == Some(me)))
    }
    fn take_back(&self, me: ObjId) {
        if let Some(c) = &self.last {
            c.state.lock().queue.retain(|e| e.1 != Some(me));
        }
    }
    /// The packet is gone, and its number will be another object's. The entry remains.
    fn forget(&self, me: ObjId) {
        if let Some(c) = &self.last {
            c.state.lock().queue.iter_mut().filter(|e| e.1 == Some(me)).for_each(|e| e.1 = None);
        }
    }
}

/// Makes the worker threads of a thread pool.
pub struct Factory {
    pub port: ObjId,
    pub process: Arc<Process>,
    pub start: u64,
    pub arg: u64,
    pub stack: (u64, u64),
    pub state: crate::lock::Mutex<FactoryState>,
}
#[derive(Default)]
pub struct FactoryState {
    pub min: u32,
    pub max: u32,
    pub total: u32,
    /// Threads on their way that have not asked for work yet.
    pub starting: u32,
    pub released: bool,
    pub shutdown: bool,
}

impl<T: Default> Default for crate::lock::Mutex<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

enum Waiter {
    Thread(Arc<Thread>),
    Packet(ObjId),
}

struct Slot {
    object: Object,
    refs: u32,
    /// How many of the references are handles.
    handles: u32,
    name: Option<String>,
    waiters: Vec<Waiter>,
    /// Without one, the defaults of whoever asks stand in.
    security: Option<Arc<Descriptor>>,
    /// Memory that stands for the object where drivers use pointers, or 0.
    body: u64,
    /// Name and attributes for a handle that is yet to be made, and whether its maker may give any name.
    pending: Option<(Option<String>, u32, bool)>,
}

impl Slot {
    fn count(&mut self, more: i32) {
        self.handles = self.handles.wrapping_add_signed(more);
        if self.body != 0 {
            crate::km::count_handles(self.body, self.handles);
        }
    }
}

#[derive(Clone, Copy)]
pub struct Handle {
    pub id: ObjId,
    pub access: u32,
    /// INHERIT and PROTECT.
    pub flags: u32,
}
/// OBJ_INHERIT: child processes get the handle.
pub const INHERIT: u32 = 2;
/// OBJ_PROTECT_CLOSE: NtClose refuses it.
pub const PROTECT: u32 = 1;
/// OBJ_KERNEL_HANDLE: the handle is one of the system process, valid in every process.
pub const KERNEL: u32 = 0x200;
/// For making an object: its name must be free. Not kept with the handle.
pub const NEW: u32 = 0x1_0000;
const KERNEL_BASE: u64 = 0xFFFF_FFFF_8000_0000;
const SYSTEM: u32 = 4;

/// Whose table a handle is in, and its value there. Pseudo handles are in none.
fn owner(pid: u32, h: u64) -> (u32, u64) {
    if h as u32 >= 0x8000_0000 && (h as i32) < -0x100 { (SYSTEM, h & 0x7FFF_FFFF) } else { (pid, h) }
}
/// The same for a handle that is asked for. Those of the kernel are of no use to a program.
fn reach(pid: u32, h: u64) -> Result<(u32, u64)> {
    let at = owner(pid, h);
    if at.1 != h && crate::km::is_guest() { Err(miss(pid, h)) } else { Ok(at) }
}

thread_local! {
    static HOLDER: Cell<u32> = const { Cell::new(0) };
}
thread_local! {
    static MISSED: Cell<bool> = const { Cell::new(false) };
}
/// Notes that the caller has no such handle, if it is he who asks and by a value that could be one.
fn miss(pid: u32, h: u64) -> Status {
    let pseudo = (-6..=0).contains(&(h as i64));
    if !pseudo && crate::km::is_guest() && pid == me().pid {
        MISSED.set(true);
    }
    INVALID_HANDLE
}
/// Whether that has been so since the last time it was asked.
pub fn missed() -> bool {
    MISSED.take()
}
/// The process whose handles the thread uses: its own, or that to which a driver has attached it.
pub fn holder() -> u32 {
    match HOLDER.get() {
        0 => me().pid,
        pid => pid,
    }
}
pub fn carry_holder(pid: u32) -> u32 {
    HOLDER.replace(pid)
}
/// 0 stands for the thread's own process.
pub fn set_holder(pid: u32) {
    HOLDER.set(pid)
}

/// What happens to an object of a driver's.
#[derive(Clone, Copy)]
pub enum News {
    /// A process is about to lose a handle to it. Object and process are held until this is told;
    /// the numbers say how many handles the process has then, and how many there are.
    Closed(ObjId, ObjId, [u32; 2]),
    /// The object is gone; its type and its memory.
    Gone(&'static str, u64),
}

#[derive(Default)]
pub struct Tables {
    objects: Vec<Option<Slot>>,
    free: Vec<u32>,
    /// By lower-case path; the original spelling is kept for listings.
    names: BTreeMap<String, (ObjId, String)>,
    /// Directories, in lower case, with another one that has what they lack.
    shadows: BTreeMap<String, String>,
    handles: HashMap<u32, Handles>,
    bodies: HashMap<u64, ObjId>,
    /// What drivers have yet to be told of their objects, and the thread that does so.
    news: VecDeque<(u32, Option<ObjId>, News)>,
    /// The process that is gone and whose things are being cleaned up by the host's.
    pub behalf: Option<ObjId>,
    /// Those that are set, by when they are due.
    timers: BTreeSet<(u64, ObjId)>,
    /// When requests that do not wait for ever are given up.
    pub deadlines: Vec<(u64, Arc<Request>)>,
    pub threads: HashMap<u32, Arc<Thread>>,
    pub processes: BTreeMap<u32, Arc<Process>>,
    /// What objects that are gone had. To let go of it may take calls of the host, which are made
    /// when others can have the tables.
    gone: Vec<Object>,
}

/// The handles of a process.
#[derive(Default)]
struct Handles {
    all: Vec<Option<Handle>>,
    /// No place before this one is free.
    free: usize,
}

impl Handles {
    /// Puts a handle where the first free place is.
    fn put(&mut self, h: Handle) -> usize {
        let free = self.all[self.free..].iter().position(Option::is_none).map(|i| i + self.free);
        let i = free.unwrap_or_else(|| {
            self.all.push(None);
            self.all.len() - 1
        });
        self.all[i] = Some(h);
        self.free = i + 1;
        i
    }
    fn clear(&mut self, i: usize) {
        self.all[i] = None;
        self.free = self.free.min(i);
    }
}

/// The tables while they are locked. Who is woken meanwhile goes on when they are free, as it wants
/// them too.
pub struct Locked(Option<Guard<'static, Tables>>);
impl Deref for Locked {
    type Target = Tables;
    #[inline]
    fn deref(&self) -> &Tables {
        self.0.as_ref().unwrap()
    }
}
impl DerefMut for Locked {
    #[inline]
    fn deref_mut(&mut self) -> &mut Tables {
        self.0.as_mut().unwrap()
    }
}
impl Drop for Locked {
    fn drop(&mut self) {
        let gone = std::mem::take(&mut self.gone);
        self.0 = None;
        wake_now();
        drop(gone);
    }
}

#[track_caller]
pub fn tables() -> Locked {
    wake_later();
    Locked(Some(kernel().ob.lock()))
}

const LAST: u64 = u64::MAX;

impl Tables {
    fn slot(&mut self, id: ObjId) -> &mut Slot {
        self.objects[id.0 as usize].as_mut().expect("live object")
    }
    pub fn object(&mut self, id: ObjId) -> &mut Object {
        &mut self.slot(id).object
    }

    pub fn security(&mut self, id: ObjId) -> &mut Option<Arc<Descriptor>> {
        &mut self.slot(id).security
    }

    /// Adds an object with one reference, which is the caller's.
    pub fn add(&mut self, object: Object, name: Option<&str>) -> ObjId {
        let key = name.map(|n| n.to_lowercase());
        let slot = Slot { object, refs: 1, handles: 0, name: key.clone(), waiters: vec![], security: None, body: 0, pending: None };
        let i = self.free.pop().unwrap_or_else(|| {
            self.objects.push(None);
            self.objects.len() as u32 - 1
        });
        self.objects[i as usize] = Some(slot);
        if let (Some(k), Some(n)) = (key, name) {
            self.names.insert(k, (ObjId(i), n.into()));
        }
        ObjId(i)
    }
    /// Adds something with a name that the kernel makes itself.
    pub fn found(&mut self, object: Object, name: &str) -> ObjId {
        let d = security::of_kernel(name, object.kind());
        let id = self.add(object, Some(name));
        *self.security(id) = Some(d);
        id
    }
    /// The memory that stands for an object.
    pub fn body(&mut self, id: ObjId) -> u64 {
        if self.slot(id).body == 0 {
            let b = crate::km::new_body(0);
            crate::km::fill_body(&self.slot(id).object, b);
            self.slot(id).body = b;
            crate::km::count_handles(b, self.slot(id).handles);
            self.bodies.insert(b, id);
        }
        self.slot(id).body
    }
    pub fn by_body(&self, p: u64) -> Option<ObjId> {
        self.bodies.get(&p).copied()
    }
    /// Gives a driver's object its memory, and keeps what is needed when it is inserted.
    pub fn prepare(&mut self, id: ObjId, size: u64, name: Option<String>, flags: u32, free: bool) {
        let b = crate::km::new_body(size);
        self.bodies.insert(b, id);
        let s = self.slot(id);
        s.body = b;
        s.pending = Some((name, flags, free));
    }
    /// Names an object of this kind that was prepared, if its maker may do that; the attributes of its
    /// first handle.
    pub fn inserting(&mut self, id: ObjId, kind: &str) -> Result<u32> {
        let Some((name, flags, free)) = self.slot(id).pending.take() else { return Ok(0) };
        let name = name.map(|n| self.follow(&n, false));
        if let Some(n) = name.as_ref().filter(|_| !free) {
            security::pass(self, n, "", Some(kind))?;
        }
        let given = self.security(id).take().map(|d| (*d).clone());
        *self.security(id) = security::of_object(self, kind, name.as_deref(), given);
        if let Some(n) = name {
            self.slot(id).name = Some(n.to_lowercase());
            self.names.insert(n.to_lowercase(), (id, n));
        }
        Ok(flags)
    }
    /// The full name of an object.
    pub fn name_of(&mut self, id: ObjId) -> String {
        if let Some(n) = self.slot(id).name.clone()
            && let Some(e) = self.names.get(&n)
        {
            return e.1.clone();
        }
        match self.object(id) {
            Object::File(f) => f.path.replacen(r"\??\C:", r"\Device\HarddiskVolume1", 1),
            Object::Pipe(e) => e.path.clone(),
            Object::Socket(_) => r"\Device\Afd".into(),
            Object::Input(e) => e.kind.device().into(),
            Object::Query(_) => crate::nt::devquery::PATH.into(),
            Object::Software(_) => crate::nt::swdevice::PATH.into(),
            Object::Filters(h) => h.path().into(),
            Object::Directory { path } => path.clone(),
            _ => String::new(),
        }
    }
    /// The last part of an object's name, and the directory if it is in one already.
    pub fn label(&mut self, id: ObjId) -> Option<(String, Option<ObjId>)> {
        let last = |n: &str| n.rsplit('\\').next().unwrap_or_default().to_string();
        let s = self.slot(id);
        if let Some((Some(n), ..)) = &s.pending {
            return Some((last(n), None));
        }
        let key = s.name.clone()?;
        let name = last(&self.names.get(&key)?.1);
        let parent = key.rsplit_once('\\').and_then(|(d, _)| self.lookup(d));
        Some((name, parent))
    }
    pub fn find_handle(&mut self, pid: u32, id: ObjId) -> Option<u64> {
        let i = self.table(pid).iter().position(|h| h.is_some_and(|h| h.id == id))?;
        Some((i as u64 + 1) * 4)
    }

    pub fn hold(&mut self, id: ObjId) {
        self.slot(id).refs += 1;
    }
    pub fn unref(&mut self, id: ObjId) {
        let s = self.slot(id);
        s.refs -= 1;
        if s.refs != 0 {
            return;
        }
        let s = self.objects[id.0 as usize].take().unwrap();
        self.free.push(id.0);
        if let Object::Timer { due, .. } = s.object {
            due.map(|w| self.timers.remove(&(w, id)));
            // The number will be another object's.
            crate::km::work::on_timer(id, None);
        }
        if let Some(n) = s.name {
            self.names.remove(&n);
            self.shadows.remove(&n);
        }
        if let Object::Packet(p) = &s.object {
            p.forget(id);
            if let Some((port, target, _)) = p.armed {
                self.disarm(id, port, target);
            }
        }
        let bound = s.object.io().and_then(|io| io.port.lock().take());
        if let Some((port, _)) = bound {
            self.unref(port);
        }
        if let Object::Port(p) = &s.object {
            crate::nt::alpc::closed(self, p);
        }
        if let Object::Job(j) = &s.object {
            crate::nt::job::freed(self, j);
        }
        if let Object::Trace(_) = s.object {
            crate::nt::etw::closed(id);
        }
        if let Object::Provider(p) = &s.object {
            crate::nt::counterset::closed(self, p);
        }
        if let Object::Notifier(n) = &s.object {
            crate::nt::counterset::forget(self, n);
        }
        if s.body != 0 {
            self.bodies.remove(&s.body);
            match s.object {
                Object::Job(ref j) if j.restricts() != 0 && crate::km::loaded() => self.announce(News::Gone("Job", s.body)),
                Object::Driver(kind) => {
                    self.announce(News::Gone(kind, s.body));
                }
                _ => crate::km::free_body(s.body),
            }
        }
        if let Object::Factory(f) = &s.object {
            self.unref(f.port);
        }
        if s.object.io().is_some() || matches!(s.object, Object::Section(_) | Object::Thread(_) | Object::Process(_)) {
            self.gone.push(s.object);
        }
    }

    fn announce(&mut self, n: News) {
        let tid = crate::km::announced();
        let behalf = self.behalf.filter(|_| tid == 0);
        behalf.into_iter().for_each(|p| self.hold(p));
        self.news.push_back((tid, behalf, n));
    }
    /// The next thing to tell from this thread, or else, if `others`, from one that cannot; and
    /// the process that it was done for, which is held until then.
    pub fn next_news(&mut self, tid: u32, others: bool) -> Option<(Option<ObjId>, News)> {
        let i = self.news.iter().position(|n| n.0 == tid || others && n.0 == 0)?;
        self.news.remove(i).map(|n| (n.1, n.2))
    }
    /// Notes that a process loses a handle to an object, if that is a driver's.
    fn loses(&mut self, pid: u32, id: ObjId) {
        if !matches!(self.slot(id).object, Object::Driver(_)) {
            return;
        }
        let Some(process) = self.processes.get(&pid).and_then(|p| p.id.get()).copied() else { return };
        let own = self.handles_to(pid, id);
        let all = self.slot(id).handles;
        self.hold(id);
        self.hold(process);
        self.announce(News::Closed(id, process, [own, all]));
    }
    /// Takes the locks that a process has through a file object with its last handle to that.
    fn leaves(&mut self, pid: u32, id: ObjId) {
        if let Object::File(f) = &self.slot(id).object
            && crate::nt::file::has_locks()
        {
            let f = f.clone();
            if self.handles_to(pid, id) == 0 {
                crate::nt::file::left(self, &f, pid);
            }
        }
    }
    fn handles_to(&mut self, pid: u32, id: ObjId) -> u32 {
        self.table(pid).iter().flatten().filter(|h| h.id == id).count() as u32
    }

    fn hold_handle(&mut self, id: ObjId) {
        self.hold(id);
        self.slot(id).count(1);
    }
    /// The last handle ends what goes on with a pipe or a console, though calls may still refer to it.
    fn drop_handle(&mut self, id: ObjId) {
        let s = self.slot(id);
        s.count(-1);
        if s.handles == 0 {
            match s.object.clone() {
                Object::Pipe(e) => crate::nt::pipe::closed(self, &e),
                Object::Console(e) => crate::nt::condrv::closed(self, &e),
                Object::Socket(s) => crate::nt::afd::closed(self, &s),
                Object::Input(e) => {
                    let done = crate::nt::input::closed(&e);
                    done.iter().for_each(|r| crate::nt::io::finish_in(self, r));
                }
                Object::Query(q) => crate::nt::devquery::closed(self, &q),
                Object::Software(m) => crate::nt::swdevice::closed(&m),
                Object::Filters(h) => crate::nt::wfp::closed(&h),
                Object::File(f) => crate::nt::file::closed(self, &f),
                Object::Key(_) | Object::TransactedKey(..) | Object::AppKey(..) => crate::nt::keywatch::closed(self, id),
                Object::Transaction(t) => crate::nt::keywatch::abandoned(&t),
                Object::Job(j) => crate::nt::job::closed(&j),
                Object::Held(_, h) => h.end(),
                _ => {}
            }
        }
        self.unref(id);
    }

    fn handles_of(&mut self, pid: u32) -> &mut Handles {
        self.handles.entry(pid).or_default()
    }
    fn table(&mut self, pid: u32) -> &mut Vec<Option<Handle>> {
        &mut self.handles_of(pid).all
    }
    /// A new handle of a process, to an object of the kernel's own: see `hand` for others. The
    /// table takes its own reference.
    pub fn give(&mut self, pid: u32, h: Handle) -> u64 {
        if let Object::Driver(kind) = self.slot(h.id).object {
            gap!("a new handle to a {kind} that its driver is not asked about");
        }
        self.enter(pid, h)
    }
    fn enter(&mut self, pid: u32, mut h: Handle) -> u64 {
        self.hold_handle(h.id);
        let kernel = h.flags & KERNEL != 0 && !crate::km::is_guest();
        h.flags &= INHERIT | PROTECT;
        h.access = security::spelled(self.slot(h.id).object.kind(), h.access);
        let pid = if kernel { SYSTEM } else { pid };
        let i = self.handles_of(pid).put(h);
        (i as u64 + 1) * 4 + if kernel { KERNEL_BASE } else { 0 }
    }
    pub fn handle(&mut self, pid: u32, h: u64) -> Result<Handle> {
        let (pid, h) = reach(pid, h)?;
        let i = (h / 4).wrapping_sub(1) as usize;
        self.table(pid).get(i).copied().flatten().ok_or_else(|| miss(pid, h))
    }
    /// The object of a handle that the caller uses, which must have the rights `need`. It lasts as
    /// long as the lock is held, unless it is held itself: another thread may close the handle.
    pub fn find(&mut self, h: u64, need: u32) -> Result<ObjId> {
        let h = self.handle(holder(), h)?;
        if need & !h.access != 0 {
            security::lacks(self.slot(h.id).object.kind(), h.access, need)?;
        }
        Ok(h.id)
    }
    pub fn handle_mut(&mut self, pid: u32, h: u64) -> Result<&mut Handle> {
        let (pid, h) = reach(pid, h)?;
        let i = (h / 4).wrapping_sub(1) as usize;
        self.table(pid).get_mut(i).and_then(Option::as_mut).ok_or_else(|| miss(pid, h))
    }
    pub fn take(&mut self, pid: u32, h: u64) -> Result<()> {
        let (pid, h) = reach(pid, h)?;
        let old = self.handle(pid, h)?;
        self.loses(pid, old.id);
        self.handles_of(pid).clear((h / 4) as usize - 1);
        self.leaves(pid, old.id);
        self.drop_handle(old.id);
        Ok(())
    }
    /// Closes the handles of a process that ends, up to the first to an object of a driver's, who
    /// has to be told. False if all are closed.
    pub fn close_next(&mut self, pid: u32) -> bool {
        for i in 0..self.table(pid).len() {
            let Some(h) = self.table(pid)[i] else { continue };
            let told = matches!(self.slot(h.id).object, Object::Driver(_));
            let _ = self.take(pid, (i as u64 + 1) * 4);
            if told {
                return true;
            }
        }
        false
    }
    pub fn close_all(&mut self, pid: u32) {
        for i in 0..self.table(pid).len() {
            if let Some(h) = self.table(pid)[i] {
                self.loses(pid, h.id);
                self.handles_of(pid).clear(i);
                self.leaves(pid, h.id);
                self.drop_handle(h.id);
            }
        }
        self.handles.remove(&pid);
    }
    /// Closes the handles of a new process that are not in the list it was given.
    pub fn keep_only(&mut self, pid: u32, keep: &[u64]) {
        for i in 0..self.table(pid).len() as u64 {
            if !keep.contains(&((i + 1) * 4)) {
                let _ = self.take(pid, (i + 1) * 4);
            }
        }
    }
    pub fn count(&mut self, pid: u32) -> u32 {
        self.table(pid).iter().flatten().count() as u32
    }

    /// Whether anybody has a handle to an object that `which` picks.
    pub fn any_open(&self, which: impl Fn(&Object) -> bool) -> bool {
        self.objects.iter().flatten().any(|s| s.handles > 0 && which(&s.object))
    }

    /// The values of a process's handles.
    pub fn values(&mut self, pid: u32) -> Vec<u32> {
        self.table(pid).iter().enumerate().filter(|h| h.1.is_some()).map(|h| 4 * (h.0 as u32 + 1)).collect()
    }

    /// What is not in the directory `dir` is looked for in `shadow`; new names go into `dir`.
    pub fn shade(&mut self, dir: &str, shadow: &str) {
        self.shadows.insert(dir.to_lowercase(), shadow.to_lowercase());
    }
    /// Where the shadow of its directory has an object that the directory lacks.
    fn shaded(&self, name: &str) -> Option<String> {
        let (dir, leaf) = name.rsplit_once('\\')?;
        let other = format!("{}\\{leaf}", self.shadows.get(dir)?.trim_end_matches('\\'));
        (!self.names.contains_key(name) && self.names.contains_key(&other)).then_some(other)
    }

    /// Follows symbolic links in a path, and directories to their shadows; the last component
    /// only if `last`.
    pub fn follow(&self, path: &str, last: bool) -> String {
        let mut path = path.to_string();
        'again: for _ in 0..16 {
            let low = path.to_lowercase();
            let ends = low.match_indices('\\').map(|(i, _)| i).skip(1);
            for end in ends.chain(last.then_some(low.len())) {
                if let Some((id, _)) = self.names.get(&low[..end])
                    && let Some(Slot { object: Object::Link { target }, .. }) =
                        &self.objects[id.0 as usize]
                    // Lower-casing may change lengths; then the name is no link anyway.
                    && let Some(rest) = path.get(end..)
                {
                    path = format!("{}{rest}", target.trim_end_matches('\\'));
                    continue 'again;
                }
                if !self.shadows.is_empty()
                    && let Some(there) = self.shaded(&low[..end])
                    && let Some(rest) = path.get(end..)
                {
                    path = format!("{there}{rest}");
                    continue 'again;
                }
            }
            break;
        }
        path
    }
    /// Why there is no object of this name: with its directory known, only the name is missing.
    fn missing(&self, path: &str) -> Status {
        let parent = path.rsplit_once('\\').map_or("", |p| p.0);
        let known = parent.is_empty() || self.lookup(parent).is_some();
        if known { OBJECT_NAME_NOT_FOUND } else { OBJECT_PATH_NOT_FOUND }
    }
    pub fn lookup(&self, path: &str) -> Option<ObjId> {
        self.names.get(&path.to_lowercase()).map(|n| n.0)
    }
    /// The ports of a process.
    pub fn ports(&self, pid: u32) -> Vec<Arc<crate::nt::alpc::Port>> {
        let port = |s: &Option<Slot>| match s.as_ref().map(|s| &s.object) {
            Some(Object::Port(p)) if p.pid == pid => Some(p.clone()),
            _ => None,
        };
        self.objects.iter().filter_map(port).collect()
    }
    /// Names and types of the objects directly in a directory.
    pub fn list(&mut self, dir: &str) -> Vec<(String, &'static str)> {
        let p = format!("{}\\", dir.to_lowercase().trim_end_matches('\\'));
        let found: Vec<(ObjId, String)> = self
            .names
            .range(p.clone()..)
            .take_while(|(k, _)| k.starts_with(&p))
            .filter(|(k, _)| k.len() > p.len() && !k[p.len()..].contains('\\'))
            .map(|(_, v)| v.clone())
            .collect();
        let last = |n: &str| n.rsplit('\\').next().unwrap_or_default().to_string();
        found.into_iter().map(|(id, n)| (last(&n), self.slot(id).object.kind())).collect()
    }

    fn signaled(&mut self, id: ObjId, tid: u32) -> bool {
        match &self.slot(id).object {
            Object::Event { signaled, .. } | Object::Timer { signaled, .. } => *signaled,
            Object::Mutant { owner, count, .. } => *count == 0 || *owner == tid,
            Object::Semaphore { count, .. } => *count > 0,
            Object::Thread(t) => t.exit.load(Acquire) != LAST,
            Object::Process(p) => p.exit.load(Acquire) != LAST,
            Object::Completion(c) => !c.state.lock().queue.is_empty(),
            Object::Port(p) => p.ready(),
            Object::File(_)
            | Object::Pipe(_)
            | Object::Socket(_)
            | Object::Input(_)
            | Object::Query(_)
            | Object::Software(_)
            | Object::Filters(_) => {
                self.slot(id).object.io().is_some_and(|io| io.signaled.load(Acquire))
            }
            Object::Console(e) => e.signaled(),
            Object::Job(j) => j.signaled(),
            _ => false,
        }
    }
    /// What a wait for an object is really for: with a console, the event of its host.
    fn awaited(&mut self, id: ObjId) -> ObjId {
        match &self.slot(id).object {
            Object::Console(e) => e.event().unwrap_or(id),
            _ => id,
        }
    }
    /// What a satisfied wait does to the object; true if it was an abandoned mutant.
    fn acquire(&mut self, id: ObjId, tid: u32) -> bool {
        match &mut self.slot(id).object {
            Object::Event { manual: false, signaled } | Object::Timer { manual: false, signaled, .. } => {
                *signaled = false
            }
            Object::Mutant { owner, count, abandoned } => {
                *owner = tid;
                *count += 1;
                return std::mem::take(abandoned);
            }
            Object::Semaphore { count, .. } => *count -= 1,
            _ => {}
        }
        false
    }

    /// To be called after an object may have become signaled.
    pub fn changed(&mut self, id: ObjId) {
        let packets: Vec<ObjId> = self
            .slot(id)
            .waiters
            .iter()
            .filter_map(|w| if let Waiter::Packet(p) = w { Some(*p) } else { None })
            .collect();
        for p in packets {
            if !self.signaled(id, 0) {
                break;
            }
            if let Object::Packet(packet) = &mut self.slot(p).object
                && let Some((port, target, entry)) = packet.armed.take()
            {
                self.acquire(id, 0);
                self.disarm(p, ObjId(u32::MAX), target);
                self.queue(port, entry, Some(p));
                self.unref(port);
            }
        }
        for w in &self.slot(id).waiters {
            if let Waiter::Thread(t) = w {
                t.bell.ring();
            }
        }
    }

    /// Lets those go on that wait for an event now: all, or one if it is not for all.
    pub fn pulse(&mut self, id: ObjId) -> Result<bool> {
        let Object::Event { signaled, manual } = &mut self.slot(id).object else { return Err(OBJECT_TYPE_MISMATCH) };
        let (was, all) = (std::mem::replace(signaled, true), *manual);
        // This serves thread pools, and wakes the threads, which then look at their mark.
        let threads = self.slot(id).waiters.iter().filter_map(|w| match w {
            Waiter::Thread(t) => Some(t.clone()),
            Waiter::Packet(_) => None,
        });
        let threads: Vec<_> = threads.collect();
        self.changed(id);
        if self.signaled(id, 0) {
            for t in &threads[..if all { threads.len() } else { threads.len().min(1) }] {
                t.pulsed.store(id.0 + 1, Release);
                t.bell.ring();
            }
        }
        if let Object::Event { signaled, .. } = &mut self.slot(id).object {
            *signaled = false;
        }
        Ok(was)
    }

    fn disarm(&mut self, packet: ObjId, port: ObjId, target: ObjId) {
        self.slot(target).waiters.retain(|w| !matches!(w, Waiter::Packet(p) if *p == packet));
        self.unref(target);
        if port.0 != u32::MAX {
            self.unref(port);
        }
    }

    /// Queues an entry on a port and sees to it that a worker comes for it.
    pub fn post(&mut self, port: ObjId, entry: Entry) {
        self.queue(port, entry, None);
    }
    fn queue(&mut self, port: ObjId, entry: Entry, packet: Option<ObjId>) {
        let Object::Completion(c) = self.slot(port).object.clone() else { return };
        if let Some(Object::Packet(p)) = packet.map(|p| &mut self.slot(p).object) {
            p.last = Some(c.clone());
        }
        {
            let mut s = c.state.lock();
            s.queue.push_back((entry, packet));
            // The thread that came last has the warmest caches.
            let n = s.queue.len();
            if let Some(i) = s.threads.len().checked_sub(n) {
                s.threads[i].bell.ring();
            }
        }
        self.changed(port);
        crate::nt::pool::staff(&c);
    }

    /// Arms a packet; true if the target was signaled already and the entry was posted.
    pub fn arm(&mut self, packet: ObjId, port: ObjId, target: ObjId, entry: Entry) -> Result<bool> {
        let target = self.awaited(target);
        let Object::Packet(p) = &mut self.slot(packet).object else {
            return Err(OBJECT_TYPE_MISMATCH);
        };
        if p.armed.is_some() || p.queued(packet) {
            return Err(INVALID_PARAMETER_1);
        }
        p.armed = Some((port, target, entry));
        self.hold(port);
        self.hold(target);
        self.slot(target).waiters.push(Waiter::Packet(packet));
        let now = self.signaled(target, 0);
        if now {
            self.changed(target);
        }
        Ok(now)
    }
    /// Makes a packet free again. One that has fired and whose entry nobody has taken from the
    /// port yet is so only if the entry may be removed.
    pub fn cancel(&mut self, packet: ObjId, remove: bool) -> Result<Status> {
        let Object::Packet(p) = &mut self.slot(packet).object else { return Err(OBJECT_TYPE_MISMATCH) };
        if let Some((port, target, _)) = p.armed.take() {
            self.disarm(packet, port, target);
            return Ok(SUCCESS);
        }
        match p.queued(packet) {
            true if remove => p.take_back(packet),
            true => return Ok(PENDING),
            false => return Err(CANCELLED),
        }
        Ok(SUCCESS)
    }

    /// Whether a timer is set and has not fired yet.
    pub fn timer_runs(&mut self, id: ObjId) -> bool {
        matches!(self.slot(id).object, Object::Timer { due: Some(_), .. })
    }
    pub fn set_timer(&mut self, id: ObjId, when: Option<u64>, every: u32) -> bool {
        let Object::Timer { signaled, due, period, .. } = &mut self.slot(id).object else {
            return false;
        };
        let was = std::mem::replace(signaled, false);
        let old = std::mem::replace(due, when);
        *period = every;
        old.map(|w| self.timers.remove(&(w, id)));
        if let Some(w) = when {
            self.timers.insert((w, id));
            kernel().ticker.expect(&kernel().next_timer, w);
        }
        was
    }
    /// Fires the timers that are due.
    pub fn run_timers(&mut self) {
        let now = uptime();
        kernel().next_timer.store(u64::MAX, Release);
        let due: Vec<_> = self.deadlines.extract_if(.., |d| d.0 <= now).collect();
        for (d, _) in &self.deadlines {
            kernel().next_timer.fetch_min(*d, AcqRel);
        }
        for (_, r) in due {
            crate::nt::io::expire(self, &r, IO_TIMEOUT);
        }
        while let Some(&(when, id)) = self.timers.first()
            && when <= now
        {
            self.timers.pop_first();
            let Object::Timer { signaled, due, period, .. } = &mut self.slot(id).object else { continue };
            *signaled = true;
            *due = (*period != 0).then(|| now + u64::from(*period) * 10_000);
            if let Some(d) = *due {
                self.timers.insert((d, id));
            }
            crate::km::work::fired(id);
            self.changed(id);
        }
        if let Some((d, _)) = self.timers.first() {
            kernel().next_timer.fetch_min(*d, AcqRel);
        }
    }

    /// Mutants of a thread that has ended can be taken by others, who are told.
    pub fn abandon(&mut self, tid: u32) {
        for i in 0..self.objects.len() {
            if let Some(Slot { object: Object::Mutant { owner, count, abandoned }, .. }) =
                &mut self.objects[i]
                && *owner == tid
                && *count > 0
            {
                (*owner, *count, *abandoned) = (0, 0, true);
                self.changed(ObjId(i as u32));
            }
        }
    }
}

/// Makes an object and a handle to it. A name that is taken opens the existing object, as
/// OBJ_OPENIF does; the flag says so.
pub fn create(object: Object, name: Option<String>, access: u32) -> (u64, bool) {
    create_as(object, name, access, 0).expect("no type to clash with")
}

pub fn create_as(object: Object, name: Option<String>, access: u32, flags: u32) -> Result<(u64, bool)> {
    create_with(object, name, access, flags, None)
}

/// The same with the descriptor that the maker gives.
pub fn create_with(
    object: Object,
    name: Option<String>,
    access: u32,
    flags: u32,
    given: Option<Descriptor>,
) -> Result<(u64, bool)> {
    let mut t = tables();
    let pid = holder();
    let new = flags & NEW != 0;
    let flags = flags & !NEW;
    let name = name.map(|n| t.follow(&n, false));
    if let Some(id) = name.as_ref().and_then(|n| t.lookup(n)) {
        security::pass(&mut t, name.as_deref().unwrap_or_default(), "", None)?;
        if t.object(id).kind() != object.kind() {
            return Err(OBJECT_TYPE_MISMATCH);
        }
        if new {
            return Err(OBJECT_NAME_COLLISION);
        }
        let access = security::admit(&mut t, id, access)?;
        return Ok((t.give(pid, Handle { id, access, flags }), true));
    }
    if let Some(n) = &name {
        security::pass(&mut t, n, "", Some(object.kind()))?;
    }
    let descriptor = security::of_object(&mut t, object.kind(), name.as_deref(), given);
    let id = t.add(object, name.as_deref());
    *t.security(id) = descriptor;
    let h = t.give(pid, Handle { id, access, flags });
    // OBJ_PERMANENT keeps the first reference.
    if flags & 0x10 == 0 {
        t.unref(id);
    }
    Ok((h, false))
}

pub fn open(name: &str, access: u32, flags: u32, kind: Option<&str>) -> Result<u64> {
    open_from("", name, access, flags, kind)
}
/// The same with a name that starts with that of the directory `base`, which the caller has open.
pub fn open_from(base: &str, name: &str, access: u32, flags: u32, kind: Option<&str>) -> Result<u64> {
    let mut t = tables();
    let path = t.follow(name, kind != Some("SymbolicLink"));
    security::pass(&mut t, &path, base, None)?;
    let id = t.lookup(&path).ok_or_else(|| t.missing(&path))?;
    if kind.is_some_and(|k| k != t.object(id).kind()) {
        return Err(OBJECT_TYPE_MISMATCH);
    }
    let access = security::admit(&mut t, id, access)?;
    hand(t, holder(), Handle { id, access, flags }, Why::Open)
}

/// Why a process gets a handle, as OB_OPEN_REASON numbers it.
#[derive(Clone, Copy, PartialEq)]
pub enum Why {
    Create,
    Open,
    Duplicate,
    Inherit,
}

/// A new handle of a process to an object that may be a driver's, who can refuse it. That one
/// runs without the lock.
pub fn hand(mut t: Locked, pid: u32, h: Handle, why: Why) -> Result<u64> {
    let made = t.enter(pid, h);
    let (pid, at) = owner(pid, made);
    ask(t, pid, at, why)?;
    Ok(made)
}
/// Asks the driver whose object it is about a handle that is in the table already, so that others
/// count it. What is refused is gone as if it had never been there.
fn ask(mut t: Locked, pid: u32, at: u64, why: Why) -> Result<()> {
    let h = t.handle(pid, at)?;
    let Object::Driver(kind) = *t.object(h.id) else { return Ok(()) };
    let Some(process) = t.processes.get(&pid).and_then(|p| p.id.get()).copied() else { return Ok(()) };
    let own = t.handles_to(pid, h.id);
    t.hold(h.id);
    t.hold(process);
    let (body, of) = (t.body(h.id), t.body(process));
    drop(t);
    let r = crate::km::opens(kind, body, of, h.access, own, why);
    let mut t = tables();
    // Somebody who guessed it may have closed it.
    if t.handle(pid, at).is_ok_and(|now| now.id == h.id) {
        match r {
            Ok(access) => t.handle_mut(pid, at)?.access = access,
            Err(_) => {
                t.handles_of(pid).clear((at / 4) as usize - 1);
                t.drop_handle(h.id);
            }
        }
    }
    t.unref(h.id);
    t.unref(process);
    r.map(drop)
}
/// Gives a new process the inheritable handles of its parent, with the same values, but for those
/// that a driver refuses.
pub fn inherit(from: u32, to: u32) {
    let keep = |h: &Option<Handle>| h.filter(|h| h.flags & INHERIT != 0);
    let mut t = tables();
    let new: Vec<_> = t.table(from).iter().map(keep).collect();
    new.iter().flatten().for_each(|h| t.hold_handle(h.id));
    let mut driven = |h: &Option<Handle>| h.is_some_and(|h| matches!(t.object(h.id), Object::Driver(_)));
    let asked: Vec<_> = (1..).zip(&new).filter(|(_, h)| driven(h)).map(|(i, _)| i * 4).collect();
    t.handles.insert(to, Handles { all: new, free: 0 });
    drop(t);
    for at in asked {
        let _ = ask(tables(), to, at, Why::Inherit);
    }
}

/// The status for a name that no device answers to.
pub fn missing(name: &str) -> Status {
    let t = tables();
    t.missing(&t.follow(name, false))
}

pub fn exists(name: &str) -> bool {
    let t = tables();
    t.lookup(&t.follow(name, false)).is_some()
}

/// What a handle stands for, to compare it with others. Nothing keeps the object: once the handle
/// is closed, the id may be that of another one.
pub fn id(handle: u64) -> Result<ObjId> {
    Ok(tables().handle(holder(), handle)?.id)
}

pub fn get(handle: u64) -> Result<Object> {
    get_for(handle, 0)
}
/// The object of a handle with the rights `need`.
pub fn get_for(handle: u64, need: u32) -> Result<Object> {
    let mut t = tables();
    let id = t.find(handle, need)?;
    Ok(t.object(id).clone())
}

/// A handle to a process, unless it has ended: then its object may be gone, and the id that of
/// another one. The caller must be one who may have it.
pub fn process_handle(p: &Process, access: u32, flags: u32) -> Result<u64> {
    let mut t = tables();
    let id = *t.processes.get(&p.pid).and_then(|p| p.id.get()).ok_or(PROCESS_IS_TERMINATING)?;
    let access = security::admit(&mut t, id, access)?;
    Ok(t.give(holder(), Handle { id, access, flags }))
}
/// A handle to an object that the caller holds, instead of that.
pub fn give_held(id: ObjId, access: u32, flags: u32) -> u64 {
    let mut t = tables();
    let h = t.give(holder(), Handle { id, access, flags });
    t.unref(id);
    h
}
/// The same as `process_handle` for a thread.
pub fn thread_handle(t: &Thread, access: u32, flags: u32) -> Result<u64> {
    let mut g = tables();
    let id = *g.threads.get(&t.tid).and_then(|t| t.id.get()).ok_or(THREAD_IS_TERMINATING)?;
    let access = security::admit(&mut g, id, access)?;
    Ok(g.give(holder(), Handle { id, access, flags }))
}

pub fn file(handle: u64) -> Result<Arc<File>> {
    match get(handle)? {
        Object::File(f) => Ok(f),
        _ => Err(OBJECT_TYPE_MISMATCH),
    }
}

/// Changes an object in place, by a handle with the rights `need`, and wakes who waits for it.
pub fn update<T>(handle: u64, need: u32, f: impl FnOnce(&mut Object) -> T) -> Result<T> {
    let mut t = tables();
    let id = t.find(handle, need)?;
    let r = f(t.object(id));
    t.changed(id);
    Ok(r)
}

/// Waits for any or all of the handles; the index of the one that ended the wait. An
/// alertable wait also ends when a user APC is queued.
pub fn wait(handles: &[u64], all: bool, until: Option<Instant>, alertable: bool) -> Result<Status> {
    let mut t = tables();
    let mut awaited = |h: &u64| t.find(*h, rights::SYNCHRONIZE).map(|id| t.awaited(id));
    let ids = handles.iter().map(&mut awaited).collect::<Result<Vec<_>>>()?;
    wait_for(t, &ids, until, How { all, alertable, must: false })
}

/// The manner of a wait.
pub struct How {
    pub all: bool,
    pub alertable: bool,
    /// Goes on even if the thread is to end.
    pub must: bool,
}

/// Waits for objects that were looked up under the lock `t`.
pub fn wait_for(mut t: Locked, ids: &[ObjId], until: Option<Instant>, how: How) -> Result<Status> {
    let How { all, alertable, must } = how;
    let thread = crate::kernel::thread();
    let mut queued = false;
    thread.pulsed.store(0, Relaxed);
    let result = loop {
        let count = thread.bell.count();
        let pulse = thread.pulsed.swap(0, Relaxed);
        let ready: Vec<bool> = ids.iter().map(|i| t.signaled(*i, thread.tid) || pulse == i.0 + 1).collect();
        if all && !ids.is_empty() && ready.iter().all(|r| *r) {
            let abandoned = ids.iter().fold(false, |a, i| t.acquire(*i, thread.tid) | a);
            break Ok(if abandoned { ABANDONED_WAIT_0 } else { WAIT_0 });
        }
        if !all && let Some(n) = ready.iter().position(|r| *r) {
            let abandoned = t.acquire(ids[n], thread.tid);
            break Ok(n as u32 + if abandoned { ABANDONED_WAIT_0 } else { WAIT_0 });
        }
        if !queued {
            // From here on the objects stay when the lock is let go.
            queued = true;
            for i in ids {
                t.hold(*i);
                t.slot(*i).waiters.push(Waiter::Thread(thread.clone()));
            }
        }
        if thread.called.load(Acquire) != 0 && crate::km::open_to_calls() {
            drop(t);
            crate::km::run_calls();
            t = tables();
            continue;
        }
        if alertable && thread.alerted_by_apc() {
            break Ok(USER_APC);
        }
        if thread.dying() && !must {
            break Err(THREAD_IS_TERMINATING);
        }
        drop(t);
        let slept = thread.sleep(count, until);
        t = tables();
        if !slept {
            // What ends the wait may have come at the last moment.
            let signaled = |i: &ObjId| t.signaled(*i, thread.tid);
            let ends = if all { ids.iter().all(signaled) } else { ids.iter().any(signaled) };
            if until.is_none_or(|u| u > Instant::now()) || ids.is_empty() || !ends {
                break Ok(TIMEOUT);
            }
        }
    };
    if queued {
        for i in ids {
            let w = &mut t.slot(*i).waiters;
            if let Some(n) = w.iter().position(|w| matches!(w, Waiter::Thread(x) if x.tid == thread.tid)) {
                w.remove(n);
            }
            t.unref(*i);
        }
    }
    result
}


pub fn close(handle: u64) -> Result<()> {
    close_of(holder(), handle)
}
/// Closes a handle of a process, if nothing protects it.
pub fn close_of(pid: u32, handle: u64) -> Result<()> {
    let mut t = tables();
    let h = t.handle(pid, handle)?;
    if h.flags & PROTECT != 0 {
        return Err(HANDLE_NOT_CLOSABLE);
    }
    if let Object::Driver(kind) = *t.object(h.id) {
        let process = t.processes.get(&owner(pid, handle).0).and_then(|p| p.id.get()).copied();
        let (body, process) = (t.body(h.id), process.map_or(0, |p| t.body(p)));
        drop(t);
        if !crate::km::may_close(kind, body, process, handle) {
            return Err(HANDLE_NOT_CLOSABLE);
        }
        t = tables();
    }
    t.take(pid, handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn says_whether_the_name_or_its_directory_is_missing() {
        let mut t = Tables::default();
        for d in [r"\??", r"\Device"] {
            t.add(Object::Directory { path: d.into() }, Some(d));
        }
        assert_eq!(t.missing(r"\Device\Missing"), OBJECT_NAME_NOT_FOUND);
        assert_eq!(t.missing(r"\??\D:"), OBJECT_NAME_NOT_FOUND);
        assert_eq!(t.missing(r"\??\D:\file"), OBJECT_PATH_NOT_FOUND);
    }
    #[test]
    fn looks_behind_a_directory() {
        let mut t = Tables::default();
        for d in [r"\RPC", r"\Box", r"\Box\RPC"] {
            t.add(Object::Directory { path: d.into() }, Some(d));
        }
        let old = t.add(Object::Event { manual: true, signaled: false }, Some(r"\RPC\Mapper"));
        assert_eq!(t.follow(r"\Box\RPC\mapper", true), r"\Box\RPC\mapper");
        t.shade(r"\Box\RPC", r"\RPC");
        assert_eq!(t.lookup(&t.follow(r"\Box\RPC\mapper", true)), Some(old));
        // What is made goes into the directory itself and comes first.
        assert_eq!(t.follow(r"\Box\RPC\mapper", false), r"\Box\RPC\mapper");
        let new = t.add(Object::Event { manual: true, signaled: false }, Some(r"\Box\RPC\Mapper"));
        assert_eq!(t.lookup(&t.follow(r"\Box\RPC\mapper", true)), Some(new));
        assert_eq!(t.follow(r"\Box\RPC\Other", true), r"\Box\RPC\Other");
    }
    #[test]
    fn a_packet_is_free_again_when_its_entry_is_taken() {
        let mut t = Tables::default();
        let port = t.add(Object::Completion(Arc::default()), None);
        let event = t.add(Object::Event { manual: true, signaled: false }, None);
        let packet = t.add(Object::Packet(Packet::default()), None);
        let queue = |t: &mut Tables| match t.object(port) {
            Object::Completion(c) => c.clone(),
            _ => unreachable!(),
        };
        assert_eq!(t.cancel(packet, false), Err(CANCELLED));
        assert_eq!(t.arm(packet, port, event, [1; 4]), Ok(false));
        assert_eq!(t.arm(packet, port, event, [1; 4]), Err(INVALID_PARAMETER_1));
        assert_eq!(t.cancel(packet, false), Ok(SUCCESS));
        if let Object::Event { signaled, .. } = t.object(event) {
            *signaled = true;
        }
        assert_eq!(t.arm(packet, port, event, [2; 4]), Ok(true));
        assert_eq!(t.arm(packet, port, event, [2; 4]), Err(INVALID_PARAMETER_1));
        assert_eq!(t.cancel(packet, false), Ok(PENDING));
        assert_eq!(queue(&mut t).state.lock().queue.len(), 1);
        assert_eq!(t.cancel(packet, true), Ok(SUCCESS));
        assert_eq!(queue(&mut t).state.lock().queue.len(), 0);
        assert_eq!(t.arm(packet, port, event, [3; 4]), Ok(true));
        queue(&mut t).state.lock().queue.clear();
        assert_eq!(t.cancel(packet, true), Err(CANCELLED));
    }

    #[test]
    fn a_handle_gets_the_first_free_place() {
        let h = Handle { id: ObjId(0), access: 0, flags: 0 };
        let mut t = Handles::default();
        assert_eq!([t.put(h), t.put(h), t.put(h), t.put(h)], [0, 1, 2, 3]);
        t.clear(2);
        t.clear(0);
        assert_eq!([t.put(h), t.put(h), t.put(h)], [0, 2, 4]);
        t.clear(4);
        assert_eq!(t.put(h), 4);
    }
}

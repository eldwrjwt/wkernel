//! Input and output that may end after the call that asked for it.
//!
//! A device first tries to serve a call at once. If it cannot, it gets a `Request` to keep in
//! a queue of its own, and settles it when the time comes, in whatever process that is: the
//! data then goes straight into the memory of the process that asked. How the end is made
//! known (event, file object, APC, completion port) is the same for all devices and is done
//! here.
//!
//! Lock order: the object tables, then a device's lock, then the list of a process's requests.
use super::{Cx, Handler, memory::Landing, put_status, usage::Transfer};
use crate::{
    guard::guarded,
    kernel::{Process, SIG_POKE, Thread, kernel, me, thread, uptime},
    lock::Mutex,
    ob::{ObjId, Object, Tables, tables},
    status::*,
    vm,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::*, fence},
    },
    time::Instant,
};

const SKIP_PORT_ON_SUCCESS: u32 = 1;
const SKIP_FILE_EVENT: u32 = 2;

pub fn is_error(s: Status) -> bool {
    s >> 30 == 3
}

/// The part of a file object that input and output have to do with.
pub struct Io {
    pub sync: bool,
    /// A user APC ends a synchronous call.
    alertable: bool,
    pub signaled: AtomicBool,
    /// FILE_SKIP_COMPLETION_PORT_ON_SUCCESS and its relatives.
    pub modes: AtomicU32,
    /// The completion port, which it has a reference to, and the key.
    pub port: Mutex<Option<(ObjId, u64)>>,
}
impl Io {
    /// From the options of NtCreateFile.
    pub fn new(options: u32) -> Io {
        Io {
            sync: options & 0x30 != 0,
            alertable: options & 0x10 != 0,
            signaled: AtomicBool::new(true),
            modes: AtomicU32::new(0),
            port: Mutex::new(None),
        }
    }
}
impl Default for Io {
    fn default() -> Io {
        Io::new(0x20)
    }
}

/// The I/O status block of a call that may end after it has returned. That from wow64.dll is on a
/// stack which is then used for other things, and has the address of the program's, for 32 bits.
#[derive(Clone, Copy)]
pub struct Block {
    pub at: u64,
    /// The size of each part.
    size: usize,
}
impl Block {
    pub fn new(iosb: u64) -> Block {
        if iosb != 0 && super::narrow::here() && !crate::km::is_caller() {
            let at = unsafe { vm::read::<u64>(iosb) };
            if (1..super::narrow::END).contains(&at) {
                return Block { at, size: 4 };
            }
        }
        Block { at: iosb, size: 8 }
    }
    /// The same for a call for which wow64.dll passes on the address of the program's block.
    pub fn passed_on(iosb: u64) -> Block {
        Block { at: iosb, size: if super::narrow::here() && !crate::km::is_caller() { 4 } else { 8 } }
    }
    /// For a process that is the calling one.
    pub fn put(&self, status: Status, info: u64) {
        if self.size == 8 {
            return put_status(self.at, status, info);
        }
        unsafe { vm::write(self.at + 4, info as u32) };
        fence(Release);
        unsafe { vm::write(self.at, status) };
    }
    /// Where a result is, and where its parts go, in the order of `put_status`. The host takes hold
    /// of the pages of each piece anew, which is a barrier.
    pub fn parts(&self, result: &[u64; 2]) -> [[libc::iovec; 2]; 2] {
        let (from, n) = (result.as_ptr() as u64, if self.at == 0 { 0 } else { self.size });
        [[part(from + 8, n), part(from, n)], [part(self.at + n as u64, n), part(self.at, n)]]
    }
}

/// Whom to tell about the end of a call.
#[derive(Clone, Copy)]
struct Target {
    file: ObjId,
    event: Option<ObjId>,
    routine: u64,
    context: u64,
    iosb: u64,
    /// The same if the call ends later.
    later: Block,
    /// A driver has asked: the routine is called in the kernel.
    driver: bool,
    kind: Transfer,
}

impl Target {
    /// `inline`: the result is also what the system call returns.
    fn signal(&self, t: &mut Tables, thread: &Thread, status: Status, info: u64, inline: bool) {
        if let Some(e) = self.event {
            set(t, e);
        }
        let file = t.object(self.file).clone();
        let Some(io) = file.io() else { return };
        let modes = io.modes.load(Relaxed);
        if io.sync || (self.event.is_none() && modes & SKIP_FILE_EVENT == 0) {
            io.signaled.store(true, Release);
            t.changed(self.file);
        }
        if self.routine != 0 && self.driver {
            crate::km::call_later(thread, self.routine, [self.context, self.iosb, 0]);
        } else if self.routine != 0 {
            thread.apcs.lock().push_back([self.routine, self.context, self.later.at, 0].into());
            thread.bell.ring();
        } else if self.context != 0 && !(inline && modes & SKIP_PORT_ON_SUCCESS != 0) {
            let port = *io.port.lock();
            if let Some((port, key)) = port {
                t.post(port, [key, self.context, status.into(), info]);
            }
        }
    }
    fn release(&self, t: &mut Tables) {
        if let Some(e) = self.event {
            t.unref(e);
        }
        t.unref(self.file);
    }
}

pub fn set(t: &mut Tables, event: ObjId) {
    if let Object::Event { signaled, .. } = t.object(event) {
        *signaled = true;
    }
    t.changed(event);
}

/// Something that keeps requests.
pub trait Device: Send + Sync {
    /// Settles a request early if it is still in the queue. Returns it, and others that could
    /// end because of that, to be given to `finish`.
    fn withdraw(&self, r: &Arc<Request>, status: Status) -> Vec<Arc<Request>>;
}

/// A call that has not ended. It has references to the file and the event.
pub struct Request {
    to: Target,
    /// The memory it is about, in the process that made it.
    pub buf: u64,
    pub len: usize,
    thread: Arc<Thread>,
    process: Arc<Process>,
    /// The thread sleeps until the end and does the rest itself.
    pub waits: bool,
    /// Bound to a port, it outlives its thread.
    bound: bool,
    device: Arc<dyn Device>,
    status: AtomicU32,
    info: AtomicU64,
    /// Data the waiting thread has yet to copy to its buffer.
    parcel: Mutex<Vec<u8>>,
}

/// Up to this size a second copy is cheaper than a call into another address space, which
/// takes the host some 20 us.
const PARCEL: usize = 16 << 10;

fn part(p: u64, n: usize) -> libc::iovec {
    libc::iovec { iov_base: p as *mut _, iov_len: n }
}

impl Request {
    fn key(&self) -> usize {
        self as *const Self as usize
    }
    fn host(&self) -> i32 {
        self.process.host.load(Acquire) as i32
    }

    /// Fixes the result and copies `data` to the caller's buffer. To be called under the
    /// device's lock, once; `finish` must follow without it. False if the memory is not there.
    pub fn settle(&self, status: Status, info: u64, data: &[u8]) -> bool {
        let block = if self.waits { Block { at: 0, size: 8 } } else { self.to.later };
        note!("settle {:x} at {:x}: {status:#x} {info:#x}", self.key(), block.at);
        let mut result = [u64::from(status), info];
        let mut ok = true;
        // Who cancels or closes may have freed the memory already; then the host checks it.
        if self.process.is_me() && !is_error(status) {
            let all = guarded(|| {
                unsafe { vm::store(self.buf, data) };
                block.put(status, info);
            });
            if let Err(s) = all {
                ok = false;
                result = [s.into(), 0];
            }
        } else if self.waits && data.len() <= PARCEL {
            *self.parcel.lock() = data.to_vec();
        } else {
            let copy = |result: &[u64; 2], data: &[u8]| {
                let [[a, b], [c, d]] = block.parts(result);
                let n = data.len() + a.iov_len + b.iov_len;
                let (from, to) = (part(data.as_ptr() as u64, data.len()), part(self.buf, data.len()));
                n == 0 || self.process.write(&[from, a, b], &[to, c, d]) == n
            };
            if !copy(&result, data) && !data.is_empty() {
                ok = false;
                result = [ACCESS_VIOLATION.into(), 0];
                copy(&result, &[]);
            }
        }
        self.info.store(result[1], Relaxed);
        self.status.store(result[0] as u32, Release);
        ok
    }

    /// Copies `n` bytes from `at` in the caller's buffer.
    pub fn pull(&self, at: usize, to: u64, n: usize) -> bool {
        let from = self.buf + at as u64;
        if self.process.is_me() {
            return guarded(|| unsafe { vm::copy(to, from, n) }).is_ok();
        }
        let mut own = Landing::new(to, n);
        let (l, r) = (part(own.at(), n), part(from, n));
        let ok = n == 0 || unsafe { libc::process_vm_readv(self.host(), &l, 1, &r, 1, 0) } == n as isize;
        if ok {
            own.land(n);
        }
        ok
    }

    /// Where the program finds how it has ended.
    pub fn block(&self) -> u64 {
        self.to.later.at
    }
    pub fn pid(&self) -> u32 {
        self.process.pid
    }
    /// Whether the memory it is about is the current one.
    pub fn mine(&self) -> bool {
        self.process.is_me()
    }
    /// Copies data to several places in the memory of another process that made the call.
    pub fn scatter(&self, to: &[(u64, usize)], data: &[u8]) -> bool {
        let l = part(data.as_ptr() as u64, data.len());
        let r: Vec<_> = to.iter().map(|b| part(b.0, b.1)).collect();
        data.is_empty() || self.process.write(&[l], &r) == data.len()
    }

    fn result(&self) -> Option<Result<(Status, u64)>> {
        match self.status.load(Acquire) {
            PENDING => None,
            s if is_error(s) => Some(Err(s)),
            s => Some(Ok((s, self.info.load(Relaxed)))),
        }
    }

    /// Sleeps until the request has ended or the thread has a reason to give it up.
    fn wait(self: &Arc<Self>, alertable: bool, until: Option<Instant>) -> Result<(Status, u64)> {
        let t = thread();
        loop {
            let count = t.bell.count();
            if let Some(r) = self.result() {
                let p = self.parcel.lock();
                unsafe { vm::store(self.buf, &p) };
                return r;
            }
            let stop = match () {
                _ if t.dying() => THREAD_IS_TERMINATING,
                _ if alertable && t.has_apc() => USER_APC,
                _ if until.is_some_and(|u| u <= Instant::now()) => IO_TIMEOUT,
                _ => {
                    t.sleep(count, until);
                    continue;
                }
            };
            // If it is not in the queue any more, it has just been settled.
            finish(self.device.withdraw(self, stop));
        }
    }
}

/// Makes the end of settled requests known. No device lock may be held.
pub fn finish(done: Vec<Arc<Request>>) {
    let mut t = None;
    for r in &done {
        if r.waits {
            r.thread.bell.ring();
        } else {
            finish_in(t.get_or_insert_with(tables), r);
        }
    }
}
pub fn finish_in(t: &mut Tables, r: &Arc<Request>) {
    if r.waits {
        return r.thread.bell.ring();
    }
    note!("finish {:x}", r.key());
    r.process.io.lock().remove(&r.key());
    r.process.transfers.count(r.to.kind, r.info.load(Relaxed));
    r.to.signal(t, &r.thread, r.status.load(Acquire), r.info.load(Relaxed), false);
    r.to.release(t);
}

/// An input or output call, before it is known whether it ends at once.
pub struct Call {
    pub object: Object,
    pub access: u32,
    handle: u64,
    to: Target,
    /// It has references, as a request does.
    held: bool,
}

/// Starts a call whose first arguments are those of NtReadFile: file, event, APC routine, APC
/// context, I/O status block.
pub fn begin(cx: &Cx) -> Result<Call> {
    begin_with(cx.a(0), [cx.a(1), cx.a(2), cx.a(3), cx.a(4)])
}
pub fn begin_with(handle: u64, [event, routine, context, iosb]: [u64; 4]) -> Result<Call> {
    let pid = crate::ob::holder();
    let mut t = tables();
    let h = t.handle(pid, handle)?;
    let object = t.object(h.id).clone();
    let io = object.io().ok_or(OBJECT_TYPE_MISMATCH)?;
    let event = if event == 0 { None } else { Some(t.handle(pid, event)?.id) };
    if event.is_some_and(|e| t.object(e).kind() != "Event") {
        return Err(OBJECT_TYPE_MISMATCH);
    }
    if routine != 0 && io.port.lock().is_some() {
        return Err(INVALID_PARAMETER);
    }
    let held = !io.sync || event.is_some() || routine != 0;
    if held {
        t.hold(h.id);
    }
    if !io.sync {
        io.signaled.store(false, Release);
    }
    if let Some(e) = event {
        t.hold(e);
        if let Object::Event { signaled, .. } = t.object(e) {
            *signaled = false;
        }
    }
    let to = Target { file: h.id, event, routine, context, iosb, later: Block::new(iosb), driver: crate::km::is_caller(), kind: Transfer::Other };
    Ok(Call { object, access: h.access, handle, to, held })
}

impl Drop for Call {
    fn drop(&mut self) {
        if self.held {
            self.to.release(&mut tables());
        }
    }
}

impl Call {
    /// What it is counted as, if not as one of the others.
    pub fn counts_as(mut self, write: bool) -> Call {
        self.to.kind = if write { Transfer::Write } else { Transfer::Read };
        self
    }

    fn io(&self) -> &Io {
        self.object.io().expect("checked at the start")
    }

    fn request(&mut self, device: Arc<dyn Device>, buf: u64, len: usize, waits: bool) -> Result<Arc<Request>> {
        if !self.held {
            let mut t = tables();
            // Another thread may have closed the handle.
            if t.handle(crate::ob::holder(), self.handle)?.id != self.to.file {
                return Err(INVALID_HANDLE);
            }
            t.hold(self.to.file);
            self.held = true;
        }
        let r = Arc::new(Request {
            to: self.to,
            buf,
            len,
            thread: thread().clone(),
            process: me().clone(),
            waits,
            bound: self.io().port.lock().is_some(),
            device,
            status: AtomicU32::new(PENDING),
            info: AtomicU64::new(0),
            parcel: Mutex::default(),
        });
        me().io.lock().insert(r.key(), r.clone());
        Ok(r)
    }

    /// Lets the device try, and queue a request if it must. `f` returns PENDING if it cannot
    /// serve the call at once; it is then called again with a request, which it may still
    /// serve or else keeps. `waits` makes the call synchronous whatever the file is.
    pub fn run(
        mut self,
        cx: &mut Cx,
        device: Arc<dyn Device>,
        (buf, len): (u64, usize),
        (until, waits): (Option<Instant>, bool),
        f: impl Fn(Option<&Arc<Request>>) -> Result<(Status, u64)>,
    ) -> Result<Status> {
        let first = f(None);
        if first != Err(PENDING) {
            return self.end(cx, first);
        }
        let (sync, alertable) = (self.io().sync, self.io().alertable);
        let r = self.request(device, buf, len, waits || sync)?;
        let second = f(Some(&r));
        if second != Err(PENDING) {
            me().io.lock().remove(&r.key());
            return self.end(cx, second);
        }
        if !r.waits {
            // The references are the request's now.
            self.held = false;
            if let Some(u) = until {
                let left = u.saturating_duration_since(Instant::now()).as_nanos() as u64 / 100;
                let due = uptime() + left;
                tables().deadlines.push((due, r));
                kernel().ticker.expect(&kernel().next_timer, due);
            }
            return Ok(PENDING);
        }
        if sync {
            self.io().signaled.store(false, Release);
        }
        let result = r.wait(alertable, until);
        me().io.lock().remove(&r.key());
        self.conclude(cx, result, false)
    }

    /// Ends a call that did not have to wait.
    pub fn end(self, cx: &mut Cx, result: Result<(Status, u64)>) -> Result<Status> {
        self.conclude(cx, result, true)
    }

    fn conclude(mut self, cx: &mut Cx, result: Result<(Status, u64)>, inline: bool) -> Result<Status> {
        let (status, info) = result.unwrap_or_else(|e| (e, 0));
        me().transfers.count(self.to.kind, info);
        // An error that is known at once is only returned.
        if inline && is_error(status) {
            return Err(status);
        }
        put_status(self.to.iosb, status, info);
        if self.held {
            self.held = false;
            let mut t = tables();
            self.to.signal(&mut t, thread(), status, info, inline);
            self.to.release(&mut t);
        }
        if status == USER_APC {
            cx.frame.set_ret(status.into());
            cx.replaced = super::thread::deliver_apc(cx.frame);
        }
        Ok(status)
    }
}

/// Keeps the one request that nothing but a cancellation ends.
#[derive(Default)]
struct Endless(Mutex<Option<Arc<Request>>>);
impl Device for Endless {
    fn withdraw(&self, _: &Arc<Request>, status: Status) -> Vec<Arc<Request>> {
        let r = self.0.lock().take();
        r.iter().for_each(|r| _ = r.settle(status, 0, &[]));
        r.into_iter().collect()
    }
}

/// Runs a call that never waits, and makes its end known as that of any other. The handler
/// fills the I/O status block.
pub fn at_once(cx: &mut Cx, f: Handler) -> Result<Status> {
    let c = begin(cx)?;
    let r = match f(cx) {
        Ok(s) => (s, cx.at::<[u64; 2]>(4).map_or(0, |v| v[1])),
        // For what never comes to an end, unless it is cancelled.
        Err(PENDING) => {
            let endless = Arc::new(Endless::default());
            return c.run(cx, endless.clone(), (0, 0), (None, false), |r| {
                *endless.0.lock() = r.cloned();
                Err(PENDING)
            });
        }
        Err(s) => (s, 0),
    };
    c.end(cx, Ok(r))
}

/// A blocking host call has no queue; its thread looks when it is interrupted.
struct Host;
impl Device for Host {
    fn withdraw(&self, r: &Arc<Request>, status: Status) -> Vec<Arc<Request>> {
        r.settle(status, 0, &[]);
        vec![r.clone()]
    }
}

impl Call {
    /// Waits until a host pipe or terminal is ready, unless the thread is killed or the call is
    /// cancelled.
    pub fn host_ready(&mut self, fd: i32, write: bool) -> Result<()> {
        let events = if write { libc::POLLOUT } else { libc::POLLIN };
        let mut p = libc::pollfd { fd, events, revents: 0 };
        if unsafe { libc::poll(&mut p, 1, 0) } != 0 {
            return Ok(());
        }
        let r = self.request(Arc::new(Host), 0, 0, true)?;
        // The signal is let in only while the thread sleeps, so that none is missed.
        let mut old: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            let mut poke: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut poke);
            libc::sigaddset(&mut poke, SIG_POKE);
            libc::pthread_sigmask(libc::SIG_BLOCK, &poke, &mut old);
        }
        let result = loop {
            if let Some(Err(s)) = r.result() {
                break Err(s);
            }
            if thread().dying() {
                break Err(THREAD_IS_TERMINATING);
            }
            if unsafe { libc::ppoll(&mut p, 1, std::ptr::null(), &old) } > 0 {
                break Ok(());
            }
        };
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut()) };
        me().io.lock().remove(&r.key());
        result
    }
}

fn chosen(p: &Process, pick: impl Fn(&Request) -> bool) -> Vec<Arc<Request>> {
    p.io.lock().values().filter(|r| pick(r)).cloned().collect()
}

/// Cancels requests of a process; false if there were none.
fn cancel(p: &Process, pick: impl Fn(&Request) -> bool) -> bool {
    let mut any = false;
    for r in chosen(p, pick) {
        let done = r.device.withdraw(&r, CANCELLED);
        any |= !done.is_empty();
        finish(done);
        if r.waits {
            r.thread.poke();
        }
    }
    any
}

pub fn expire(t: &mut Tables, r: &Arc<Request>, status: Status) {
    for r in r.device.withdraw(r, status) {
        finish_in(t, &r);
    }
}

/// Cancels what a thread that ends has asked for. What is bound to a port goes on.
pub fn thread_gone(t: &mut Tables, th: &Thread) {
    let Some(p) = t.processes.get(&th.pid).cloned() else { return };
    for r in chosen(&p, |r| r.thread.tid == th.tid && !r.bound) {
        expire(t, &r, CANCELLED);
    }
}
pub fn process_gone(t: &mut Tables, p: &Process) {
    for r in chosen(p, |_| true) {
        expire(t, &r, CANCELLED);
    }
}

/// FileCompletionInformation (30), its replacing form (61) and
/// FileIoCompletionNotificationInformation (41).
pub fn set_information(cx: &mut Cx) -> Result<Status> {
    let (buf, class) = (cx.a(2), cx.d(4));
    if cx.d(3) < if class == 41 { 4 } else { 16 } {
        return Err(INFO_LENGTH_MISMATCH);
    }
    let pid = crate::ob::holder();
    let mut t = tables();
    let file = t.handle(pid, cx.a(0))?.id;
    let file = t.object(file).clone();
    let io = file.io().ok_or(OBJECT_TYPE_MISMATCH)?;
    if class == 41 {
        io.modes.fetch_or(unsafe { vm::read::<u32>(buf) } & 7, AcqRel);
    } else {
        let [port, key]: [u64; 2] = unsafe { vm::read(buf) };
        if io.sync {
            return Err(INVALID_PARAMETER);
        }
        let new = if port == 0 && class == 61 { None } else { Some((t.handle(pid, port)?.id, key)) };
        if new.is_some_and(|(p, _)| t.object(p).kind() != "IoCompletion") {
            return Err(OBJECT_TYPE_MISMATCH);
        }
        let mut now = io.port.lock();
        if now.is_some() && class == 30 {
            return Err(INVALID_PARAMETER);
        }
        if let Some((p, _)) = new {
            t.hold(p);
        }
        let old = std::mem::replace(&mut *now, new);
        drop(now);
        if let Some((p, _)) = old {
            t.unref(p);
        }
    }
    drop(t);
    cx.put(1, [0u64; 2]);
    Ok(SUCCESS)
}

/// The file a cancelling call is about.
fn file(cx: &Cx) -> Result<ObjId> {
    let mut t = tables();
    let id = t.handle(crate::ob::holder(), cx.a(0))?.id;
    if t.object(id).io().is_none() {
        return Err(OBJECT_TYPE_MISMATCH);
    }
    Ok(id)
}

pub const TABLE: &[(&str, Handler)] = &[
    ("NtCancelIoFile", |cx| {
        let (f, tid) = (file(cx)?, thread().tid);
        cancel(me(), |r| r.to.file == f && r.thread.tid == tid);
        cx.put(1, [0u64; 2]);
        Ok(SUCCESS)
    }),
    ("NtCancelIoFileEx", |cx| {
        let (f, iosb) = (file(cx)?, cx.a(1));
        let any = cancel(me(), |r| r.to.file == f && (iosb == 0 || r.to.later.at == iosb));
        let s = if any { SUCCESS } else { NOT_FOUND };
        cx.put(2, [u64::from(s), 0]);
        Ok(s)
    }),
    ("NtCancelSynchronousIoFile", |cx| {
        let (t, iosb) = (super::thread::target(cx.a(0), super::rights::thread::TERMINATE)?, cx.a(1));
        let p = tables().processes.get(&t.pid).cloned().ok_or(NOT_FOUND)?;
        let any = cancel(&p, |r| r.waits && r.thread.tid == t.tid && (iosb == 0 || r.to.later.at == iosb));
        let s = if any { SUCCESS } else { NOT_FOUND };
        cx.put(2, [u64::from(s), 0]);
        Ok(s)
    }),
];

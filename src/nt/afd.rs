//! Sockets: the device `\Device\Afd`, on sockets of the host.
//!
//! They are in a network namespace of their own in which there is only the loopback interface:
//! whatever guests listen on cannot be reached from outside, and every port is theirs. With
//! `--net`, a connection to another machine is made on a socket from the host's namespace, which
//! takes the place of the first one at that moment. Nothing listens there. A socket for datagrams
//! gets a port of the host, so it is connected to whom it speaks to, and what others send is
//! dropped. The host itself and link-local addresses, where a cloud gives a machine its
//! credentials, are refused. The one exception is the host's server for names, often an address
//! of the host itself: who speaks to port 53 of [`RESOLVER`], which is nobody, speaks to that
//! server, and sees only the address that it asked for.
//!
//! The address of the network adapter leads to the guests' own sockets, as it does elsewhere on
//! the machine that has it.
//!
//! A call first goes straight to the host, with the buffers of the caller. What has to wait is
//! queued with the socket and carried on by one thread that watches all sockets of the system.
//!
//! The filters of the firewall are asked where a socket takes an address, waits for connections,
//! makes or gets one, and about each new peer of a socket for datagrams. What was allowed is
//! asked again once the filters have changed.
//!
//! Lock order: the object tables, a socket, the list of sockets or the filters.
use super::{
    Attributes, Cx,
    adapter::{self, Adapter, RESOLVER, adapter, connected},
    ancillary,
    echo,
    filters::{FROM_APP, FROM_NO_APP, LOOPBACK, Place, RAW, WILDCARD},
    io::{self, Call, Device, Io, Request},
    narrow::{self, word},
    put,
    wfp::{End as Name, Owner, Question},
};
use crate::{
    libc,
    fs,
    kernel::{host_thread, kernel, thread},
    lock::{Bell, Mutex},
    ob::{self, ObjId, Object, Tables, tables},
    status::*,
    vm::{self, read},
};
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet, VecDeque},
    os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd},
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering::*},
    },
    time::{Duration, Instant, SystemTime},
};

pub(super) const INVALID_ADDRESS_COMPONENT: Status = 0xC000_0207;
const ADDRESS_ALREADY_EXISTS: Status = 0xC000_020A;
const CONNECTION_RESET: Status = 0xC000_020D;
const CONNECTION_REFUSED: Status = 0xC000_0236;
pub const NETWORK_UNREACHABLE: Status = 0xC000_023C;
const HOST_UNREACHABLE: Status = 0xC000_023D;
const PORT_UNREACHABLE: Status = 0xC000_023F;
const INVALID_CONNECTION: Status = 0xC000_0140;
/// What a socket that does not block says when it would have to.
const DEVICE_NOT_READY: Status = 0xC000_00A3;

// What can happen to a socket, as those who wait for it say it.
const RECEIVE: u32 = 1;
const EXPEDITED: u32 = 2;
const SEND: u32 = 4;
const DISCONNECT: u32 = 8;
const ABORT: u32 = 0x10;
const LOCAL_CLOSE: u32 = 0x20;
const CONNECT: u32 = 0x40;
const ACCEPT: u32 = 0x80;
const CONNECT_FAIL: u32 = 0x100;
const ADDRESSES: u32 = 0x1000;
/// How many kinds of events there are.
const KINDS: usize = 13;

/// In the flags of a call: it may wait though the socket does not block.
const OVERLAPPED: u32 = 2;
/// Most that is received at once for another process.
const PIECE: usize = 64 << 10;

/// The family of version 6 addresses has another number on the host.
const INET6: u16 = 23;

/// What all sockets of the system share.
pub struct Net {
    epoll: AtomicI32,
    /// A descriptor with which nothing can be done, for sockets that have ended.
    nothing: AtomicI32,
    next: AtomicU64,
    all: Mutex<HashMap<u64, Weak<Socket>>>,
    /// Ports that an app in a container was the last to speak from, by protocol; version 6 has
    /// others. And whether there were any.
    apps: Mutex<HashSet<(bool, u8, u16)>>,
    has_apps: AtomicBool,
    /// Whether there is a thread that makes sockets in the host's namespace, and its work.
    outside: AtomicBool,
    asks: Mutex<Vec<Arc<Ask>>>,
    bell: Bell,
    /// Where the host tells of changes in its network, and whether it has since that thread looked.
    host: AtomicI32,
    moved: AtomicBool,
    /// Sockets of both versions in the guests' namespace, to change its addresses with.
    inside: [AtomicI32; 2],
    counts: [Counts; 2],
}

/// What is counted from the start on, for each version of the protocol.
#[derive(Clone, Copy)]
enum Count {
    Calls,
    Answers,
    Failures,
    /// Segments, and datagrams, exchanged with other machines. The host counts the former, and we
    /// fetch its numbers when a connection ends; between guests there may be none at all.
    Received,
    Sent,
    Repeated,
    DatagramsIn,
    DatagramsOut,
}
type Counts = [AtomicU64; 8];
fn count(name: &[u8], what: Count, n: u64) {
    let v6 = address(name).len() == 16;
    kernel().net.counts[usize::from(v6)][what as usize].fetch_add(n, Relaxed);
}
impl Default for Net {
    fn default() -> Net {
        Net {
            epoll: AtomicI32::new(-1),
            nothing: AtomicI32::new(-1),
            next: AtomicU64::new(1),
            all: Mutex::default(),
            apps: Mutex::default(),
            has_apps: AtomicBool::new(false),
            outside: AtomicBool::new(false),
            asks: Mutex::default(),
            bell: Bell::default(),
            host: AtomicI32::new(-1),
            moved: AtomicBool::new(false),
            inside: [const { AtomicI32::new(-1) }; 2],
            counts: Default::default(),
        }
    }
}

struct Ask {
    /// None if it only is to be known whether `to` may be spoken to.
    kind: Option<[i32; 3]>,
    to: Vec<u8>,
    /// A descriptor or ALLOWED, or the error below zero.
    answer: AtomicI32,
    bell: Bell,
}
const NOT_YET: i32 = i32::MIN;
const ALLOWED: i32 = i32::MAX;

pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn failure(e: i32) -> Status {
    match e {
        libc::EAGAIN | libc::EINPROGRESS => PENDING,
        libc::ECONNREFUSED => CONNECTION_REFUSED,
        libc::ECONNRESET | libc::EPIPE | libc::ECONNABORTED => CONNECTION_RESET,
        libc::ETIMEDOUT => IO_TIMEOUT,
        libc::ENETUNREACH => NETWORK_UNREACHABLE,
        libc::EHOSTUNREACH => HOST_UNREACHABLE,
        libc::EADDRINUSE => ADDRESS_ALREADY_EXISTS,
        libc::EADDRNOTAVAIL | libc::EAFNOSUPPORT => INVALID_ADDRESS_COMPONENT,
        libc::ENOTCONN | libc::EDESTADDRREQ => INVALID_CONNECTION,
        e => from_errno(e),
    }
}
/// The same for a socket for datagrams, where nobody has refused anything.
fn unreachable(e: i32) -> Status {
    if e == libc::ECONNREFUSED { PORT_UNREACHABLE } else { failure(e) }
}
/// The address of a socket of the host, or the one at the other end.
fn host_name(fd: i32, other: bool) -> Result<Vec<u8>> {
    let (mut v, mut n) = (vec![0u8; 128], 128);
    let f = if other { libc::getpeername } else { libc::getsockname };
    checked(unsafe { f(fd, v.as_mut_ptr().cast(), &mut n) })?;
    v.truncate(n as usize);
    Ok(v)
}
pub fn checked(r: i32) -> Result<i32> {
    if r < 0 { Err(failure(errno())) } else { Ok(r) }
}

/// Opens what takes the place of a socket that has ended: every call refuses it, and it is never
/// ready for anything.
fn nothing() -> Result<i32> {
    checked(unsafe { libc::open(c"/".as_ptr(), libc::O_PATH | libc::O_CLOEXEC) })
}
fn end_with(fd: i32, nothing: i32) {
    if let Err(e) = checked(unsafe { libc::dup3(nothing, fd, libc::O_CLOEXEC) }) {
        gap!("a socket stays open for a while: {e:#x}");
    }
}

fn family(name: &[u8]) -> u16 {
    name.get(..2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]))
}
/// An address of the guest as the host wants it. Only the number of the family differs.
fn to_host(name: &[u8]) -> Result<Vec<u8>> {
    let (host, len) = match family(name) {
        2 => (libc::AF_INET, 16),
        INET6 => (libc::AF_INET6, 28),
        _ => return Err(INVALID_ADDRESS_COMPONENT),
    };
    let mut v = name.get(..len).ok_or(INVALID_ADDRESS_COMPONENT)?.to_vec();
    v[..2].copy_from_slice(&(host as u16).to_le_bytes());
    Ok(v)
}
fn to_guest(mut name: Vec<u8>) -> Vec<u8> {
    if i32::from(family(&name)) == libc::AF_INET6 {
        name[..2].copy_from_slice(&INET6.to_le_bytes());
    }
    name
}
/// The bytes of a host address; those of version 4 also if they are within one of version 6, as
/// a mapped one or for a translator.
fn address(name: &[u8]) -> &[u8] {
    if i32::from(family(name)) == libc::AF_INET {
        return &name[4..8];
    }
    let a = &name[8..24];
    let within = [[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF], [0, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0]];
    if within.iter().any(|w| a[..12] == *w) { &a[12..] } else { a }
}
/// Whether a host address is on this machine.
pub fn near(name: &[u8]) -> bool {
    here(address(name))
}
fn here(address: &[u8]) -> bool {
    let own = connected();
    match address {
        a @ [_, _, _, _] => a[0] == 127 || a[0] == 0 || own.is_some_and(|o| o.v4.0 == *a),
        a if a.len() < 16 => false,
        a => a[..15] == [0; 15] && a[15] <= 1 || own.is_some_and(|o| o.v6.iter().any(|o| o.0 == *a)),
    }
}
/// Whether a host address is that of the server for names.
fn resolver(name: &[u8]) -> bool {
    address(name) == RESOLVER && name[2..4] == 53u16.to_be_bytes()
}
/// A host address with another one of version 4 in it.
fn with(name: &[u8], ip: [u8; 4]) -> Vec<u8> {
    let (mut v, at) = (name.to_vec(), if i32::from(family(name)) == libc::AF_INET { 4 } else { 20 });
    v[at..at + 4].copy_from_slice(&ip);
    v
}
/// Whether a host address stands for all of the machine.
fn unspecified(name: &[u8]) -> bool {
    address(name).iter().all(|b| *b == 0)
}
/// An address of the host as filters are asked about it. Port 0 is one that is not known.
fn end(name: &[u8]) -> Option<Name> {
    let (at, n, v6) = match i32::from(family(name)) {
        libc::AF_INET => (4, 4, false),
        libc::AF_INET6 => (8, 16, true),
        _ => return None,
    };
    let mut a = [0; 16];
    a[..n].copy_from_slice(name.get(at..at + n)?);
    let port = u16::from_be_bytes([name[2], name[3]]);
    Some(Name { address: a, v6, port: (port != 0).then_some(port) })
}
/// Whether guests may not speak to a host address outside: this machine, groups, and what only
/// the machine itself is to reach, such as the metadata service of its cloud.
pub fn barred(name: &[u8]) -> bool {
    near(name)
        || address(name) == RESOLVER && !resolver(name)
        || match address(name) {
            a @ [_, _, _, _] => a[0] >= 224 || a[..2] == [169, 254],
            // Groups, fe80::/10, and the range in which EC2 has the same services.
            a => a[0] == 0xFF || a[0] == 0xFE && a[1] & 0xC0 == 0x80 || a[..4] == [0xFD, 0, 0x0E, 0xC2],
        }
}
/// Whether two host addresses are the same, with their ports.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() >= 8 && b.len() >= 8 && a[2..4] == b[2..4] && address(a) == address(b)
}

/// The host's number for an option of a socket.
fn option(level: u32, name: u32) -> Option<(i32, i32)> {
    if let Some(o) = ancillary::WANTED.iter().find(|o| (o.0 as u32, o.1) == (level, name)) {
        return Some((o.0, o.2));
    }
    let (level, all): (i32, &[(u32, i32)]) = match level {
        0xFFFF => (
            libc::SOL_SOCKET,
            &[
                (4, libc::SO_REUSEADDR),
                (8, libc::SO_KEEPALIVE),
                (0x20, libc::SO_BROADCAST),
                (0x80, libc::SO_LINGER),
                (0x1001, libc::SO_SNDBUF),
                (0x1002, libc::SO_RCVBUF),
                (0x1007, libc::SO_ERROR),
            ],
        ),
        0 => (
            libc::IPPROTO_IP,
            &[
                (3, libc::IP_TOS),
                (4, libc::IP_TTL),
                (9, libc::IP_MULTICAST_IF),
                (10, libc::IP_MULTICAST_TTL),
                (11, libc::IP_MULTICAST_LOOP),
                (12, libc::IP_ADD_MEMBERSHIP),
                (13, libc::IP_DROP_MEMBERSHIP),
                (14, libc::IP_MTU_DISCOVER),
            ],
        ),
        6 => (
            libc::IPPROTO_TCP,
            &[
                (1, libc::TCP_NODELAY),
                (3, libc::TCP_KEEPIDLE),
                (16, libc::TCP_KEEPCNT),
                (17, libc::TCP_KEEPINTVL),
            ],
        ),
        41 => (
            libc::IPPROTO_IPV6,
            &[
                (4, libc::IPV6_UNICAST_HOPS),
                (9, libc::IPV6_MULTICAST_IF),
                (10, libc::IPV6_MULTICAST_HOPS),
                (11, libc::IPV6_MULTICAST_LOOP),
                (12, libc::IPV6_ADD_MEMBERSHIP),
                (13, libc::IPV6_DROP_MEMBERSHIP),
                (27, libc::IPV6_V6ONLY),
            ],
        ),
        _ => return None,
    };
    all.iter().find(|o| o.0 == name).map(|o| (level, o.1))
}

/// What is left of a list of buffers after `n` bytes.
fn rest(all: &[(u64, usize)], mut n: usize) -> Vec<(u64, usize)> {
    let mut v = vec![];
    for &(at, len) in all {
        let skip = n.min(len);
        n -= skip;
        if len > skip {
            v.push((at + skip as u64, len - skip));
        }
    }
    v
}

/// The list of buffers that receiving and sending calls begin with. `w` is the size of a pointer
/// or a handle in the program that asks, here and below: all after one is moved by it.
fn buffers(input: u64, w: u64) -> Result<Vec<(u64, usize)>> {
    let (list, count): (u64, u32) = unsafe { (word(input, w), read(input + w)) };
    if count > libc::UIO_MAXIOV as u32 {
        return Err(INVALID_PARAMETER);
    }
    Ok((0..u64::from(count))
        .map(|i| unsafe { (word(list + 2 * w * i + w, w), read::<u32>(list + 2 * w * i) as usize) })
        .collect())
}

fn vectors(list: &[(u64, usize)]) -> Vec<libc::iovec> {
    list.iter().map(|b| libc::iovec { iov_base: b.0 as *mut _, iov_len: b.1 }).collect()
}

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Idle,
    Listening,
    Connecting,
    Connected,
}

/// A connection that has come in and waits to be given to a socket.
struct Caller {
    number: u32,
    fd: OwnedFd,
    name: Vec<u8>,
    /// Whether somebody knows of it already.
    told: bool,
}

/// Where a receiving call wants to know more than data and sender.
#[derive(Clone)]
struct More {
    list: u64,
    len: u64,
    room: usize,
    flags: u64,
    /// The size of a pointer in the program.
    w: u64,
}

/// A call that takes something from a socket.
#[derive(Clone)]
enum Take {
    Data {
        to: Vec<(u64, usize)>,
        done: usize,
        flags: i32,
        /// Ends only when the buffers are full.
        all: bool,
        /// Where the sender's address and its length go.
        name: (u64, u64),
        more: Option<More>,
    },
    /// Learns of the next connection.
    Caller,
    /// Gives the next connection to another socket.
    Pass(Arc<Pass>),
}

/// Where the next connection goes, in one call.
struct Pass {
    to: Arc<Socket>,
    /// The buffer: first data, and the two addresses.
    at: u64,
    first: usize,
    names: [usize; 2],
    /// How those are written down.
    form: [Form; 2],
}
impl Pass {
    fn new(to: Arc<Socket>, at: u64, first: usize, names: [usize; 2], form: [Form; 2]) -> Result<Arc<Pass>> {
        if to.promised.swap(true, AcqRel) {
            return Err(INVALID_PARAMETER);
        }
        let p = Arc::new(Pass { to, at, first, names, form });
        let free = p.to.fd.is_some() && p.to.state.lock().phase == Phase::Idle;
        if free { Ok(p) } else { Err(INVALID_PARAMETER) }
    }
}
impl Drop for Pass {
    fn drop(&mut self) {
        self.to.promised.store(false, Release);
    }
}
/// How an address is in a field that is longer.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Form {
    /// At the start, and its length in the last two bytes. Programs of 64 bits want it so.
    Plain,
    /// As the one member of a list, after this many bytes: how many there are, the length without
    /// the family, and the address, which is not at a multiple of 4 then.
    Listed(usize),
}
impl Form {
    /// What the field needs beside the address.
    fn more(self) -> usize {
        match self {
            Form::Plain => 2,
            Form::Listed(before) => before + 6,
        }
    }
    fn field(self, name: &[u8], len: usize) -> Vec<u8> {
        let (size, mut v) = (name.len() as u16, vec![]);
        match self {
            Form::Plain => {
                v.extend(name);
                v.resize(len - 2, 0);
                v.extend(size.to_le_bytes());
            }
            Form::Listed(before) => {
                v.resize(before, 0);
                v.extend(1u32.to_le_bytes());
                v.extend((size - 2).to_le_bytes());
                v.extend(name);
                v.resize(len, 0);
            }
        }
        v
    }
}

/// A call that sends something.
#[derive(Clone)]
struct Give {
    from: Vec<(u64, usize)>,
    /// What was still to be sent when it had to wait.
    kept: Option<Vec<u8>>,
    done: usize,
    flags: i32,
    to: Vec<u8>,
    /// What goes with it, in the host's form.
    beside: Vec<u8>,
}

/// The end of a call: what it returns, and data for the buffer of the call.
type End = Result<(Status, u64, Vec<u8>)>;

struct State {
    phase: Phase,
    blocks: bool,
    /// The host's socket is one that can reach other machines.
    outside: bool,
    /// To whom it has spoken there, the present one last.
    peers: Vec<(Vec<u8>, Vec<u8>)>,
    closed: bool,
    /// Why the last attempt to connect failed.
    failed: Status,
    since: Option<Instant>,
    takers: VecDeque<(Arc<Request>, Take)>,
    givers: VecDeque<(Arc<Request>, Give)>,
    connector: Option<Arc<Request>>,
    /// Those who wait for a change of the machine's addresses, and whether the event is to tell of
    /// the next one.
    patient: Vec<Arc<Request>>,
    curious: bool,
    callers: VecDeque<Caller>,
    number: u32,
    polls: Vec<Arc<Poll>>,
    /// The event to set when something of interest happens, to which it has a reference.
    event: Option<ObjId>,
    interest: u32,
    /// What has been told and not been dealt with since, and what has not been fetched.
    told: u32,
    news: u32,
    context: Vec<u8>,
    information: HashMap<u32, u64>,
    options: Vec<(i32, i32, Vec<u8>)>,
    /// With whom it is connected, and who of the two asked for it.
    flow: Option<(Place, Vec<u8>)>,
    /// Others that it may exchange datagrams with.
    allowed: Vec<Vec<u8>>,
    /// The state of the filters for which those were allowed.
    seen: u64,
}

/// A file of the device.
pub struct Socket {
    /// None for a file that only carries calls about others.
    fd: Option<OwnedFd>,
    id: u64,
    kind: [i32; 3],
    owner: Owner,
    /// When it was made, and by which service of its process.
    born: u64,
    service: u32,
    pub io: Io,
    /// It is to get a connection, and cannot listen or connect. So of two sockets, the one that
    /// listens is always locked first.
    promised: AtomicBool,
    /// It speaks to the server for names.
    asks: AtomicBool,
    state: Mutex<State>,
}

impl Drop for Socket {
    fn drop(&mut self) {
        kernel().net.all.lock().remove(&self.id);
    }
}

/// A call that waits for something to happen to any of several sockets.
struct Poll {
    /// By the numbers of the sockets, which it does not keep open.
    all: Vec<(u64, u64, u32)>,
    request: OnceLock<Weak<Request>>,
    head: [u64; 2],
    w: u64,
    done: AtomicBool,
}
impl Poll {
    /// The answer has the form of the question, with the sockets to which something happened.
    fn answer(head: [u64; 2], w: u64, list: &[(u64, u32, Status)]) -> Vec<u8> {
        let second = head[1] & !0xFFFF_FFFF | list.len() as u64;
        let mut v = [head[0].to_le_bytes(), second.to_le_bytes()].concat();
        for (handle, events, status) in list {
            v.extend(&handle.to_le_bytes()[..w as usize]);
            v.extend(events.to_le_bytes());
            v.extend(status.to_le_bytes());
        }
        v
    }
    /// Ends it if what it waits for is among the events of a socket. False if it is over.
    fn look(&self, socket: &Socket, now: (u32, Status), done: &mut Vec<Arc<Request>>) -> bool {
        let Some((_, handle, mask)) = self.all.iter().find(|e| e.0 == socket.id) else { return false };
        if now.0 & mask != 0
            && let Some(r) = self.request.get().and_then(Weak::upgrade)
            && !self.done.swap(true, AcqRel)
        {
            let a = Poll::answer(self.head, self.w, &[(*handle, now.0 & mask, now.1)]);
            r.settle(SUCCESS, a.len() as u64, &a);
            done.push(r);
        }
        !self.done.load(Acquire)
    }
}
impl Device for Poll {
    fn withdraw(&self, r: &Arc<Request>, status: Status) -> Vec<Arc<Request>> {
        if self.done.swap(true, AcqRel) {
            return vec![];
        }
        if status == IO_TIMEOUT {
            let a = Poll::answer(self.head, self.w, &[]);
            r.settle(TIMEOUT, a.len() as u64, &a);
        } else {
            r.settle(status, 0, &[]);
        }
        vec![r.clone()]
    }
}

impl Device for Socket {
    fn withdraw(&self, r: &Arc<Request>, status: Status) -> Vec<Arc<Request>> {
        let mut s = self.state.lock();
        let is = |x: &Arc<Request>| Arc::ptr_eq(x, r);
        let count = |s: &State| {
            s.takers.len() + s.givers.len() + s.patient.len() + usize::from(s.connector.is_some())
        };
        let before = count(&s);
        s.takers.retain(|t| !is(&t.0));
        s.givers.retain(|g| !is(&g.0));
        s.patient.retain(|p| !is(p));
        s.connector.take_if(|c| is(c));
        if before == count(&s) {
            return vec![];
        }
        r.settle(status, 0, &[]);
        vec![r.clone()]
    }
}

/// The call waits with the socket that listens, then for first data with the other.
struct Passing(Arc<Socket>, Arc<Socket>);
impl Device for Passing {
    fn withdraw(&self, r: &Arc<Request>, status: Status) -> Vec<Arc<Request>> {
        let done = self.0.withdraw(r, status);
        if done.is_empty() { self.1.withdraw(r, status) } else { done }
    }
}

impl Socket {
    fn new(kind: Option<[i32; 3]>, options: u32) -> Result<Arc<Socket>> {
        let net = &kernel().net;
        let id = net.next.fetch_add(1, Relaxed);
        let fd = match kind {
            Some([f, k, p]) => {
                let fd = checked(unsafe { libc::socket(f, k | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, p) })?;
                Some(unsafe { OwnedFd::from_raw_fd(fd) })
            }
            None => None,
        };
        let socket = Arc::new(Socket {
            fd,
            id,
            kind: kind.unwrap_or_default(),
            owner: Owner::caller(),
            born: fs::nt_time(SystemTime::now()),
            service: service(),
            io: Io::new(options),
            promised: AtomicBool::new(false),
            asks: AtomicBool::new(false),
            state: Mutex::new(State {
                phase: Phase::Idle,
                blocks: true,
                outside: false,
                peers: vec![],
                closed: false,
                failed: SUCCESS,
                since: None,
                takers: VecDeque::new(),
                givers: VecDeque::new(),
                connector: None,
                patient: vec![],
                curious: false,
                callers: VecDeque::new(),
                number: 1,
                polls: vec![],
                event: None,
                interest: 0,
                told: 0,
                news: 0,
                context: vec![],
                information: HashMap::new(),
                options: vec![],
                flow: None,
                allowed: vec![],
                seen: 0,
            }),
        });
        if socket.fd.is_some() {
            net.all.lock().insert(id, Arc::downgrade(&socket));
            if kind.is_some_and(|k| k[0] == libc::AF_INET6) {
                // A guest has to ask for version 4 on such a socket, the host's do it unasked.
                let _ = socket.set(libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, &1i32.to_ne_bytes());
            }
            socket.watch()?;
        }
        Ok(socket)
    }

    fn fd(&self) -> i32 {
        self.fd.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }
    fn stream(&self) -> bool {
        self.kind[1] == libc::SOCK_STREAM
    }

    /// Asks the filters.
    fn may(&self, place: Place, near: Option<Name>, far: Option<Name>, flags: u64) -> bool {
        let protocol = match self.kind {
            [_, libc::SOCK_STREAM, 0] => libc::IPPROTO_TCP,
            [_, libc::SOCK_DGRAM, 0] => libc::IPPROTO_UDP,
            [_, _, p] => p,
        } as u8;
        let flags = flags | if self.kind[1] == libc::SOCK_RAW { RAW } else { 0 };
        kernel().filters.allow(&Question { place, owner: &self.owner, protocol, near, far, error: None, flags })
    }
    /// Whether it may take an address of the host, or have any free port if that is 0.
    fn may_bind(&self, name: &[u8]) -> Result<()> {
        if !kernel().filters.any(Place::Bind) {
            return Ok(());
        }
        let flags = if unspecified(name) { WILDCARD } else if near(name) { LOOPBACK } else { 0 };
        if self.may(Place::Bind, end(name), None, flags) { Ok(()) } else { Err(ACCESS_DENIED) }
    }
    /// Its own address on the host. If it has none and has to say from which port it speaks, it
    /// gets one now.
    fn own(&self, needed: bool) -> Result<Vec<u8>> {
        let name = to_host(&self.name(false)?)?;
        if !needed || name[2..4] != [0, 0] || self.kind[1] == libc::SOCK_RAW {
            return Ok(name);
        }
        self.may_bind(&name)?;
        checked(unsafe { libc::bind(self.fd(), name.as_ptr().cast(), name.len() as u32) })?;
        to_host(&self.name(false)?)
    }
    /// Whether it may begin to exchange data with `peer`: on its own account, or because the
    /// other has begun. `own` is its address if that is known already.
    fn meet(&self, s: &mut State, place: Place, peer: &[u8], own: Option<Vec<u8>>) -> Result<()> {
        let (net, filters) = (&kernel().net, &kernel().filters);
        let changes = filters.changes();
        if s.seen != changes {
            s.allowed.clear();
            s.seen = changes;
        }
        if s.allowed.iter().any(|p| p == peer) {
            return Ok(());
        }
        let within = !s.outside && near(peer);
        let filtered = filters.any(place);
        let apps = within && (net.has_apps.load(Acquire) || self.owner.is_app());
        if !filtered && !apps && (within || place == Place::Connect) {
            return Ok(());
        }
        let own = match own {
            Some(own) => own,
            None => self.own(within)?,
        };
        let (mut me, other) = (end(&own), end(peer));
        // It has no address yet: within the machine that will be the one of the other.
        if within && unspecified(&own) {
            me = other.zip(me).map(|(o, m)| Name { port: m.port, ..o });
        }
        let port = |e: Option<Name>| e.and_then(|e| Some((e.v6, self.kind[1] as u8, e.port?)));
        let mut flags = if within { LOOPBACK } else { 0 };
        if within && place == Place::Accept {
            let from_app = port(other).is_some_and(|p| net.apps.lock().contains(&p));
            flags |= if from_app { FROM_APP } else { FROM_NO_APP };
        }
        if !self.may(place, me, other, flags) {
            return Err(ACCESS_DENIED);
        }
        if let (true, Place::Connect, Some(p)) = (apps, place, port(me)) {
            let mut all = net.apps.lock();
            if self.owner.is_app() {
                all.insert(p);
                net.has_apps.store(true, Release);
            } else {
                all.remove(&p);
            }
        }
        if !self.stream() {
            if s.allowed.len() == 64 {
                s.allowed.remove(0);
            }
            s.allowed.push(peer.to_vec());
        }
        Ok(())
    }
    /// Whether what it is connected with is still allowed. If not, a connection ends.
    fn still(&self, s: &mut State) -> Result<()> {
        if s.seen == kernel().filters.changes() {
            return Ok(());
        }
        let Some((place, peer)) = s.flow.clone() else { return Ok(()) };
        self.meet(s, place, &peer, None).map_err(|e| {
            if !self.stream() {
                // It is asked again with the next datagram.
                s.seen = u64::MAX;
                return e;
            }
            unsafe { libc::shutdown(self.fd(), libc::SHUT_RDWR) };
            s.flow = None;
            s.phase = Phase::Idle;
            CONNECTION_RESET
        })
    }
    /// Takes datagrams away that are from somebody who may not send any, up to one that is to be
    /// received.
    fn sift(&self, s: &mut State) -> Result<()> {
        if self.stream() || s.outside || !kernel().filters.any(Place::Accept) {
            return Ok(());
        }
        loop {
            let (mut from, mut n) = (vec![0u8; 128], 128);
            let flags = libc::MSG_PEEK | libc::MSG_DONTWAIT;
            let (none, name) = (std::ptr::null_mut(), from.as_mut_ptr().cast());
            if unsafe { libc::recvfrom(self.fd(), none, 0, flags, name, &mut n) } < 0 {
                return Err(unreachable(errno()));
            }
            from.truncate(n as usize);
            let known = s.flow.as_ref().is_some_and(|f| same(&f.1, &from));
            if known || from.len() >= 8 && self.meet(s, Place::Accept, &from, None).is_ok() {
                return Ok(());
            }
            unsafe { libc::recv(self.fd(), none, 0, libc::MSG_DONTWAIT) };
        }
    }
    /// Whether it must not learn that what it sent to another machine did not arrive.
    fn deaf(&self, s: &State) -> bool {
        let far = s.peers.last().map(|p| &p.0).filter(|_| s.outside && !self.stream());
        far.is_some_and(|p| kernel().filters.any(Place::Error) && !self.may(Place::Error, None, end(p), 0))
    }

    /// Has the thread look at it whenever something changes.
    fn watch(&self) -> Result<()> {
        let events = libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLRDHUP | libc::EPOLLPRI | libc::EPOLLET;
        let mut e = libc::epoll_event { events: events as u32, u64: self.id };
        let epoll = kernel().net.epoll.load(Acquire);
        checked(unsafe { libc::epoll_ctl(epoll, libc::EPOLL_CTL_ADD, self.fd(), &mut e) }).map(|_| ())
    }

    fn set(&self, level: i32, name: i32, value: &[u8]) -> Result<()> {
        checked(unsafe { libc::setsockopt(self.fd(), level, name, value.as_ptr().cast(), value.len() as u32) })
            .map(|_| ())
    }
    fn get(&self, level: i32, name: i32, len: usize) -> Result<Vec<u8>> {
        let (mut v, mut n) = (vec![0u8; len], len as u32);
        checked(unsafe { libc::getsockopt(self.fd(), level, name, v.as_mut_ptr().cast(), &mut n) })?;
        v.truncate(n as usize);
        Ok(v)
    }

    /// Its own address, or the one at the other end, in the guest's form.
    fn name(&self, other: bool) -> Result<Vec<u8>> {
        let mut v = host_name(self.fd(), other)?;
        if self.asks.load(Acquire) {
            // The host's own addresses are nobody's business.
            v = with(&v, if other { RESOLVER } else { adapter().map_or([0; 4], |a| a.v4.0) });
            if other {
                v[2..4].copy_from_slice(&53u16.to_be_bytes());
            }
        }
        Ok(to_guest(v))
    }

    /// Puts another socket of the host in the place of its own.
    fn replace(&self, by: &OwnedFd) -> Result<()> {
        checked(unsafe { libc::dup3(by.as_raw_fd(), self.fd(), libc::O_CLOEXEC) })?;
        self.watch()
    }

    /// Closes the host's socket, though others may still look at this one: who waits at the other
    /// end or wants the port must not notice them. What they still try with the number fails.
    fn shut(&self) {
        if self.fd.is_some() {
            let net = &kernel().net;
            // While the host tells of a socket it holds that itself; this waits until it does not.
            unsafe { libc::epoll_ctl(net.epoll.load(Acquire), libc::EPOLL_CTL_DEL, self.fd(), std::ptr::null_mut()) };
            end_with(self.fd(), net.nothing.load(Acquire));
        }
    }

    /// Before it speaks to `to`: if that is another machine, and allowed, it gets a socket of
    /// the host's namespace, in which it has no other use than to speak to this one.
    fn leave(&self, s: &mut State, to: &[u8]) -> Result<()> {
        if !s.outside && (near(to) || !kernel().net.outside.load(Acquire)) {
            return Ok(());
        }
        if barred(to) || resolver(to) && self.kind[1] == libc::SOCK_RAW {
            return Err(NETWORK_UNREACHABLE);
        }
        if s.closed {
            return Err(CANCELLED);
        }
        if let Some(fd) = outside((!s.outside).then_some(self.kind), to)? {
            self.replace(&fd)?;
            s.outside = true;
            for (level, name, value) in &s.options {
                let wanted = ancillary::WANTED.iter().any(|o| (o.0, o.2) == (*level, *name));
                if wanted || [libc::SOL_SOCKET, libc::IPPROTO_TCP].contains(level) {
                    let _ = self.set(*level, *name, value);
                }
            }
        }
        Ok(())
    }

    fn connect(&self, s: &mut State, to: &[u8]) -> Result<()> {
        if s.phase == Phase::Listening || s.phase == Phase::Connecting || self.promised.load(Acquire) {
            return Err(INVALID_PARAMETER);
        }
        self.meet(s, Place::Connect, to, None).inspect_err(|e| s.failed = *e)?;
        self.leave(s, to)?;
        let asks = s.outside && resolver(to);
        let real = if asks { with(to, adapter::server().ok_or(NETWORK_UNREACHABLE)?) } else { to.to_vec() };
        if self.asks.swap(asks, AcqRel) != asks && !self.stream() {
            // Its own address is the one that led to the last peer, of the loopback interface
            // perhaps. It gets another one, and another port: what the last peer still sends is lost.
            let none = [0u8; 16];
            unsafe { libc::connect(self.fd(), none.as_ptr().cast(), none.len() as u32) };
        }
        if s.outside {
            s.peers.retain(|p| !same(&p.0, to));
            if s.peers.len() == 16 {
                s.peers.remove(0);
            }
            s.peers.push((to.to_vec(), real.clone()));
        }
        s.flow = Some((Place::Connect, to.to_vec()));
        s.failed = SUCCESS;
        s.told &= !(CONNECT | CONNECT_FAIL | SEND);
        let attempt = || unsafe { libc::connect(self.fd(), real.as_ptr().cast(), real.len() as u32) };
        let mut n = attempt();
        if n < 0 && errno() == libc::ECONNABORTED {
            // That is the end of an earlier attempt. The host then is ready for another one.
            n = attempt();
        }
        let n = checked(n);
        if let (true, Ok(_) | Err(PENDING | CONNECTION_REFUSED)) = (self.stream(), &n) {
            count(to, Count::Calls, 1);
            if n == Err(CONNECTION_REFUSED) {
                count(to, Count::Failures, 1);
            }
        }
        match n {
            Ok(_) => {
                s.phase = Phase::Connected;
                s.since = Some(Instant::now());
            }
            Err(PENDING) => s.phase = Phase::Connecting,
            Err(e) => {
                s.failed = e;
                return Err(e);
            }
        }
        Ok(())
    }

    fn ask(&self) -> i32 {
        let events = libc::POLLIN | libc::POLLOUT | libc::POLLRDHUP | libc::POLLPRI;
        let mut p = libc::pollfd { fd: self.fd(), events, revents: 0 };
        unsafe { libc::poll(&mut p, 1, 0) };
        p.revents.into()
    }

    /// Finds out whether an attempt to connect has ended.
    fn arrive(&self, s: &mut State) {
        let over = libc::POLLOUT | libc::POLLERR | libc::POLLHUP;
        if s.phase != Phase::Connecting || self.ask() & i32::from(over) == 0 {
            return;
        }
        let e = self.get(libc::SOL_SOCKET, libc::SO_ERROR, 4).map_or(0, |v| i32::from_ne_bytes(v.try_into().unwrap()));
        if e == 0 {
            s.phase = Phase::Connected;
            s.since = Some(Instant::now());
        } else {
            s.phase = Phase::Idle;
            s.failed = failure(e);
            s.flow.iter().for_each(|f| count(&f.1, Count::Failures, 1));
        }
    }

    /// What is the case with it now, and the error that belongs to it.
    fn now(&self, s: &State) -> (u32, Status) {
        if s.closed {
            return (LOCAL_CLOSE, SUCCESS);
        }
        let has = |bit: i16, r: i32| r & i32::from(bit) != 0;
        match s.phase {
            Phase::Idle if s.failed != SUCCESS => (CONNECT_FAIL, s.failed),
            Phase::Idle | Phase::Connecting if self.stream() => (0, SUCCESS),
            Phase::Listening => {
                let new = s.callers.iter().any(|c| !c.told) || has(libc::POLLIN, self.ask());
                (if new { ACCEPT } else { 0 }, SUCCESS)
            }
            _ => {
                let r = self.ask();
                let mut all = 0;
                if has(libc::POLLOUT, r) {
                    all |= SEND;
                }
                if s.phase == Phase::Connected {
                    all |= CONNECT;
                }
                if has(libc::POLLPRI, r) {
                    all |= EXPEDITED;
                }
                if has(libc::POLLIN | libc::POLLHUP | libc::POLLERR, r) {
                    if !self.stream() {
                        all |= RECEIVE;
                    } else {
                        let mut b = 0u8;
                        let flags = libc::MSG_PEEK | libc::MSG_DONTWAIT;
                        match unsafe { libc::recv(self.fd(), (&raw mut b).cast(), 1, flags) } {
                            1 => all |= RECEIVE,
                            0 => all |= DISCONNECT,
                            _ if errno() == libc::EAGAIN => {}
                            _ => return (all | ABORT, CONNECTION_RESET),
                        }
                    }
                }
                (all, SUCCESS)
            }
        }
    }

    /// Notes what is new for who asked for an event. True if the event must be set.
    fn tell(&self, s: &mut State) -> bool {
        if s.event.is_none() {
            return false;
        }
        let new = self.now(s).0 & s.interest & !s.told;
        s.told |= new;
        s.news |= new;
        new != 0
    }
    /// Sets the event. Without the socket's lock.
    fn ring(&self) {
        let mut t = tables();
        let event = self.state.lock().event;
        if let Some(e) = event {
            io::set(&mut t, e);
        }
    }
    /// After a call that dealt with some kinds of events: they are news again if they still are
    /// the case.
    fn again(&self, kinds: u32) {
        let mut s = self.state.lock();
        s.told &= !kinds;
        let ring = self.tell(&mut s);
        drop(s);
        if ring {
            self.ring();
        }
    }

    /// The machine has other addresses now.
    fn addresses_changed(&self) {
        let mut s = self.state.lock();
        let done = std::mem::take(&mut s.patient);
        done.iter().for_each(|r| _ = r.settle(SUCCESS, 0, &[]));
        // Once for each time that somebody asks.
        let ring = std::mem::take(&mut s.curious) && s.event.is_some() && s.interest & ADDRESSES != 0;
        if ring {
            s.news |= ADDRESSES;
        }
        drop(s);
        io::finish(done);
        if ring {
            self.ring();
        }
    }

    /// One attempt to receive, by who asked or by the thread that does it for `r`.
    fn take(&self, s: &mut State, t: &mut Take, r: Option<&Request>) -> End {
        let Take::Data { to, done, flags, all, name, more } = t else {
            // Passing one on is not done here.
            let c = self.caller(s)?;
            c.told = true;
            let a = [&c.number.to_le_bytes()[..], &c.name].concat();
            return Ok((SUCCESS, a.len() as u64, a));
        };
        if self.stream() && s.phase != Phase::Connected {
            return Err(INVALID_CONNECTION);
        }
        self.still(s)?;
        let away = r.filter(|r| !r.mine());
        let total: usize = to.iter().map(|b| b.1).sum();
        loop {
            self.sift(s)?;
            let mut piece = vec![];
            let mut parts = vectors(&rest(to, *done));
            let watched = || to.iter().any(|b| b.1 != 0 && crate::kernel::me().is_watched(b.0));
            let mut flags = *flags;
            let mut one = 0u8;
            if total == 0 && self.stream() {
                // It waits until there is something to receive.
                parts = vec![libc::iovec { iov_base: (&raw mut one).cast(), iov_len: 1 }];
                flags |= libc::MSG_PEEK;
            } else if away.is_some() || watched() {
                piece = vec![0u8; (total - *done).min(PIECE)];
                parts = vec![libc::iovec { iov_base: piece.as_mut_ptr().cast(), iov_len: piece.len() }];
            }
            let mut from = [0u8; 128];
            let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
            m.msg_name = from.as_mut_ptr().cast();
            m.msg_namelen = from.len() as u32;
            m.msg_iov = parts.as_mut_ptr();
            m.msg_iovlen = parts.len();
            let mut beside = [0u64; 32];
            if more.is_some() {
                m.msg_control = beside.as_mut_ptr().cast();
                m.msg_controllen = size_of_val(&beside) as _;
            }
            let n = unsafe { libc::recvmsg(self.fd(), &mut m, flags | libc::MSG_DONTWAIT) };
            if n < 0 {
                let e = errno();
                if e == libc::ECONNREFUSED && self.deaf(s) {
                    continue;
                }
                return Err(if self.stream() { failure(e) } else { unreachable(e) });
            }
            if total == 0 && self.stream() {
                return Ok((SUCCESS, 0, vec![]));
            }
            // The port is there a moment before the peer is fixed.
            let mut named = false;
            if s.outside && !self.stream() {
                let Some((asked, _)) = s.peers.iter().rfind(|p| same(&p.1, &from)) else {
                    if flags & libc::MSG_PEEK != 0 {
                        unsafe { libc::recv(self.fd(), std::ptr::null_mut(), 0, libc::MSG_DONTWAIT) };
                    }
                    continue;
                };
                if flags & libc::MSG_PEEK == 0 {
                    count(asked, Count::DatagramsIn, 1);
                }
                named = resolver(asked);
                if named {
                    from[..asked.len()].copy_from_slice(asked);
                }
            }
            let n = n as usize;
            let mut fits = true;
            if let Some(r) = away {
                fits = r.scatter(&rest(to, *done), &piece[..n]);
            } else if !piece.is_empty() {
                let mut left = &piece[..n.min(piece.len())];
                for (at, len) in rest(to, *done) {
                    let (now, later) = left.split_at(len.min(left.len()));
                    unsafe { vm::store(at, now) };
                    left = later;
                }
            }
            if name.0 != 0 && name.1 != 0 {
                let from = to_guest(from[..(m.msg_namelen as usize).min(from.len())].to_vec());
                let len = (from.len() as u32).to_le_bytes();
                match away {
                    Some(r) => fits &= r.scatter(&[(name.0, from.len())], &from) && r.scatter(&[(name.1, 4)], &len),
                    None => {
                        unsafe { vm::store(name.0, &from) };
                        put(name.1, from.len() as u32);
                    }
                }
            }
            if let Some(b) = more {
                let list = unsafe { std::slice::from_raw_parts(beside.as_ptr().cast(), m.msg_controllen as usize) };
                let (list, whole) = ancillary::to_guest(list, b.w as usize, b.room, named);
                let cut = |bit: i32| m.msg_flags & bit != 0;
                let now = u32::from(cut(libc::MSG_TRUNC)) << 8 | u32::from(!whole || cut(libc::MSG_CTRUNC)) << 9;
                let (len, now) = ((list.len() as u32).to_le_bytes(), now.to_le_bytes());
                for (at, data) in [(b.list, &list[..]), (b.len, &len), (b.flags, &now)] {
                    match away {
                        _ if at == 0 || data.is_empty() => {}
                        Some(r) => fits &= r.scatter(&[(at, data.len())], data),
                        None => unsafe { vm::store(at, data) },
                    }
                }
            }
            if !fits {
                return Err(ACCESS_VIOLATION);
            }
            *done += n;
            if !*all || n == 0 || *done == total {
                let cut = m.msg_flags & libc::MSG_TRUNC != 0;
                return Ok((if cut { BUFFER_OVERFLOW } else { SUCCESS }, *done as u64, vec![]));
            }
        }
    }

    /// The next connection of which nobody knows yet.
    fn caller<'a>(&self, s: &'a mut State) -> Result<&'a mut Caller> {
        if s.phase != Phase::Listening {
            return Err(INVALID_PARAMETER);
        }
        if let Some(i) = s.callers.iter().position(|c| !c.told) {
            return Ok(&mut s.callers[i]);
        }
        let (fd, name) = loop {
            let (mut name, mut n) = (vec![0u8; 128], 128);
            let flags = libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
            let fd = checked(unsafe { libc::accept4(self.fd(), name.as_mut_ptr().cast(), &mut n, flags) })?;
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            name.truncate(n as usize);
            let (mut own, mut n) = (vec![0u8; 128], 128);
            checked(unsafe { libc::getsockname(fd.as_raw_fd(), own.as_mut_ptr().cast(), &mut n) })?;
            own.truncate(n as usize);
            if self.meet(s, Place::Accept, &name, Some(own)).is_ok() {
                count(&name, Count::Answers, 1);
                break (fd, name);
            }
            // Ends it at once, as if nobody had been there.
            let now = [1i32, 0];
            unsafe { libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_LINGER, now.as_ptr().cast(), 8) };
        };
        let number = s.number;
        s.number = s.number.wrapping_add(1);
        s.callers.push_back(Caller { number, fd, name: to_guest(name), told: false });
        s.callers.back_mut().ok_or(INVALID_PARAMETER)
    }

    /// Becomes the end of a connection that has come in.
    fn adopt(&self, c: &Caller) -> Result<()> {
        let mut s = self.state.lock();
        if s.phase != Phase::Idle || s.closed || self.fd.is_none() {
            return Err(INVALID_PARAMETER);
        }
        self.replace(&c.fd)?;
        // The filters are asked again, now about its own program.
        s.flow = Some((Place::Accept, to_host(&c.name)?));
        s.seen = u64::MAX;
        s.phase = Phase::Connected;
        s.since = Some(Instant::now());
        Ok(())
    }

    /// Gives the next connection to another socket. `None` if the call then waits there.
    fn pass(&self, s: &mut State, p: &Pass, r: &Arc<Request>) -> Result<Option<(Status, u64)>> {
        let number = self.caller(s)?.number;
        let i = s.callers.iter().position(|c| c.number == number).ok_or(INVALID_PARAMETER)?;
        p.to.adopt(&s.callers[i])?;
        let other = s.callers.remove(i).ok_or(INVALID_PARAMETER)?.name;
        let names = [p.form[0].field(&p.to.name(false)?, p.names[0]), p.form[1].field(&other, p.names[1])].concat();
        let at = p.at + p.first as u64;
        if r.mine() {
            unsafe { vm::store(at, &names) };
        } else if !r.scatter(&[(at, names.len())], &names) {
            return Err(ACCESS_VIOLATION);
        }
        if p.first == 0 {
            return Ok(Some((SUCCESS, 0)));
        }
        let mut t = Take::Data { to: vec![(p.at, p.first)], done: 0, flags: 0, all: false, name: (0, 0), more: None };
        let mut state = p.to.state.lock();
        match p.to.take(&mut state, &mut t, Some(r)) {
            Err(PENDING) => {
                state.takers.push_back((r.clone(), t));
                Ok(None)
            }
            e => e.map(|e| Some((e.0, e.1))),
        }
    }

    /// One attempt to send.
    fn give(&self, s: &mut State, g: &mut Give) -> End {
        if self.stream() && s.phase != Phase::Connected {
            return Err(INVALID_CONNECTION);
        }
        self.still(s)?;
        if !g.to.is_empty() && (s.outside || !near(&g.to)) && kernel().net.outside.load(Acquire) {
            // The peer is fixed, so that nobody else can answer.
            let to = std::mem::take(&mut g.to);
            if s.phase != Phase::Connected || !s.peers.last().is_some_and(|p| same(&p.0, &to)) {
                self.connect(s, &to)?;
            }
        } else if !g.to.is_empty() {
            self.meet(s, Place::Connect, &g.to, None)?;
        }
        let total: usize = g.from.iter().map(|b| b.1).sum();
        loop {
            let mut parts = match &g.kept {
                Some(k) => {
                    let k = &k[k.len() - (total - g.done)..];
                    vec![libc::iovec { iov_base: k.as_ptr() as *mut _, iov_len: k.len() }]
                }
                None => vectors(&rest(&g.from, g.done)),
            };
            let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
            if !g.to.is_empty() {
                m.msg_name = g.to.as_mut_ptr().cast();
                m.msg_namelen = g.to.len() as u32;
            }
            m.msg_iov = parts.as_mut_ptr();
            m.msg_iovlen = parts.len();
            if !g.beside.is_empty() {
                m.msg_control = g.beside.as_mut_ptr().cast();
                m.msg_controllen = g.beside.len() as _;
            }
            let flags = g.flags | libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
            g.done += match checked(unsafe { libc::sendmsg(self.fd(), &m, flags) } as i32) {
                Err(CONNECTION_REFUSED) if self.deaf(s) => continue,
                n => n? as usize,
            };
            if let (true, false, Some(p)) = (s.outside, self.stream(), s.peers.last()) {
                count(&p.0, Count::DatagramsOut, 1);
            }
            if g.done >= total || !self.stream() {
                return Ok((SUCCESS, g.done as u64, vec![]));
            }
        }
    }

    /// Carries on with what waits. By the thread that watches, after something has changed.
    fn go_on(&self) {
        let mut done = vec![];
        let mut guard = self.state.lock();
        let s = &mut *guard;
        if s.closed {
            return;
        }
        let end = |r: &Request, e: End| match e {
            Ok((status, info, data)) => r.settle(status, info, &data),
            Err(e) => r.settle(e, 0, &[]),
        };
        self.arrive(s);
        if s.phase != Phase::Connecting
            && let Some(r) = s.connector.take()
        {
            let ok = s.phase == Phase::Connected;
            end(&r, if ok { Ok((SUCCESS, 0, vec![])) } else { Err(s.failed) });
            done.push(r);
        }
        while let Some((r, mut t)) = s.takers.pop_front() {
            let e = match &t {
                Take::Pass(p) => match self.pass(s, p, &r) {
                    Ok(None) => continue,
                    e => e.map(|e| e.map_or((SUCCESS, 0, vec![]), |e| (e.0, e.1, vec![]))),
                },
                _ => self.take(s, &mut t, Some(&r)),
            };
            match e {
                Err(PENDING) => {
                    s.takers.push_front((r, t));
                    break;
                }
                e => end(&r, e),
            };
            done.push(r);
        }
        while let Some((r, mut g)) = s.givers.pop_front() {
            match self.give(s, &mut g) {
                Err(PENDING) => {
                    s.givers.push_front((r, g));
                    break;
                }
                e => end(&r, e),
            };
            done.push(r);
        }
        if !s.polls.is_empty() {
            let now = self.now(s);
            s.polls.retain(|p| p.look(self, now, &mut done));
        }
        let ring = self.tell(s);
        drop(guard);
        if ring {
            self.ring();
        }
        io::finish(done);
    }
}

/// The number of the service for which the calling thread works, which its process keeps there.
fn service() -> u32 {
    const SERVICE: u64 = 0x1720;
    let t = thread();
    if narrow::pointer() == 8 && t.teb != 0 { unsafe { read(t.teb + SERVICE) } } else { 0 }
}

/// What others may know of a socket. Addresses are in the guest's form.
#[derive(Clone, Debug, PartialEq)]
pub struct Seen {
    pub near: Vec<u8>,
    /// Empty if there is no other end.
    pub far: Vec<u8>,
    /// As in `MIB_TCP_STATE`; 0 for a socket for datagrams.
    pub state: u32,
    /// It is for version 6, and takes version 4 too.
    pub both: bool,
    pub pid: u32,
    pub born: u64,
    pub service: u32,
}
pub const LISTENS: u32 = 2;
const CALLS: u32 = 3;
const IS_UP: u32 = 5;

/// How the host says how far a connection is, as guests say it. None if it is over.
fn stage(host: u8) -> Option<u32> {
    // From established on: waiting for a call to be answered, both ends of a close, and listening.
    [IS_UP, CALLS, 4, 6, 7, 11, 0, 8, 10, LISTENS, 9].get(usize::from(host).checked_sub(1)?).copied().filter(|s| *s != 0)
}

/// The connections and who waits for some, or the sockets for datagrams that have a port.
pub fn seen(streams: bool) -> Vec<Seen> {
    // None of them may go while the list is locked.
    let all: Vec<_> = kernel().net.all.lock().values().filter_map(Weak::upgrade).collect();
    let wanted = if streams { (libc::SOCK_STREAM, libc::IPPROTO_TCP) } else { (libc::SOCK_DGRAM, libc::IPPROTO_UDP) };
    all.iter().filter(|s| s.kind[1] == wanted.0 && [0, wanted.1].contains(&s.kind[2])).flat_map(|s| s.seen()).map(Seen::plain).collect()
}

impl Seen {
    /// A socket for version 6 that speaks version 4 is one of version 4 for who looks at it.
    fn plain(self) -> Seen {
        let old = |name: &[u8]| -> Option<Vec<u8>> {
            const NEW: [u8; 2] = 23u16.to_le_bytes();
            let ip = name.get(8..24)?.strip_prefix(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF])?;
            (name[..2] == NEW).then(|| [&[2, 0], &name[2..4], ip, &[0; 8]].concat())
        };
        match old(&self.near) {
            Some(near) => Seen { near, far: old(&self.far).unwrap_or_default(), both: false, ..self },
            None => self,
        }
    }
}

impl Socket {
    /// With which other machine it speaks, and how many segments the host has received from there,
    /// sent there, and sent again.
    fn segments<'a>(&self, s: &'a State) -> Option<(&'a [u8], [u64; 3])> {
        let name = &s.peers.last().filter(|_| s.outside && self.stream())?.0;
        // By their places in `tcp_info`, which only grows at its end.
        let v = self.get(libc::IPPROTO_TCP, libc::TCP_INFO, 144).ok()?;
        let n = [140, 136, 100].map(|at| v.get(at..at + 4).map_or(0, |b| u32::from_ne_bytes(b.try_into().unwrap()).into()));
        Some((name, n))
    }
    fn seen(&self) -> Vec<Seen> {
        let mut s = self.state.lock();
        let Ok(near) = self.name(false) else { return vec![] };
        if s.closed || near[2..4] == [0, 0] {
            return vec![];
        }
        self.arrive(&mut s);
        let only = || self.get(libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 4).is_ok_and(|v| v != [0; 4]);
        let both = self.kind[0] == libc::AF_INET6 && !only();
        let far = self.name(true).ok().or_else(|| s.flow.as_ref().map(|f| to_guest(f.1.clone()))).unwrap_or_default();
        let one = Seen { near, far, state: 0, both, pid: self.owner.pid, born: self.born, service: self.service };
        if !self.stream() {
            return vec![one];
        }
        let state = match s.phase {
            Phase::Idle => None,
            Phase::Listening => Some(LISTENS),
            Phase::Connecting => Some(CALLS),
            Phase::Connected => self.get(libc::IPPROTO_TCP, libc::TCP_INFO, 1).map_or(Some(IS_UP), |v| stage(v[0])),
        };
        // Who has come in is connected, though nobody has looked yet.
        let waiting = s.callers.iter().map(|c| {
            let near = host_name(c.fd.as_raw_fd(), false).map_or(one.near.clone(), to_guest);
            Seen { near, far: c.name.clone(), state: IS_UP, both: false, ..one.clone() }
        });
        state.map(|state| Seen { state, ..one.clone() }).into_iter().chain(waiting).collect()
    }
}

/// The counts of a version of the protocol.
#[derive(Default, Debug, PartialEq)]
pub struct Totals {
    pub calls: u64,
    pub answers: u64,
    pub failures: u64,
    pub received: u64,
    pub sent: u64,
    pub repeated: u64,
    /// How many connections there are, and how many of them are open.
    pub connections: u32,
    pub open: u32,
    pub datagrams: [u64; 2],
    /// Sockets for datagrams that have a port.
    pub ports: u32,
}
pub fn totals(v6: bool) -> Totals {
    let of = |name: &[u8]| name.len() >= 16 && (address(name).len() == 16) == v6;
    let mut streams = vec![];
    for s in seen(true).into_iter().filter(|s| s.state != LISTENS) {
        streams.extend(of(&s.near).then_some(s.state));
    }
    let mut live = [0; 3];
    let all: Vec<_> = kernel().net.all.lock().values().filter_map(Weak::upgrade).collect();
    for s in all.iter().filter(|s| s.stream()) {
        let state = s.state.lock();
        if let Some((_, n)) = s.segments(&state).filter(|(name, _)| of(name)) {
            live.iter_mut().zip(n).for_each(|(all, n)| *all += n);
        }
    }
    let n = |what: Count| kernel().net.counts[usize::from(v6)][what as usize].load(Relaxed);
    Totals {
        calls: n(Count::Calls),
        answers: n(Count::Answers),
        failures: n(Count::Failures),
        received: n(Count::Received) + live[0],
        sent: n(Count::Sent) + live[1],
        repeated: n(Count::Repeated) + live[2],
        connections: streams.len() as u32,
        // Also those whose other end will send no more.
        open: streams.iter().filter(|s| [IS_UP, 8].contains(*s)).count() as u32,
        datagrams: [n(Count::DatagramsIn), n(Count::DatagramsOut)],
        ports: seen(false).iter().filter(|s| of(&s.near)).count() as u32,
    }
}

/// The last handle is gone.
pub fn closed(t: &mut Tables, socket: &Socket) {
    let mut done = vec![];
    let event = {
        let mut guard = socket.state.lock();
        let s = &mut *guard;
        s.closed = true;
        let waiting = s.takers.drain(..).map(|t| t.0).chain(s.givers.drain(..).map(|g| g.0));
        let waiting = waiting.chain(s.patient.drain(..)).chain(s.connector.take());
        for r in waiting {
            r.settle(CANCELLED, 0, &[]);
            done.push(r);
        }
        for p in s.polls.drain(..) {
            p.look(socket, (LOCAL_CLOSE, SUCCESS), &mut done);
        }
        s.callers.clear();
        if s.phase == Phase::Connecting {
            socket.arrive(s);
        }
        if let (Phase::Connecting, Some(f)) = (&s.phase, &s.flow) {
            count(&f.1, Count::Failures, 1);
        }
        if let Some((name, n)) = socket.segments(s) {
            [Count::Received, Count::Sent, Count::Repeated].into_iter().zip(n).for_each(|(what, n)| count(name, what, n));
        }
        socket.shut();
        s.event.take()
    };
    for r in done {
        io::finish_in(t, &r);
    }
    if let Some(e) = event {
        t.unref(e);
    }
}

/// Whether the host's way to `to` leads to a single other machine, not to itself or to all. To
/// be called in the host's namespace.
fn other_machine(to: &[u8]) -> std::result::Result<(), i32> {
    let s = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
    if s < 0 {
        return Err(errno());
    }
    let s = unsafe { OwnedFd::from_raw_fd(s) };
    let to = address(to);
    let family = if to.len() == 4 { libc::AF_INET } else { libc::AF_INET6 };
    // Asks for the route: the head, a rtmsg, and the attribute with the address.
    let size = 16 + 12 + 4 + to.len() as u32;
    let b = super::Blob::default().d(size).w(libc::RTM_GETROUTE).w(libc::NLM_F_REQUEST as u16).d(1).d(0);
    let b = b.b(family as u8).b(8 * to.len() as u8).zero(10).w(4 + to.len() as u16).w(libc::RTA_DST);
    let b = [&b.0[..], to].concat();
    let mut answer = [0u8; 1024];
    let n = unsafe {
        libc::send(s.as_raw_fd(), b.as_ptr().cast(), b.len(), 0);
        libc::recv(s.as_raw_fd(), answer.as_mut_ptr().cast(), answer.len(), 0)
    };
    match u16::from_le_bytes([answer[4], answer[5]]) {
        libc::RTM_NEWROUTE if n > 23 && answer[23] == libc::RTN_UNICAST => Ok(()),
        _ => Err(libc::ENETUNREACH),
    }
}

/// Makes sure that `to` is another machine, and gives a socket of the host's namespace for it.
pub fn outside(kind: Option<[i32; 3]>, to: &[u8]) -> Result<Option<OwnedFd>> {
    let ask = Arc::new(Ask { kind, to: to.to_vec(), answer: AtomicI32::new(NOT_YET), bell: Bell::default() });
    let net = &kernel().net;
    net.asks.lock().push(ask.clone());
    net.bell.ring();
    loop {
        let n = ask.bell.count();
        match ask.answer.load(Acquire) {
            NOT_YET => ask.bell.sleep(n, None),
            e if e < 0 => return Err(failure(-e)),
            ALLOWED => return Ok(None),
            fd => return Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) })),
        };
    }
}

/// Has the thread that watches sockets look at a descriptor of [`echo`].
pub fn watch(fd: i32, number: u64, events: i32) -> Result<()> {
    let mut e = libc::epoll_event { events: events as u32, u64: number };
    let epoll = kernel().net.epoll.load(Acquire);
    checked(unsafe { libc::epoll_ctl(epoll, libc::EPOLL_CTL_ADD, fd, &mut e) }).map(|_| ())
}

/// Gives the loopback interface the addresses of the adapter, each without its network: what is
/// sent there stays among the guests. Those that it had before go.
fn own(net: &Net, old: Option<&Adapter>, new: Option<&Adapter>) -> Result<()> {
    let [s4, s6] = [0, 1].map(|i| net.inside[i].load(Acquire));
    let mut r: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, from) in r.ifr_name.iter_mut().zip(b"lo:1") {
        *to = *from as _;
    }
    let v4 = |a: Option<&Adapter>| a.map(|a| a.v4.0);
    let set = match v4(new) {
        Some(ip) if v4(old) != v4(new) => &[(libc::SIOCSIFADDR, ip), (libc::SIOCSIFNETMASK, [255; 4])][..],
        None if old.is_some() => {
            // The name goes with the address.
            r.ifr_ifru.ifru_flags = 0;
            checked(unsafe { libc::ioctl(s4, libc::SIOCSIFFLAGS as _, &r) })?;
            &[]
        }
        _ => &[],
    };
    for &(code, ip) in set {
        let name = [&(libc::AF_INET as u16).to_ne_bytes()[..], &[0; 2], &ip, &[0; 8]].concat();
        unsafe { std::ptr::copy_nonoverlapping(name.as_ptr(), (&raw mut r.ifr_ifru).cast(), name.len()) };
        checked(unsafe { libc::ioctl(s4, code as _, &r) })?;
    }
    let v6 = |a: Option<&Adapter>| a.map_or(vec![], |a| a.v6.iter().map(|a| a.0).collect());
    let (old, new): (Vec<_>, Vec<_>) = (v6(old), v6(new));
    let gone = old.iter().filter(|a| !new.contains(a)).map(|a| (SIOCDIFADDR, a));
    let more = new.iter().filter(|a| !old.contains(a)).map(|a| (libc::SIOCSIFADDR, a));
    for (code, ip) in gone.chain(more) {
        // The address, the length of its network's part, and the interface, which is the first.
        let r = [&ip[..], &128u32.to_ne_bytes(), &1i32.to_ne_bytes()].concat();
        checked(unsafe { libc::ioctl(s6, code as _, r.as_ptr()) })?;
    }
    Ok(())
}
const SIOCDIFADDR: libc::c_ulong = 0x8936;

/// Has the host tell of changes of its interfaces, addresses and routes. In its namespace.
fn listen() -> Result<i32> {
    let kind = libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    let s = checked(unsafe { libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_ROUTE) })?;
    let s = unsafe { OwnedFd::from_raw_fd(s) };
    let mut a: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    a.nl_family = libc::AF_NETLINK as _;
    let addresses = libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR;
    a.nl_groups = (libc::RTMGRP_LINK | addresses | libc::RTMGRP_IPV4_ROUTE | libc::RTMGRP_IPV6_ROUTE) as u32;
    checked(unsafe { libc::bind(s.as_raw_fd(), (&raw const a).cast(), size_of_val(&a) as u32) })?;
    Ok(s.into_raw_fd())
}
/// The number of that one for the thread that watches sockets. What it says does not matter: the
/// whole is looked at again, also if there was more than it could keep.
const HOST: u64 = u64::MAX;
fn host_has_changed(net: &Net) {
    let mut b = [0u8; 8192];
    loop {
        let n = unsafe { libc::recv(net.host.load(Acquire), b.as_mut_ptr().cast(), b.len(), libc::MSG_TRUNC) };
        if n <= 0 && !matches!(errno(), libc::ENOBUFS | libc::EINTR) {
            break;
        }
    }
    net.moved.store(true, Release);
    net.bell.ring();
}
/// How long the host is left alone after the first of several changes, which often come together.
const SETTLES: Duration = Duration::from_millis(100);

/// Has the guests' network follow the host's. By the thread that is in its namespace.
fn follow(net: &Net) {
    let Some(how) = adapter::again() else { return };
    let [old, new] = how.map(|a| Some(a).filter(|a| a.on));
    note!("the network adapter changes from {:?} to {:?}", how[0], how[1]);
    if let Err(e) = own(net, old, new) {
        gap!("guests cannot have the host's new addresses as their own: {e:#x}");
    }
    super::registry::network_changed(how);
    super::nsi::changed(how);
    let all: Vec<_> = net.all.lock().values().filter_map(Weak::upgrade).collect();
    for s in all {
        let other = match s.kind[0] {
            libc::AF_INET => old.map(|a| a.v4) != new.map(|a| a.v4),
            _ => old.map(|a| &a.v6) != new.map(|a| &a.v6),
        };
        if other {
            s.addresses_changed();
        }
    }
}

/// Has the right to make a network namespace, which the host gives to who is in a user namespace of his own.
/// Its only user is the one there was. To be called before there is another thread. False if there is none:
/// root needs none, and some hosts do not let one have both. Then nothing has changed.
pub fn user_namespace() -> bool {
    let (user, group) = unsafe { (libc::geteuid(), libc::getegid()) };
    if user == 0 {
        return false;
    }
    let enter = || -> std::io::Result<()> {
        if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        std::fs::write("/proc/self/setgroups", "deny")?;
        std::fs::write("/proc/self/uid_map", format!("{user} {user} 1"))?;
        std::fs::write("/proc/self/gid_map", format!("{group} {group} 1"))
    };
    // Some hosts let one in and then refuse the rest, and there is no way back. Another process finds out.
    let works = unsafe {
        match libc::fork() {
            0 => libc::_exit(!(enter().is_ok() && loopback().is_ok()) as i32),
            child => {
                let mut status = -1;
                child > 0 && libc::waitpid(child, &mut status, 0) == child && status == 0
            }
        }
    };
    works && enter().inspect_err(|e| gap!("the host refuses now what it let another process do: {e}")).is_ok()
}
/// Goes to a network namespace with nothing but the loopback interface, and gives a socket in it.
fn loopback() -> Result<OwnedFd> {
    checked(unsafe { libc::unshare(libc::CLONE_NEWNET) })?;
    let s = checked(unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) })?;
    let s = unsafe { OwnedFd::from_raw_fd(s) };
    let mut r: libc::ifreq = unsafe { std::mem::zeroed() };
    r.ifr_name[0] = b'l' as _;
    r.ifr_name[1] = b'o' as _;
    r.ifr_ifru.ifru_flags = libc::IFF_UP as _;
    checked(unsafe { libc::ioctl(s.as_raw_fd(), libc::SIOCSIFFLAGS as _, &r) })?;
    Ok(s)
}
/// Gives up all that a user namespace allows but what has to do with the network, such as to write to files
/// that are read-only.
fn keep_network_only() {
    const VERSION_3: u32 = 0x2008_0522;
    // Ports below 1024, interfaces, and raw sockets.
    let all = 1u32 << 10 | 1 << 12 | 1 << 13;
    // What counts, what may count, and what programs started get; then the same for the numbers from 32.
    let (head, sets) = ([VERSION_3, 0], [all, all, 0, 0, 0, 0]);
    if unsafe { libc::syscall(libc::SYS_capset, head.as_ptr(), sets.as_ptr()) } != 0 {
        gap!("the rights of the user namespace stay: {}", std::io::Error::last_os_error());
    }
}

/// To be called by the first thread before there are others, whose namespace it decides.
/// `reach`: guests may speak to other machines. `own`: there is a user namespace for it.
pub fn prepare(reach: bool, own: bool) {
    let net = &kernel().net;
    if reach {
        // This thread stays where it is.
        if adapter().is_some() {
            match listen() {
                Ok(s) => net.host.store(s, Release),
                Err(e) => gap!("what changes in the host's network is not seen: {e:#x}"),
            }
            // What has happened since it was found. Nobody has seen it yet.
            adapter::again();
        }
        let made = host_thread(1 << 20, move || {
            if own {
                keep_network_only();
            }
            let net = &kernel().net;
            let mut due = None;
            loop {
                let n = net.bell.count();
                if net.moved.swap(false, AcqRel) {
                    due = due.or(Some(Instant::now() + SETTLES));
                }
                if due.take_if(|d| *d <= Instant::now()).is_some() {
                    follow(net);
                }
                for a in std::mem::take(&mut *net.asks.lock()) {
                    let fd = match (if resolver(&a.to) { Ok(()) } else { other_machine(&a.to) }, a.kind) {
                        (Err(e), _) => -e,
                        (_, None) => ALLOWED,
                        (_, Some([f, k, p])) => {
                            let fd = unsafe { libc::socket(f, k | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, p) };
                            if fd < 0 { -errno() } else { fd }
                        }
                    };
                    a.answer.store(fd, Release);
                    a.bell.ring();
                }
                net.bell.sleep(n, due);
            }
        });
        net.outside.store(made, Release);
    }
    let up = || -> Result<i32> {
        let s = loopback()?;
        if adapter().is_some() {
            let s6 = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
            net.inside[1].store(s6, Release);
            net.inside[0].store(s.into_raw_fd(), Release);
            self::own(net, None, connected())?;
        }
        let mut six: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        six.sin6_family = libc::AF_INET6 as _;
        six.sin6_addr.s6_addr[15] = 1;
        let t = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if t >= 0 {
            let t = unsafe { OwnedFd::from_raw_fd(t) };
            let has = unsafe { libc::bind(t.as_raw_fd(), (&raw const six).cast(), size_of_val(&six) as u32) } == 0;
            adapter::LOOPBACK_6.store(has, Release);
        }
        net.nothing.store(nothing()?, Release);
        checked(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })
    };
    let up = up();
    if own {
        keep_network_only();
    }
    match up {
        Ok(fd) => {
            net.epoll.store(fd, Release);
            let host = net.host.load(Acquire);
            if host >= 0
                && let Err(e) = watch(host, HOST, libc::EPOLLIN)
            {
                gap!("what changes in the host's network is not seen: {e:#x}");
            }
        }
        Err(e) => {
            gap!("no sockets: the host gives no network namespace ({e:#x})");
            return;
        }
    }
    host_thread(1 << 20, || {
        let net = &kernel().net;
        let mut all: [libc::epoll_event; 64] = unsafe { std::mem::zeroed() };
        loop {
            let n = unsafe { libc::epoll_wait(net.epoll.load(Acquire), all.as_mut_ptr(), 64, -1) };
            for e in &all[..n.max(0) as usize] {
                let id = e.u64;
                if id == HOST {
                    host_has_changed(net);
                    continue;
                }
                if id & echo::MARK != 0 {
                    echo::ready(id);
                    continue;
                }
                let socket = net.all.lock().get(&id).and_then(Weak::upgrade);
                if let Some(s) = socket {
                    s.go_on();
                }
            }
            super::firewall::deliver();
        }
    });
}

/// NtCreateFile; `None` if the name is not one of this device. The kind of socket is in an
/// extended attribute.
pub fn open(cx: &mut Cx, options: u32, (ea, len): (u64, u32)) -> Result<Option<Status>> {
    let a = Attributes::read(cx.a(2));
    let name = a.name.to_ascii_lowercase();
    if a.root != 0 || !(name == r"\device\afd" || name.starts_with(r"\device\afd\")) {
        return Ok(None);
    }
    if kernel().net.epoll.load(Acquire) < 0 {
        return Err(OBJECT_NAME_NOT_FOUND);
    }
    let has = super::device_security::admit(&a.name, cx.d(1))?;
    let kind = if ea != 0 && len >= 0x30 && name == r"\device\afd\endpoint" {
        // The attribute's head and name, flags, a group, then the kind.
        let [f, k, p]: [u32; 3] = unsafe { read(ea + 0x20) };
        note!("socket of family {f} type {k} protocol {p}");
        let host = match (f, k) {
            (2, 1..=3) => libc::AF_INET,
            (23, 1..=3) => libc::AF_INET6,
            _ => {
                gap!("socket of family {f} type {k} protocol {p}");
                return Err(NOT_SUPPORTED);
            }
        };
        Some([host, k as i32, p as i32])
    } else {
        None
    };
    let socket = Socket::new(kind, options)?;
    let flags = Attributes::read(cx.a(2)).handle();
    cx.put(0, ob::create_as(Object::Socket(socket), None, has, flags)?.0);
    put(cx.a(3), [0u64, 0]);
    Ok(Some(SUCCESS))
}

fn socket(h: u64) -> Result<Arc<Socket>> {
    match ob::get(h)? {
        Object::Socket(s) => Ok(s),
        _ => Err(INVALID_HANDLE),
    }
}

/// Runs a call that takes something, at once or later.
fn take(cx: &mut Cx, c: Call, s: &Arc<Socket>, t: Take, room: (u64, usize), may_wait: bool) -> Result<Status> {
    let t = RefCell::new(t);
    let kind = if matches!(*t.borrow(), Take::Caller) { ACCEPT } else { RECEIVE | EXPEDITED };
    let result = c.run(cx, s.clone(), room, (None, false), |r| {
        let mut state = s.state.lock();
        let t = &mut *t.borrow_mut();
        // Who waits already comes first.
        let e = if state.takers.is_empty() { s.take(&mut state, t, None) } else { Err(PENDING) };
        match (e, r) {
            (Ok((status, n, data)), _) => {
                unsafe { vm::store(room.0, &data) };
                Ok((status, n))
            }
            (Err(PENDING), _) if !may_wait && !state.blocks => match t {
                Take::Data { done: n @ 1.., .. } => Ok((SUCCESS, *n as u64)),
                _ => Err(DEVICE_NOT_READY),
            },
            (Err(PENDING), Some(r)) => {
                state.takers.push_back((r.clone(), t.clone()));
                Err(PENDING)
            }
            (Err(e), _) => Err(e),
        }
    });
    s.again(kind);
    result
}

/// Has the next connection go to another socket, at once or later.
fn pass(cx: &mut Cx, c: Call, s: &Arc<Socket>, p: Arc<Pass>, room: (u64, usize)) -> Result<Status> {
    let result = c.run(cx, Arc::new(Passing(s.clone(), p.to.clone())), room, (None, false), |r| {
        let Some(r) = r else { return Err(PENDING) };
        let mut state = s.state.lock();
        if state.phase != Phase::Listening {
            return Err(INVALID_PARAMETER);
        }
        let e = if state.takers.is_empty() { s.pass(&mut state, &p, r) } else { Err(PENDING) };
        match e {
            Ok(Some(e)) => Ok(e),
            Ok(None) => Err(PENDING),
            Err(PENDING) => {
                state.takers.push_back((r.clone(), Take::Pass(p.clone())));
                Err(PENDING)
            }
            Err(e) => Err(e),
        }
    });
    s.again(ACCEPT);
    result
}

fn give(cx: &mut Cx, c: Call, s: &Arc<Socket>, g: Give, may_wait: bool) -> Result<Status> {
    let g = RefCell::new(g);
    let waits = Cell::new(false);
    let result = c.run(cx, s.clone(), (0, 0), (None, false), |r| {
        let mut state = s.state.lock();
        let g = &mut *g.borrow_mut();
        let e = if state.givers.is_empty() { s.give(&mut state, g) } else { Err(PENDING) };
        match (e, r) {
            (Ok((status, n, _)), _) => Ok((status, n)),
            (Err(PENDING), _) if !may_wait && !state.blocks => {
                waits.set(true);
                if g.done > 0 { Ok((SUCCESS, g.done as u64)) } else { Err(DEVICE_NOT_READY) }
            }
            (Err(PENDING), Some(r)) => {
                let mut kept = vec![];
                for (at, n) in rest(&g.from, g.done) {
                    kept.extend_from_slice(unsafe { vm::slice(at, n) });
                }
                g.kept = Some(kept);
                state.givers.push_back((r.clone(), g.clone()));
                Err(PENDING)
            }
            (Err(e), _) => Err(e),
        }
    });
    if waits.get() {
        s.again(SEND);
    }
    result
}

fn connect(cx: &mut Cx, c: Call, s: &Arc<Socket>, to: Vec<u8>) -> Result<Status> {
    let begun = Cell::new(false);
    let ended = Cell::new(None);
    let status = c.run(cx, s.clone(), (0, 0), (None, false), |r| {
        let mut state = s.state.lock();
        if !begun.replace(true) {
            s.connect(&mut state, &to)?;
        }
        // An attempt is never over within the call, however near the other end is. Programs
        // that want no completion for what ends at once wait for this one.
        let Some(r) = r else { return Err(PENDING) };
        s.arrive(&mut state);
        let status = match state.phase {
            Phase::Connecting => {
                state.connector = Some(r.clone());
                return Err(PENDING);
            }
            Phase::Connected => SUCCESS,
            _ => state.failed,
        };
        if r.waits {
            return if status == SUCCESS { Ok((SUCCESS, 0)) } else { Err(status) };
        }
        r.settle(status, 0, &[]);
        ended.set(Some(r.clone()));
        Err(PENDING)
    });
    io::finish(ended.take().into_iter().collect());
    status
}

/// Waits for something to happen to one of several sockets.
fn poll(cx: &mut Cx, c: Call, input: u64, given: usize, out: (u64, usize)) -> Result<Status> {
    if given < 16 || out.1 < 16 {
        return Err(INVALID_PARAMETER);
    }
    let w = narrow::pointer();
    let head: [u64; 2] = unsafe { read(input) };
    let count = head[1] as u32 as usize;
    let size = w as usize + 8;
    if given.min(out.1) < 16 + size * count {
        return Err(INVALID_PARAMETER);
    }
    let all = (0..count)
        .map(|i| {
            let at = input + (16 + size * i) as u64;
            let (handle, mask): (u64, u32) = unsafe { (word(at, w), read(at + w)) };
            Ok((socket(handle)?, handle, mask))
        })
        .collect::<Result<Vec<_>>>()?;
    // Times are in units of 100 ns; those below zero count from now.
    let until = match head[0] as i64 {
        i64::MAX => None,
        t if t <= 0 => Instant::now().checked_add(Duration::from_nanos(t.unsigned_abs().saturating_mul(100))),
        t => {
            let now = crate::fs::nt_time(std::time::SystemTime::now()) as i64;
            Instant::now().checked_add(Duration::from_nanos((t - now).max(0) as u64 * 100))
        }
    };
    let answer = |list: &[(u64, u32, Status)], status| {
        let a = Poll::answer(head, w, list);
        unsafe { vm::store(out.0, &a) };
        Ok((status, a.len() as u64))
    };
    let p = Arc::new(Poll {
        all: all.iter().map(|e| (e.0.id, e.1, e.2)).collect(),
        request: OnceLock::new(),
        head,
        w,
        done: AtomicBool::new(false),
    });
    c.run(cx, p.clone(), out, (until, false), |r| {
        let Some(r) = r else {
            let mut list = vec![];
            for (s, handle, mask) in &all {
                let mut state = s.state.lock();
                s.arrive(&mut state);
                let now = s.now(&state);
                if now.0 & mask != 0 {
                    list.push((*handle, now.0 & mask, now.1));
                }
            }
            return match () {
                _ if !list.is_empty() => answer(&list, SUCCESS),
                _ if head[0] == 0 => answer(&[], TIMEOUT),
                _ => Err(PENDING),
            };
        };
        let _ = p.request.set(Arc::downgrade(r));
        for (s, handle, mask) in &all {
            let mut state = s.state.lock();
            state.polls.retain(|p| !p.done.load(Acquire));
            let now = s.now(&state);
            if now.0 & mask != 0 {
                // Unless another socket was faster.
                if p.done.swap(true, AcqRel) {
                    break;
                }
                return answer(&[(*handle, now.0 & mask, now.1)], SUCCESS);
            }
            state.polls.push(p.clone());
        }
        Err(PENDING)
    })
}

/// Sets or reads an option of the host's socket.
fn option_call(s: &Socket, op: u32, (level, name): (u32, u32), value: (u64, usize), out: (u64, usize)) -> Result<(Status, u64)> {
    let host = option(level, name);
    if op == 1 {
        let v = unsafe { vm::slice(value.0, value.1) };
        let Some((l, n)) = host else {
            // Whether others may use the same address, which the host's sockets never allow
            // unasked, and ways to pick a port, which are the host's business: at random, more
            // than one for an address, shared by connections to different places.
            if level == 0xFFFF && matches!(name, 0xFFFF_FFFB | 0x3005..=0x3007) {
                return Ok((SUCCESS, 0));
            }
            // Over which interface it is to send, for version 4 in the order of the network. There
            // is one to others, and the way decides between that and the loopback interface.
            if let (0 | 41, 31, [a, b, c, d]) = (level, name, v) {
                let n = u32::from_le_bytes(if level == 0 { [*d, *c, *b, *a] } else { [*a, *b, *c, *d] });
                let there = n <= 1 || n == adapter::INDEX && adapter().is_some();
                return if there { Ok((SUCCESS, 0)) } else { Err(INVALID_ADDRESS_COMPONENT) };
            }
            gap!("socket option {level:#x} {name:#x}");
            return Err(NOT_SUPPORTED);
        };
        let word = match value.1 {
            0 => 0,
            1..4 => v[0].into(),
            _ => u32::from_le_bytes(v[..4].try_into().unwrap()),
        };
        let v = match (l, n) {
            // Two short numbers there, two long ones here.
            (libc::SOL_SOCKET, libc::SO_LINGER) => {
                [(word & 0xFFFF).to_le_bytes(), (word >> 16).to_le_bytes()].concat()
            }
            // The sense of it is the other way round, and it has more than two values.
            (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER) => {
                let how = if word != 0 { libc::IP_PMTUDISC_DO } else { libc::IP_PMTUDISC_DONT };
                how.to_le_bytes().to_vec()
            }
            _ if value.1 > 4 => v.to_vec(),
            _ => word.to_le_bytes().to_vec(),
        };
        let mut state = s.state.lock();
        s.set(l, n, &v)?;
        state.options.retain(|o| (o.0, o.1) != (l, n));
        state.options.push((l, n, v));
        return Ok((SUCCESS, 0));
    }
    let Some((l, n)) = host else {
        gap!("socket option {level:#x} {name:#x} is asked for");
        return Err(NOT_SUPPORTED);
    };
    let v = s.get(l, n, 8)?;
    let mut word = u32::from_ne_bytes(v[..4].try_into().unwrap());
    match (l, n) {
        (libc::SOL_SOCKET, libc::SO_LINGER) => word |= u32::from_ne_bytes(v[4..8].try_into().unwrap()) << 16,
        (libc::SOL_SOCKET, libc::SO_ERROR) => word = if word == 0 { 0 } else { failure(word as i32) },
        (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER) => word = u32::from(word == libc::IP_PMTUDISC_DO as u32),
        _ => {}
    }
    let len = out.1.min(4);
    unsafe { vm::store(out.0, &word.to_le_bytes()[..len]) };
    Ok((SUCCESS, len as u64))
}

/// WSAIoctl.
fn control_call(s: &Socket, code: u32, value: (u64, usize), out: (u64, usize)) -> Result<(Status, u64)> {
    match code {
        // How many bytes can be received.
        0x4004_667F if out.1 >= 4 => {
            let mut n = 0i32;
            checked(unsafe { libc::ioctl(s.fd(), libc::FIONREAD as _, &mut n) })?;
            put(out.0, n);
            Ok((SUCCESS, 4))
        }
        // Probes of an idle connection: whether, after how long, how often, in milliseconds.
        0x9800_0004 if value.1 >= 12 => {
            let [on, idle, every]: [u32; 3] = unsafe { read(value.0) };
            let seconds = |ms: u32| ms.div_ceil(1000).clamp(1, 32767).to_ne_bytes();
            s.set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, &u32::from(on != 0).to_ne_bytes())?;
            if on != 0 {
                s.set(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, &seconds(idle))?;
                s.set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, &seconds(every))?;
            }
            Ok((SUCCESS, 0))
        }
        // A short way for connections within the machine, which the host takes anyway.
        0x9800_0010 => Ok((SUCCESS, 0)),
        // How long to wait for an answer to the first packet, which the host knows better, and
        // how often to send it again: -1 for the usual number, -2 for never, of which once comes
        // nearest.
        0x9800_0011 if value.1 >= 4 => {
            let [_, _, again, _]: [u8; 4] = unsafe { read(value.0) };
            let again = if again == 0xFE { 1 } else { again };
            if (1..128).contains(&again) {
                s.set(libc::IPPROTO_TCP, libc::TCP_SYNCNT, &u32::from(again).to_ne_bytes())?;
            }
            Ok((SUCCESS, 0))
        }
        // The socket is to tell which packets wake the machine. It does not sleep.
        0x9800_0012 => Ok((SUCCESS, 0)),
        // Sorts addresses by how well they are reached. All that can be are equally near.
        0xC800_0019 if out.1 >= value.1 => answer(out, &bytes(value)),
        _ => {
            // RPC takes this, and no other error, for a system that does not know the code.
            gap!("socket control {code:#x}, {} bytes in, {} out", value.1, out.1);
            Err(INVALID_PARAMETER)
        }
    }
}

/// NtReadFile and NtWriteFile.
pub fn transfer(cx: &mut Cx, c: Call, s: &Arc<Socket>, write: bool) -> Result<Status> {
    let data = vec![(cx.a(5), cx.d(6) as usize)];
    if write {
        return give(cx, c, s, Give { from: data, kept: None, done: 0, flags: 0, to: vec![], beside: vec![] }, true);
    }
    take(cx, c, s, Take::Data { to: data, done: 0, flags: 0, all: false, name: (0, 0), more: None }, (0, 0), true)
}

fn bytes((at, len): (u64, usize)) -> Vec<u8> {
    unsafe { vm::bytes(at, len) }
}
/// Gives as much of an answer as there is room for.
fn answer(out: (u64, usize), data: &[u8]) -> Result<(Status, u64)> {
    let n = data.len().min(out.1);
    unsafe { vm::store(out.0, &data[..n]) };
    Ok((if n < data.len() { BUFFER_OVERFLOW } else { SUCCESS }, n as u64))
}

/// NtDeviceIoControlFile.
pub fn control(cx: &mut Cx, s: &Arc<Socket>) -> Result<Status> {
    let code = cx.d(5);
    let (input, out) = ((cx.a(6), cx.d(7) as usize), (cx.a(8), cx.d(9) as usize));
    let c = io::begin(cx)?;
    let w = narrow::pointer();
    let need = |n: u64| if (input.1 as u64) < n { Err(INVALID_PARAMETER) } else { Ok(()) };
    note!("socket {} call {code:#x}", s.id);
    match code {
        0x12007 | 0x120C7 => {
            // After room for other handles; or as a list of one address, and then the output
            // buffer has the first data to send.
            let at = if code == 0x12007 { 3 * w } else { 0xA };
            need(at + 2)?;
            let to = to_host(&bytes((input.0 + at, input.1 - at as usize)))?;
            // A file that only carries the call names the socket.
            let s = match s.fd {
                Some(_) => s.clone(),
                None => socket(unsafe { word(input.0 + 2 * w, w) })?,
            };
            if code == 0x120C7 && out.1 != 0 {
                gap!("connecting and sending {} bytes in one call", out.1);
                return c.end(cx, Err(NOT_SUPPORTED));
            }
            return connect(cx, c, &s, to);
        }
        0x12024 => return poll(cx, c, input.0, input.1, out),
        _ if s.fd.is_none() => {
            gap!("socket call {code:#x} on a file that is no socket");
            return c.end(cx, Err(INVALID_DEVICE_REQUEST));
        }
        0x1200C => {
            if out.1 < 4 + if s.kind[0] == libc::AF_INET { 16 } else { 28 } {
                return c.end(cx, Err(BUFFER_TOO_SMALL));
            }
            return take(cx, c, s, Take::Caller, out, false);
        }
        0x12083 => {
            need(2 * w + 12)?;
            let to = socket(unsafe { word(input.0 + w, w) })?;
            let [first, near, far]: [u32; 3] = unsafe { read(input.0 + 2 * w) };
            let (first, names) = (first as usize, [near as usize, far as usize]);
            let least = if s.kind[0] == libc::AF_INET { 16 } else { 28 };
            let plain = unsafe { read::<u8>(input.0 + 1) } != 0;
            let form = if plain { [Form::Plain; 2] } else { [Form::Listed(4), Form::Listed(0)] };
            if names.iter().zip(form).any(|(n, f)| *n < least + f.more()) || out.1 < first + names[0] + names[1] {
                return c.end(cx, Err(BUFFER_TOO_SMALL));
            }
            return pass(cx, c, s, Pass::new(to, out.0, first, names, form)?, out);
        }
        // Tells when the addresses of the machine change. A socket that does not
        // wait is told so at once, unless the call is one for later.
        0x120B4 => {
            need(2 * w + 12)?;
            let later = unsafe { read::<u32>(input.0 + 2 * w + 8) } & 2 != 0;
            let mut state = s.state.lock();
            if !later && !state.blocks {
                state.curious = true;
                return Err(DEVICE_NOT_READY);
            }
            drop(state);
            return c.run(cx, s.clone(), (0, 0), (None, false), |r| {
                s.state.lock().patient.extend(r.cloned());
                Err(PENDING)
            });
        }
        0x12017 | 0x1201B | 0x120CF => {
            let names = 2 * w + 8;
            need(names + [(0x12017, 0), (0x1201B, 2 * w), (0x120CF, 5 * w)].iter().find(|n| n.0 == code).map_or(0, |n| n.1))?;
            let [how, flags]: [u32; 2] = unsafe { read(input.0 + w + 4) };
            let name = if code != 0x12017 { unsafe { (word(input.0 + names, w), word(input.0 + names + w, w)) } } else { (0, 0) };
            let mut host = if flags & 0x40 != 0 { libc::MSG_OOB } else { 0 };
            if flags & 0x80 != 0 {
                host |= libc::MSG_PEEK;
            }
            let all = flags & 0x4000 != 0 && s.stream();
            // After the name: a list of what else there is, its length, and flags.
            let more = (code == 0x120CF).then(|| unsafe {
                let [list, len, flags] = [2, 3, 4].map(|i| word(input.0 + names + i * w, w));
                let room = if list == 0 || len == 0 { 0 } else { read::<u32>(len) as usize };
                More { list, len, room, flags, w }
            });
            let t = Take::Data { to: buffers(input.0, w)?, done: 0, flags: host, all, name, more };
            return take(cx, c, s, t, (0, 0), how & OVERLAPPED != 0);
        }
        0x1201F | 0x12023 => {
            // The place for the address is the last of many things.
            let last = 10 * w + 8;
            need(if code == 0x1201F { 2 * w + 8 } else { last + 2 * w })?;
            let [how, flags]: [u32; 2] = unsafe { read(input.0 + w + 4) };
            let (to, flags) = if code == 0x12023 {
                let (len, at): (u32, u64) = unsafe { (read(input.0 + last), word(input.0 + last + w, w)) };
                (if len == 0 { vec![] } else { to_host(&bytes((at, len as usize)))? }, 0)
            } else {
                (vec![], if flags & 0x20 != 0 { libc::MSG_OOB } else { 0 })
            };
            let g = Give { from: buffers(input.0, w)?, kept: None, done: 0, flags, to, beside: vec![] };
            return give(cx, c, s, g, how & OVERLAPPED != 0);
        }
        0x120D3 => {
            let names = 2 * w + 8;
            need(names + 4 * w)?;
            let how: u32 = unsafe { read(input.0 + w + 4) };
            let [name, beside] = [0, 2].map(|i| unsafe {
                (word(input.0 + names + i * w, w), read::<u32>(input.0 + names + (i + 1) * w) as usize)
            });
            let to = if name.1 == 0 { vec![] } else { to_host(&bytes(name))? };
            let own = |a: &[u8]| a.iter().all(|b| *b == 0) || here(a);
            let beside = ancillary::to_host(&bytes(beside), w as usize, own)?;
            let g = Give { from: buffers(input.0, w)?, kept: None, done: 0, flags: 0, to, beside };
            return give(cx, c, s, g, how & OVERLAPPED != 0);
        }
        _ => {}
    }
    let result = at_once(cx, s, code, input, out);
    c.end(cx, result)
}

/// The calls that never wait.
fn at_once(cx: &mut Cx, s: &Arc<Socket>, code: u32, input: (u64, usize), out: (u64, usize)) -> Result<(Status, u64)> {
    let w = narrow::pointer();
    let need = |n: u64| if (input.1 as u64) < n { Err(INVALID_PARAMETER) } else { Ok(()) };
    let done = Ok((SUCCESS, 0));
    match code {
        // Takes an address, and tells which port it became.
        0x12003 => {
            need(6)?;
            let name = to_host(&bytes((input.0 + 4, input.1 - 4)))?;
            let state = s.state.lock();
            if state.outside {
                return Err(INVALID_PARAMETER);
            }
            s.may_bind(&name)?;
            checked(unsafe { libc::bind(s.fd(), name.as_ptr().cast(), name.len() as u32) })?;
            note!("bound to {:?}", s.name(false));
            answer(out, &s.name(false)?)
        }
        0x1200B => {
            need(8)?;
            let mut state = s.state.lock();
            if state.outside || !s.stream() || s.promised.load(Acquire) || matches!(state.phase, Phase::Connected | Phase::Connecting) {
                return Err(INVALID_PARAMETER);
            }
            if kernel().filters.any(Place::Listen) {
                let own = s.own(true)?;
                let flags = if unspecified(&own) { WILDCARD } else if near(&own) { LOOPBACK } else { 0 };
                if !s.may(Place::Listen, end(&own), None, flags) {
                    return Err(ACCESS_DENIED);
                }
            }
            let backlog: i32 = unsafe { read(input.0 + 4) };
            checked(unsafe { libc::listen(s.fd(), backlog.clamp(1, 4096)) })?;
            state.phase = Phase::Listening;
            done
        }
        // Gives a connection to a socket, or puts it back.
        0x12010 | 0x1208F => {
            need(8)?;
            let number: u32 = unsafe { read(input.0 + if code == 0x12010 { 4 } else { 0 }) };
            let caller = {
                let mut state = s.state.lock();
                let i = state.callers.iter().position(|c| c.told && c.number == number).ok_or(INVALID_PARAMETER)?;
                if code == 0x1208F && unsafe { read::<u32>(input.0 + 4) } as u8 == 0 {
                    state.callers[i].told = false;
                    return done;
                }
                state.callers.remove(i).ok_or(INVALID_PARAMETER)?
            };
            if code == 0x12010 {
                need(8 + w)?;
                socket(unsafe { word(input.0 + 8, w) })?.adopt(&caller)?;
            }
            done
        }
        0x1202B => {
            need(4)?;
            let how: u32 = unsafe { read(input.0) };
            if how & 4 != 0 {
                // Closing now throws away what is not sent.
                let _ = s.set(libc::SOL_SOCKET, libc::SO_LINGER, &[1, 0, 0, 0, 0, 0, 0, 0]);
            }
            let host = match how & 7 {
                1 => libc::SHUT_WR,
                2 => libc::SHUT_RD,
                0 => return done,
                _ => libc::SHUT_RDWR,
            };
            match checked(unsafe { libc::shutdown(s.fd(), host) }) {
                Err(INVALID_CONNECTION) | Ok(_) => done,
                Err(e) => Err(e),
            }
        }
        0x1202F => answer(out, &s.name(false)?),
        0x1203F => answer(out, &s.name(true)?),
        // The handles of the transport below, which has none here.
        0x12037 if out.1 as u64 >= 2 * w => {
            unsafe { vm::store(out.0, &[0u8; 16][..2 * w as usize]) };
            Ok((SUCCESS, 2 * w))
        }
        0x12033 if out.1 >= 8 => {
            let mut n = 0u32;
            checked(unsafe { libc::ioctl(s.fd(), libc::FIONREAD as _, &mut n) })?;
            put(out.0, [n, 0]);
            Ok((SUCCESS, 8))
        }
        0x1203B => {
            need(0x10)?;
            let (kind, value): (u32, u64) = unsafe { (read(input.0), read(input.0 + 8)) };
            let mut state = s.state.lock();
            if kind == 2 {
                state.blocks = value as u8 == 0;
            }
            state.information.insert(kind, value);
            done
        }
        0x1207B if out.1 >= 0x10 => {
            need(4)?;
            let kind: u32 = unsafe { read(input.0) };
            let state = s.state.lock();
            let value = match kind {
                // The largest datagram.
                3 | 5 => if s.stream() { u64::from(u32::MAX) } else { 65507 },
                // Sends that have not ended.
                4 => state.givers.len() as u64,
                8 => state.since.map_or(u64::from(u32::MAX), |t| t.elapsed().as_secs()),
                _ => match state.information.get(&kind) {
                    Some(v) => *v,
                    None if matches!(kind, 6 | 7) => 64 << 10,
                    None => 0,
                },
            };
            put(out.0, [u64::from(kind), value]);
            Ok((SUCCESS, 0x10))
        }
        // The addresses of a family: how many, and each after its length without the family.
        0x120B3 if input.1 >= 2 && out.1 >= 4 => {
            let (len, at) = if unsafe { read::<u16>(input.0) } == INET6 { (28, 23) } else { (16, 4) };
            let mut name = vec![0u8; len];
            name[..2].copy_from_slice(&unsafe { read::<[u8; 2]>(input.0) });
            if len == 28 { name[at] = 1 } else { name[at..8].copy_from_slice(&[127, 0, 0, 1]) }
            answer(out, &[&1u32.to_le_bytes()[..], &(len as u16 - 2).to_le_bytes(), &name].concat())
        }
        // What the library keeps with a socket, for processes that inherit it.
        0x12043 => answer(out, &s.state.lock().context),
        0x12047 => {
            let context = bytes(input);
            s.state.lock().context = context;
            done
        }
        0x12087 => {
            need(w + 4)?;
            let (handle, interest): (u64, u32) = unsafe { (word(input.0, w), read(input.0 + w)) };
            let mut t = tables();
            let new = if handle == 0 || interest == 0 { None } else { Some(t.handle(ob::holder(), handle)?.id) };
            if let Some(e) = new {
                if t.object(e).kind() != "Event" {
                    return Err(OBJECT_TYPE_MISMATCH);
                }
                t.hold(e);
            }
            let old = {
                let mut state = s.state.lock();
                state.interest = interest;
                state.told = 0;
                state.news = 0;
                std::mem::replace(&mut state.event, new)
            };
            if let Some(e) = old {
                t.unref(e);
            }
            drop(t);
            s.again(0);
            done
        }
        0x1208B if out.1 >= 4 + 4 * KINDS => {
            // The event to reset is in the place of the input.
            let mut t = tables();
            if input.0 != 0 {
                let e = t.handle(ob::holder(), input.0)?.id;
                if let Object::Event { signaled, .. } = t.object(e) {
                    *signaled = false;
                }
            }
            let mut state = s.state.lock();
            let news = std::mem::take(&mut state.news);
            let mut v = [0u32; 1 + KINDS];
            v[0] = news;
            if news & CONNECT_FAIL != 0 {
                v[1 + CONNECT_FAIL.trailing_zeros() as usize] = state.failed;
            }
            if news & ABORT != 0 {
                v[1 + ABORT.trailing_zeros() as usize] = CONNECTION_RESET;
            }
            put(out.0, v);
            Ok((SUCCESS, size_of_val(&v) as u64))
        }
        0x120BF => {
            need(0x10 + 2 * w)?;
            let [op, level, name]: [u32; 3] = unsafe { read(input.0) };
            let value: (u64, usize) = unsafe { (word(input.0 + 0x10, w), word(input.0 + 0x10 + w, w) as usize) };
            note!("socket option call {op} {level:#x} {name:#x}");
            match op {
                1 | 2 => option_call(s, op, (level, name), value, out),
                3 => control_call(s, name, value, out),
                _ => Err(INVALID_PARAMETER),
            }
        }
        _ => {
            let _ = cx;
            gap!("socket call {code:#x}, {} bytes in, {} out", input.1, out.1);
            Err(INVALID_DEVICE_REQUEST)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_in_their_fields() {
        let name = [2, 0, 0, 80];
        assert_eq!(Form::Plain.field(&name, 8), [2, 0, 0, 80, 0, 0, 4, 0]);
        assert_eq!(Form::Listed(4).field(&name, 16), [0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 2, 0, 0, 80, 0, 0]);
        assert_eq!((Form::Listed(0).field(&name, 10).len(), Form::Listed(0).more()), (10, 6));
    }

    #[test]
    fn who_speaks_version_4_is_shown_so() {
        let name = |ip: [u8; 16]| [&[23, 0, 0, 80, 0, 0, 0, 0], &ip[..], &[0; 4]].concat();
        let of = |near, far| Seen { near, far, state: 0, both: true, pid: 1, born: 0, service: 0 };
        let mapped = |d| std::net::Ipv4Addr::new(10, 0, 0, d).to_ipv6_mapped().octets();
        let old = |d| vec![2, 0, 0, 80, 10, 0, 0, d, 0, 0, 0, 0, 0, 0, 0, 0];
        let seen = of(name(mapped(1)), name(mapped(2))).plain();
        assert_eq!((seen.near, seen.far, seen.both), (old(1), old(2), false));
        assert_eq!(of(name(mapped(1)), vec![]).plain().far, []);
        let new = of(name([0; 16]), vec![]);
        assert_eq!(new.clone().plain(), new);
    }

    #[test]
    fn what_has_ended_is_good_for_nothing() {
        let mut pair = [0; 2];
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()) }, 0);
        let [one, two] = pair.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
        let none = unsafe { OwnedFd::from_raw_fd(nothing().unwrap()) };
        let mut b = [0u8; 4];
        let (p, one) = (b.as_mut_ptr().cast::<libc::c_void>(), one.as_raw_fd());
        end_with(one, none.as_raw_fd());
        // The other end sees it at once, and no call waits, though these sockets are of the kind that do.
        let refused = |n: isize| assert_eq!((n, errno()), (-1, libc::EBADF));
        unsafe {
            assert_eq!(libc::recv(two.as_raw_fd(), p, 4, 0), 0);
            refused(libc::recv(one, p, 4, 0));
            refused(libc::send(one, p, 4, 0));
            refused(libc::read(one, p, 4));
            refused(libc::write(one, p, 4));
            refused(libc::listen(one, 1) as isize);
        }
        let mut f = libc::pollfd { fd: one, events: libc::POLLIN | libc::POLLOUT, revents: 0 };
        assert_eq!(unsafe { libc::poll(&mut f, 1, 1000) }, 1);
        assert_eq!(f.revents, libc::POLLNVAL);
    }

    #[test]
    fn addresses() {
        let v4 = [2, 0, 0, 80, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(to_host(&v4).unwrap(), v4);
        assert!(near(&v4));
        let mut v6 = vec![23, 0, 0, 80, 0, 0, 0, 0];
        v6.extend([0u8; 15]);
        v6.extend([1, 0, 0, 0, 0]);
        let h = to_host(&v6).unwrap();
        assert_eq!(i32::from(family(&h)), libc::AF_INET6);
        assert!(near(&h));
        assert_eq!(to_guest(h), v6);
        let far = [2, 0, 0, 80, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(!near(&far) && !barred(&far));
        let all = [2, 0, 0, 80, 239, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(!near(&all) && barred(&all));
        assert_eq!(to_host(&v4[..8]), Err(INVALID_ADDRESS_COMPONENT));
        assert_eq!(to_host(&[17, 0]), Err(INVALID_ADDRESS_COMPONENT));
    }

    /// A host address of a text, with port 80.
    fn host(text: &str) -> Vec<u8> {
        let (f, a) = match text.parse().unwrap() {
            std::net::IpAddr::V4(a) => (libc::AF_INET, [&a.octets()[..], &[0; 8]].concat()),
            std::net::IpAddr::V6(a) => (libc::AF_INET6, [&[0; 4][..], &a.octets(), &[0; 4]].concat()),
        };
        [&(f as u16).to_le_bytes()[..], &[0, 80], &a].concat()
    }

    #[test]
    fn what_guests_may_not_reach() {
        for a in [
            "169.254.169.254", "169.254.0.1", "169.254.170.2", "169.254.255.255", "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe", "fe80::1", "febf::1", "fd00:ec2::254", "fd00:ec2::23", "127.0.0.1", "127.1.2.3",
            "0.0.0.0", "::", "::1", "::ffff:127.0.0.1", "::ffff:0.0.0.0", "224.0.0.1", "255.255.255.255", "ff02::1",
            "::ffff:239.0.0.1",
        ] {
            assert!(barred(&host(a)), "{a}");
        }
        for a in ["169.253.1.1", "169.255.1.1", "10.0.0.2", "::ffff:10.0.0.2", "fec0::1", "fd00:ec3::254", "2001:db8::1"] {
            assert!(!barred(&host(a)), "{a}");
        }
    }

    #[test]
    fn the_host_itself_is_no_other_machine() {
        // On any machine the test runs on.
        for a in ["127.0.0.1", "127.0.0.9", "::ffff:127.0.0.1", "255.255.255.255"] {
            assert!(other_machine(&host(a)).is_err(), "{a}");
        }
    }

    #[test]
    fn peers_are_compared_with_their_ports() {
        let mut a = host("10.0.0.2");
        assert!(same(&a, &host("::ffff:10.0.0.2")));
        assert!(!same(&a, &host("10.0.0.3")));
        a[3] = 81;
        assert!(!same(&a, &host("10.0.0.2")));
    }

    #[test]
    fn stages_of_connections() {
        assert_eq!([1, 2, 3, 4, 5, 6].map(stage), [5, 3, 4, 6, 7, 11].map(Some));
        assert_eq!([8, 9, 10, 11].map(stage), [8, 10, 2, 9].map(Some));
        assert_eq!([0, 7, 12].map(stage), [None; 3]);
    }

    #[test]
    fn what_is_left_of_buffers() {
        let b = [(0x100, 4), (0x200, 0), (0x300, 8)];
        assert_eq!(rest(&b, 0), [(0x100, 4), (0x300, 8)]);
        assert_eq!(rest(&b, 3), [(0x103, 1), (0x300, 8)]);
        assert_eq!(rest(&b, 6), [(0x302, 6)]);
        assert_eq!(rest(&b, 12), []);
    }

    #[test]
    fn answers_of_a_poll() {
        let a = Poll::answer([5, 0x1_0000_0003], 8, &[(0x44, RECEIVE, SUCCESS)]);
        assert_eq!(a.len(), 32);
        assert_eq!(a[8..16], [1, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!((a[16], a[24]), (0x44, 1));
        assert_eq!(Poll::answer([5, 3], 4, &[(0x44, RECEIVE, SUCCESS)])[16..], [&0x44u32.to_le_bytes()[..], &RECEIVE.to_le_bytes(), &[0; 4]].concat());
    }
}

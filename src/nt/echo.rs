//! Asking another machine for an echo, as ping and tracert do through the network store. Each
//! request has a socket of the host's that can do this and nothing else, and needs no privilege:
//! only answers to what it has sent come back there. The host may forbid it to us
//! (net.ipv4.ping_group_range). The thread that watches all sockets watches these too; the one that
//! tells the service nsi of news also sees to the time, and tells it how each request went.
//!
//! What is for this machine itself is answered here, as all that the guests have of the network is.
use super::{
    Blob,
    adapter::{Limits, adapter, connected},
    afd::{self, NETWORK_UNREACHABLE},
    filters::{FROM_APP, FROM_NO_APP, LOOPBACK, Place},
    narrow,
    wfp::{End, Owner, Question},
};
use crate::{
    kernel::{Process, kernel, me},
    lock::Mutex,
    status::*,
};
use std::{
    collections::BTreeMap,
    os::fd::{AsRawFd, OwnedFd},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::*},
    },
    time::{Duration, Instant},
};

/// In the number of an echo, where the thread that watches has those of sockets.
pub const MARK: u64 = 1 << 63;
/// How many requests a program may have on their way.
const MOST: usize = 64;
const LONGEST: usize = 65500;
/// How many bytes of a reply come before what was sent. Only those of version 4 have pointers.
fn head(v6: bool, pointer: u64) -> u64 {
    match (v6, pointer) {
        (true, _) => 0x24,
        (_, 4) => 0x1C,
        _ => 0x28,
    }
}

/// What a program asks for.
#[derive(Debug, PartialEq)]
struct Request {
    v6: bool,
    data: (u64, u32),
    /// Where the answer goes, and how much of it.
    to: (u64, u32),
    /// What comes before the data there.
    head: u64,
    wait: u32,
    life: u8,
    /// It is not to be sent in parts.
    whole: bool,
    address: [u8; 16],
}
impl Request {
    /// Reads the row of the store, which has room for long pointers in every program.
    fn read(v6: bool, pointer: u64, b: &[u8]) -> Result<Request> {
        if b.len() != if v6 { 0x58 } else { 0x48 } {
            return Err(INVALID_PARAMETER);
        }
        let word = |at: usize| u32::from_le_bytes(*b[at..].first_chunk().unwrap());
        let long = |at: usize| u64::from_le_bytes(*b[at..].first_chunk().unwrap());
        let mut address = [0; 16];
        if v6 { address.copy_from_slice(&b[0x48..0x58]) } else { address[..4].copy_from_slice(&b[0x40..0x44]) }
        // Ways that it is to take, or a list of those that it took.
        if b[0x28..0x2A] != [0, 0] || b[0x35] & 1 != 0 {
            gap!("an echo is asked for with options of the protocol");
            return Err(NOT_SUPPORTED);
        }
        let r = Request {
            v6,
            data: (long(8), word(0)),
            to: (long(0x10), word(4)),
            head: head(v6, pointer),
            wait: word(0x1C),
            life: b[0x34],
            whole: !v6 && b[0x38] & 1 != 0,
            address,
        };
        let fits = r.data.1 as usize <= LONGEST && u64::from(r.to.1) >= r.head && r.to.0 != 0;
        if fits && u64::from(word(0x18)) == r.head { Ok(r) } else { Err(INVALID_PARAMETER) }
    }
    fn address(&self) -> &[u8] {
        &self.address[..if self.v6 { 16 } else { 4 }]
    }
    /// The address as the host has it.
    fn name(&self) -> Vec<u8> {
        let family = if self.v6 { libc::AF_INET6 } else { libc::AF_INET } as u16;
        let zeros = |n| std::iter::repeat_n(0, n);
        let before = if self.v6 { 6 } else { 2 };
        let after = if self.v6 { 4 } else { 8 };
        let name = family.to_le_bytes().into_iter().chain(zeros(before));
        name.chain(self.address().iter().copied()).chain(zeros(after)).collect()
    }
}

/// How a request went.
#[derive(Debug, PartialEq, Clone, Copy)]
struct Outcome {
    status: Status,
    /// Kind and code, if somebody on the way said that it does not go on.
    word: Option<(u8, u8)>,
    size: u32,
    life: u8,
    time: u32,
    from: [u8; 16],
}
impl Outcome {
    fn failed(status: Status) -> Outcome {
        Outcome { status, word: None, size: 0, life: 0, time: 0, from: [0; 16] }
    }
    /// As the library of programs reads it.
    fn told(&self, v6: bool) -> Vec<u8> {
        let (kind, code) = self.word.unwrap_or_default();
        let b = Blob::default().d(self.status).d(self.word.is_some().into()).d(kind.into()).d(code.into()).d(self.size);
        let b = b.d(self.life.into()).d(self.time).bytes(&self.from[..if v6 { 16 } else { 4 }]);
        b.at(if v6 { 0x30 } else { 0x24 }).0
    }
}

struct Echo {
    number: u64,
    program: Arc<Process>,
    owner: Owner,
    /// What the program knows it by.
    key: Vec<u8>,
    request: Request,
    sent: Instant,
    until: Instant,
    socket: OwnedFd,
}
#[derive(Default)]
pub struct Echoes {
    last: AtomicU64,
    all: Mutex<Vec<Arc<Echo>>>,
    /// How many messages of each kind other machines were sent, and have sent.
    counts: Mutex<BTreeMap<(Way, u8), u32>>,
}
/// The version of the protocol, and whether a message goes out.
type Way = (bool, bool);
fn count(way: Way, kind: u8) {
    *kernel().echoes.counts.lock().entry((way, kind)).or_default() += 1;
}
/// What was counted of a version, as `MIB_ICMP_EX`: first what came in. Of each the sum, how many
/// were wrong, and the number of every kind.
pub fn counted(v6: bool) -> Vec<u8> {
    list(&kernel().echoes.counts.lock(), v6)
}
fn list(counts: &BTreeMap<(Way, u8), u32>, v6: bool) -> Vec<u8> {
    let mut b = Blob::default();
    for out in [false, true] {
        let all: Vec<_> = (0..=255).map(|kind| counts.get(&((v6, out), kind)).copied().unwrap_or(0)).collect();
        b = all.iter().fold(b.d(all.iter().sum()).d(0), |b, n| b.d(*n));
    }
    b.0
}

fn module(v6: bool) -> u32 {
    if v6 { super::nsi::VERSION_6 } else { super::nsi::VERSION_4 }
}

/// The address of this system in its network.
fn own(v6: bool) -> [u8; 16] {
    let mut a = [0; 16];
    if let Some(o) = connected() {
        if v6 { a = o.v6.first().map_or(a, |o| o.0) } else { a[..4].copy_from_slice(&o.v4.0) }
    }
    a
}

/// Asks the filters about a message of this kind between `near` and `far`, for which they have kind
/// and code in the place of the ports.
fn may(place: Place, owner: &Owner, v6: bool, near: [u8; 16], far: [u8; 16], flags: u64) -> bool {
    let (protocol, ask) = if v6 { (58, 128) } else { (1, 8) };
    let end = |address, port| Some(End { address, v6, port: Some(port) });
    let q = Question { place, owner, protocol, near: end(near, ask), far: end(far, 0), error: None, flags };
    kernel().filters.allow(&q)
}

/// Sends a request. How it went is told later; what is wrong at once is the result.
pub fn send(v6: bool, key: &[u8], row: &[u8]) -> Result<()> {
    let r = Request::read(v6, narrow::pointer(), row)?;
    let pid = key.get(8..12).map(|p| u32::from_le_bytes(p.try_into().unwrap()));
    if key.len() != 0x20 || pid != Some(me().pid) {
        return Err(INVALID_PARAMETER);
    }
    let owner = Owner::caller();
    let (name, far) = (r.name(), r.address);
    let data = unsafe { crate::vm::bytes(r.data.0, r.data.1 as usize) };
    if afd::near(&name) {
        let from = if owner.is_app() { FROM_APP } else { FROM_NO_APP };
        let there = may(Place::Connect, &owner, v6, far, far, LOOPBACK);
        if !there || !may(Place::Accept, &owner, v6, far, far, LOOPBACK | from) {
            return Err(ACCESS_DENIED);
        }
        let life = adapter().map_or_else(Limits::read, |a| a.limits).life as u8;
        let o = Outcome { status: SUCCESS, word: None, size: data.len() as u32, life, time: 0, from: far };
        answer(me(), key, &r, o, &data);
        return Ok(());
    }
    let Some(a) = connected() else { return Err(NETWORK_UNREACHABLE) };
    if afd::barred(&name) {
        return Err(NETWORK_UNREACHABLE);
    }
    let mut near = [0; 16];
    match a.v6.first() {
        _ if !v6 => near[..4].copy_from_slice(&a.v4.0),
        Some(own) => near = own.0,
        None => return Err(NETWORK_UNREACHABLE),
    }
    if !may(Place::Connect, &owner, v6, near, far, 0) {
        return Err(ACCESS_DENIED);
    }
    if !kernel().news.is_wanted(module(v6), super::nsi::ECHOES) {
        // Nobody would ever hear how it went.
        return Err(NOT_SUPPORTED);
    }
    let echoes = &kernel().echoes;
    if echoes.all.lock().iter().filter(|e| e.program.pid == me().pid).count() >= MOST {
        return Err(INSUFFICIENT_RESOURCES);
    }
    let kind = if v6 {
        [libc::AF_INET6, libc::SOCK_DGRAM, libc::IPPROTO_ICMPV6]
    } else {
        [libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP]
    };
    let socket = afd::outside(Some(kind), &name).inspect_err(|e| {
        if *e == ACCESS_DENIED {
            gap!("no echoes: the host lets nobody of our group ask for them (net.ipv4.ping_group_range)");
        }
    })?;
    let socket = socket.ok_or(NETWORK_UNREACHABLE)?;
    let number = MARK | echoes.last.fetch_add(1, Relaxed);
    prepare(&socket, &r)?;
    let sent = Instant::now();
    let until = sent + Duration::from_millis(r.wait.into());
    let Some(program) = crate::ob::tables().processes.get(&me().pid).cloned() else { return Err(PROCESS_IS_TERMINATING) };
    let e = Arc::new(Echo { number, program, owner, key: key.into(), request: r, sent, until, socket });
    // Before it is sent, as the answer may come at once.
    echoes.all.lock().push(e.clone());
    let fd = e.socket.as_raw_fd();
    let head = [if v6 { 128 } else { 8 }, 0, 0, 0, 0, 0, 0, 1];
    let packet = [&head[..], &data].concat();
    let sent = afd::watch(fd, number, libc::EPOLLIN | libc::EPOLLERR).and_then(|()| {
        let to = name.as_ptr().cast();
        afd::checked(unsafe { libc::connect(fd, to, name.len() as u32) })?;
        let n = unsafe { libc::send(fd, packet.as_ptr().cast(), packet.len(), libc::MSG_NOSIGNAL) };
        if n < 0 && afd::errno() == libc::EMSGSIZE { Err(INVALID_BUFFER_SIZE) } else { afd::checked(n as i32) }
    });
    match sent {
        // Without `whole` this is a limit of the host's for what it sends.
        Err(INVALID_BUFFER_SIZE) => finish(number, Outcome::failed(INVALID_BUFFER_SIZE), &[]),
        Err(s) => {
            // The thread that watches may have been faster and told of it already.
            if take(number).is_some() {
                return Err(s);
            }
        }
        Ok(_) => {
            count((v6, true), head[0]);
            super::news::look();
        }
    }
    Ok(())
}

fn prepare(s: &OwnedFd, r: &Request) -> Result<()> {
    use libc::*;
    let set = |level, name, value: i32| {
        let p = (&raw const value).cast();
        afd::checked(unsafe { setsockopt(s.as_raw_fd(), level, name, p, 4) }).map(|_| ())
    };
    if r.v6 {
        set(IPPROTO_IPV6, IPV6_UNICAST_HOPS, r.life.into())?;
        set(IPPROTO_IPV6, IPV6_RECVHOPLIMIT, 1)?;
        return set(IPPROTO_IPV6, IPV6_RECVERR, 1);
    }
    // The host refuses 0, which would not leave the machine.
    set(IPPROTO_IP, IP_TTL, r.life.into())?;
    set(IPPROTO_IP, IP_RECVTTL, 1)?;
    set(IPPROTO_IP, IP_MTU_DISCOVER, if r.whole { IP_PMTUDISC_DO } else { IP_PMTUDISC_DONT })?;
    set(IPPROTO_IP, IP_RECVERR, 1)
}

/// Takes a request off the list: who gets it is the one to tell how it went.
fn take(number: u64) -> Option<Arc<Echo>> {
    let mut all = kernel().echoes.all.lock();
    let i = all.iter().position(|e| e.number == number)?;
    Some(all.swap_remove(i))
}
fn finish(number: u64, o: Outcome, data: &[u8]) {
    if let Some(e) = take(number) {
        answer(&e.program, &e.key, &e.request, o, data);
    }
}
/// Gives the program what came back, and has the service tell it.
fn answer(program: &Process, key: &[u8], r: &Request, mut o: Outcome, data: &[u8]) {
    let (head, room) = (r.head, u64::from(r.to.1));
    if data.len() as u64 > room - head {
        o = Outcome::failed(INVALID_BUFFER_SIZE);
    } else if !data.is_empty() {
        let v = |at: u64| [libc::iovec { iov_base: at as *mut _, iov_len: data.len() }];
        if program.write(&v(data.as_ptr() as u64), &v(r.to.0 + head)) != data.len() {
            o = Outcome::failed(ACCESS_VIOLATION);
        }
    }
    note!("an echo of {:x?}: {o:x?}", r.address());
    kernel().news.say(module(r.v6), super::nsi::ECHOES, key, o.told(r.v6));
}

/// Something has come for a request.
pub fn ready(number: u64) {
    let Some(e) = kernel().echoes.all.lock().iter().find(|e| e.number == number).cloned() else { return };
    let time = e.sent.elapsed().as_millis() as u32;
    let fd = e.socket.as_raw_fd();
    // First what others say about it.
    for queue in [libc::MSG_ERRQUEUE, 0] {
        while let Some(m) = Packet::receive(fd, queue) {
            if let Some(kind) = m.kind() {
                count((e.request.v6, false), kind);
            }
            let Some(o) = m.outcome(&e, time) else { continue };
            if o.word.is_some() && kernel().filters.any(Place::Error) {
                let end = |address| Some(End { address, v6: e.request.v6, port: None });
                let q = Question {
                    place: Place::Error,
                    owner: &e.owner,
                    protocol: if e.request.v6 { 58 } else { 1 },
                    near: end(own(e.request.v6)),
                    far: end(e.request.address),
                    error: o.word,
                    flags: 0,
                };
                // It does not learn of it, and waits.
                if !kernel().filters.allow(&q) {
                    continue;
                }
            }
            let data = if o.status == SUCCESS { &m.data[8..] } else { &[] };
            return finish(number, o, data);
        }
    }
}

/// An error that the host itself tells of.
const LOCAL: u8 = 1;
/// What came on a socket.
struct Packet {
    data: Vec<u8>,
    from: [u8; 16],
    life: u8,
    /// Where an error is from: 1 this host, others the network. Then its kind, its code and who says it.
    error: Option<(u8, u8, u8, [u8; 16])>,
}
/// The address in a name of the host's.
fn address(b: &[u8]) -> [u8; 16] {
    let mut a = [0; 16];
    match b.first_chunk().map(|f| i32::from(u16::from_le_bytes(*f))) {
        Some(libc::AF_INET) if b.len() >= 8 => a[..4].copy_from_slice(&b[4..8]),
        Some(libc::AF_INET6) if b.len() >= 24 => a.copy_from_slice(&b[8..24]),
        _ => {}
    }
    a
}
impl Packet {
    fn receive(fd: i32, queue: i32) -> Option<Packet> {
        let (mut data, mut from, mut more) = (vec![0u8; LONGEST + 8], [0u8; 28], [0u64; 64]);
        let mut v = libc::iovec { iov_base: data.as_mut_ptr().cast(), iov_len: data.len() };
        let mut h: libc::msghdr = unsafe { std::mem::zeroed() };
        h.msg_name = from.as_mut_ptr().cast();
        h.msg_namelen = from.len() as u32;
        h.msg_iov = &mut v;
        h.msg_iovlen = 1;
        h.msg_control = more.as_mut_ptr().cast();
        h.msg_controllen = size_of_val(&more) as _;
        let n = unsafe { libc::recvmsg(fd, &mut h, queue | libc::MSG_DONTWAIT) };
        // An error of the socket itself is also in the queue.
        let n = if n < 0 && queue == 0 && afd::errno() != libc::EAGAIN { unsafe { libc::recvmsg(fd, &mut h, libc::MSG_DONTWAIT) } } else { n };
        if n < 0 {
            return None;
        }
        data.truncate(n as usize);
        let mut p = Packet { data, from: address(&from), life: 0, error: None };
        let mut c = unsafe { libc::CMSG_FIRSTHDR(&h) };
        while !c.is_null() {
            let head = unsafe { c.read_unaligned() };
            let at = unsafe { libc::CMSG_DATA(c) };
            let b = unsafe { std::slice::from_raw_parts(at, (head.cmsg_len as usize).saturating_sub(size_of::<libc::cmsghdr>())) };
            match (head.cmsg_level, head.cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_TTL) | (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT) => p.life = b[0],
                // The number, where it is from, kind and code; after sixteen bytes who says it.
                (libc::IPPROTO_IP, libc::IP_RECVERR) | (libc::IPPROTO_IPV6, libc::IPV6_RECVERR) if b.len() >= 16 => {
                    p.error = Some((b[4], b[5], b[6], address(&b[16..])));
                }
                _ => {}
            }
            c = unsafe { libc::CMSG_NXTHDR(&h, c) };
        }
        Some(p)
    }
    /// Its kind, if it is from another machine.
    fn kind(&self) -> Option<u8> {
        match self.error {
            Some((origin, kind, ..)) => (origin != LOCAL).then_some(kind),
            None => self.data.first().copied(),
        }
    }
    /// What it means for a request, if anything.
    fn outcome(&self, e: &Echo, time: u32) -> Option<Outcome> {
        self.judge(e.request.v6, e.request.data.1, time)
    }
    fn judge(&self, v6: bool, sent: u32, time: u32) -> Option<Outcome> {
        if let Some((origin, kind, code, from)) = self.error {
            // Another way is better, or it should be slower: the message goes on all the same.
            if origin != LOCAL && !v6 && matches!(kind, 4 | 5) {
                return None;
            }
            // It found no way, or nobody there: as when a machine on the way says that.
            let (kind, code) = if origin == LOCAL { if v6 { (1, 3) } else { (3, 1) } } else { (kind, code) };
            let from = if origin == LOCAL { own(v6) } else { from };
            return Some(Outcome { word: Some((kind, code)), time, from, ..Outcome::failed(UNSUCCESSFUL) });
        }
        // The answer to the one message that this socket has sent.
        let head = [if v6 { 129 } else { 0 }, 0];
        if self.data.len() < 8 || self.data[..2] != head || self.data[6..8] != [0, 1] || self.data.len() as u32 - 8 != sent {
            return None;
        }
        Some(Outcome { status: SUCCESS, word: None, size: sent, life: self.life, time, from: self.from })
    }
}

/// Gives up those whose time is over, and says when the next one will be.
pub fn expire(now: Instant) -> Option<Instant> {
    let over: Vec<u64> = kernel().echoes.all.lock().iter().filter(|e| e.until <= now).map(|e| e.number).collect();
    over.into_iter().for_each(|n| finish(n, Outcome::failed(TIMEOUT), &[]));
    kernel().echoes.all.lock().iter().map(|e| e.until).min()
}
/// The program does not wait for one any more.
pub fn cancel(key: &[u8]) {
    let is = |e: &mut Arc<Echo>| e.program.pid == me().pid && e.key == key;
    let gone: Vec<_> = kernel().echoes.all.lock().extract_if(.., is).collect();
    drop(gone);
}
/// Forgets the requests of a program that is gone, or all when nobody can be told any more. Their
/// sockets are closed with them.
pub fn forget(program: Option<u32>) {
    let is = |e: &mut Arc<Echo>| program.is_none_or(|p| e.program.pid == p);
    let gone: Vec<_> = kernel().echoes.all.lock().extract_if(.., is).collect();
    drop(gone);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(v6: bool) -> Vec<u8> {
        let b = Blob::default().d(32).d(0x100).q(0x1000).q(0x2000).d(head(v6, 8) as u32).d(4000);
        let b = b.at(0x34).b(128).at(if v6 { 0x48 } else { 0x40 });
        if v6 { b.bytes(&[0xFD; 16]).0 } else { b.bytes(&[10, 1, 2, 3]).at(0x48).0 }
    }
    #[test]
    fn requests() {
        let r = Request::read(false, 8, &row(false)).unwrap();
        assert_eq!((r.data, r.to, r.wait, r.life, r.whole), ((0x1000, 32), (0x2000, 0x100), 4000, 128, false));
        assert_eq!((r.address(), r.name()), (&[10, 1, 2, 3][..], vec![2, 0, 0, 0, 10, 1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0]));
        let r = Request::read(true, 8, &row(true)).unwrap();
        assert_eq!((r.address().len(), r.name().len(), r.name()[8]), (16, 28, 0xFD));
        let changed = |at: usize, v: u8| {
            let mut b = row(false);
            b[at] = v;
            Request::read(false, 8, &b)
        };
        assert!(changed(0x38, 1).unwrap().whole);
        // Programs of 32 bits say that their answers begin with less.
        let mut narrow = row(false);
        assert_eq!(Request::read(false, 4, &narrow), Err(INVALID_PARAMETER));
        narrow[0x18] = 0x1C;
        assert_eq!(Request::read(false, 4, &narrow).unwrap().head, 0x1C);
        // Options, a way back, no room for the head of the answer, and too much to send.
        assert_eq!(changed(0x28, 4), Err(NOT_SUPPORTED));
        assert_eq!(changed(0x35, 1), Err(NOT_SUPPORTED));
        assert_eq!(changed(5, 0), Err(INVALID_PARAMETER));
        assert_eq!(changed(2, 1), Err(INVALID_PARAMETER));
        assert_eq!(Request::read(true, 8, &row(false)), Err(INVALID_PARAMETER));
    }
    #[test]
    fn counts() {
        let b = list(&[(((false, false), 0), 2), (((false, false), 11), 1), (((false, true), 8), 4), (((true, true), 128), 9)].into(), false);
        let at = |i: usize| b[4 * i];
        assert_eq!((b.len(), at(0), at(2), at(2 + 11), at(258), at(260 + 8), at(260 + 128)), (0x810, 3, 2, 1, 4, 4, 0));
    }
    #[test]
    fn answers() {
        let p = |data: &[u8], error| Packet { data: data.into(), from: [9; 16], life: 50, error };
        let good = p(&[0, 0, 7, 7, 1, 1, 0, 1, 5, 6], None);
        let o = good.judge(false, 2, 3).unwrap();
        assert_eq!((o.status, o.word, o.size, o.life, o.time), (SUCCESS, None, 2, 50, 3));
        // Another length, another number, another kind, and hardly anything.
        assert_eq!(good.judge(false, 3, 3), None);
        assert_eq!(good.judge(true, 2, 3), None);
        assert_eq!(p(&[0, 0, 7, 7, 1, 1, 0, 2, 5, 6], None).judge(false, 2, 3), None);
        assert_eq!(p(&[0, 0], None).judge(false, 0, 3), None);
        // A machine on the way says that the message was too long under way.
        let o = p(&[], Some((2, 11, 0, [7; 16]))).judge(false, 2, 3).unwrap();
        assert_eq!((o.status, o.word, o.from), (UNSUCCESSFUL, Some((11, 0)), [7; 16]));
        let told = o.told(false);
        assert_eq!((told.len(), told[4], told[8], &told[0x1C..0x20]), (0x24, 1, 11, &[7; 4][..]));
        assert_eq!(o.told(true).len(), 0x30);
        let kinds = [p(&[], Some((2, 11, 0, [7; 16]))), p(&[], Some((1, 0, 0, [0; 16]))), p(&[0, 0], None)].map(|p| p.kind());
        assert_eq!(kinds, [Some(11), None, Some(0)]);
        // It was told of a better way, and the answer is still to come.
        assert_eq!(p(&[], Some((2, 5, 1, [7; 16]))).judge(false, 2, 3), None);
        // The host has found nobody there.
        assert_eq!(p(&[], Some((1, 0, 0, [0; 16]))).judge(false, 2, 3).unwrap().word, Some((3, 1)));
    }
}

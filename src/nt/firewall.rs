//! `\Device\MPS`, by which the service of the Windows firewall hears that a program does something
//! for which there is no rule yet. It may then ask the user.
//!
//! The filters that lead here are the service's own. To wait for connections is left to other
//! filters; who connects or is connected to without a rule is stopped.
use super::{
    io::{self, Device, Request},
    token::{Sid, sid},
    wfp::{End, Handle, Question},
    Blob, Cx,
};
use crate::{
    kernel::{kernel, me},
    ob::{Handle as Entry, Object, tables},
    status::*,
    vm,
};
use std::{
    collections::VecDeque,
    sync::{Arc, atomic::Ordering::*},
    time::{Duration, Instant},
};

/// The one request: to hear of the next.
pub const LISTEN: u32 = 0x7D00_8004;
const SIZE: usize = 0xFD8;
/// Where the handles are that the service gets to the program.
const HANDLES: usize = 0x50;
/// So many wait for the service, and the oldest no longer than this if another one comes.
const MOST: usize = 0x101;
const LONGEST: Duration = Duration::from_secs(120);

pub struct Report {
    at: Instant,
    pid: u32,
    data: Vec<u8>,
}
#[derive(Default)]
pub struct Reports {
    waiting: VecDeque<Report>,
    /// How many have had to wait since the service last took one that had.
    late: u32,
    readers: VecDeque<Arc<Request>>,
}

/// What is said about a program, but for what depends on who it runs as.
fn describe(q: &Question, outbound: bool, pid: u32) -> Vec<u8> {
    let v6 = q.far.or(q.near).is_some_and(|e| e.v6);
    let address = |e: Option<End>| {
        let mut a = e.map_or([0; 16], |e| e.address);
        if !v6 {
            a[..4].reverse();
        }
        a
    };
    let port = |e: Option<End>| e.and_then(|e| e.port).unwrap_or(0);
    let path = q.owner.path();
    let path = &path[..path.len().min(0x3FF * 2)];
    // Always set, and for a filter of the kind that is here.
    let flags = 4 | 4 << 9 | u32::from(outbound) | u32::from(v6) << 1;
    let b = Blob::default().d(0).d(0).zero(16).q(pid.into());
    let b = b.bytes(&address(q.far)).bytes(&address(q.near)).w(port(q.far)).w(port(q.near)).d(q.protocol.into()).d(flags);
    b.at(0x64).d(path.len() as u32 / 2).bytes(path).at(SIZE).0
}

/// The bits for who a program runs as: an administrator, somebody at the screen, the system, a service.
fn who(groups: &[(Sid, u32)], user: &Sid) -> u32 {
    const ENABLED: u32 = 4;
    let is = |s: Sid| *user == s || groups.iter().any(|(g, a)| a & ENABLED != 0 && *g == s);
    let all = [(8, sid(5, &[32, 544])), (0x10, sid(5, &[4])), (0x20, sid(5, &[18])), (0x40, sid(5, &[6]))];
    all.into_iter().filter(|(_, s)| is(s.clone())).map(|(bit, _)| bit).sum()
}

/// Adds the handles for the service, which is the process `to`. None if the program has ended.
fn complete(mut r: Report, to: u32) -> Option<Vec<u8>> {
    /// To duplicate, to start a process with, to query.
    const TOKEN: u32 = 0xB;
    /// To query, to wait for.
    const PROCESS: u32 = 0x10_1400;
    let mut t = tables();
    let p = t.processes.get(&r.pid)?.clone();
    let token = p.token.lock().clone();
    let flags = who(&token.state.lock().groups, &token.user);
    let id = t.add(Object::Token(token), None);
    let token = t.give(to, Entry { id, access: TOKEN, flags: 0 });
    t.unref(id);
    let process = t.give(to, Entry { id: *p.id.get()?, access: PROCESS, flags: 0 });
    drop(t);
    let old = u32::from_le_bytes(*r.data[0x48..].first_chunk()?);
    r.data[0x48..0x4C].copy_from_slice(&(old | flags).to_le_bytes());
    r.data[HANDLES..HANDLES + 16].copy_from_slice(&[token, process].map(u64::to_le_bytes).concat());
    Some(r.data)
}

impl Reports {
    pub fn push(&mut self, r: Report) {
        let old = self.waiting.front().is_some_and(|o| r.at - o.at > LONGEST);
        if self.waiting.len() >= MOST || old {
            self.waiting.pop_front();
        } else if self.readers.is_empty() {
            self.late += 1;
        }
        self.waiting.push_back(r);
    }
    fn pop(&mut self) -> Option<Report> {
        let mut r = self.waiting.pop_front()?;
        r.data[4..8].copy_from_slice(&std::mem::take(&mut self.late).to_le_bytes());
        Some(r)
    }
}
/// The open device.
impl Device for Handle {
    fn withdraw(&self, r: &Arc<Request>, status: Status) -> Vec<Arc<Request>> {
        let mut s = kernel().filters.reports.lock();
        let Some(i) = s.readers.iter().position(|x| Arc::ptr_eq(x, r)) else { return vec![] };
        s.readers.remove(i);
        r.settle(status, 0, &[]);
        vec![r.clone()]
    }
}

/// What the service shall hear a program is about to do.
pub fn report(q: &Question, outbound: bool) -> Report {
    note!("the firewall hears of {:x}: {:?} near {:?} far {:?}", q.owner.pid, q.place, q.near, q.far);
    Report { at: Instant::now(), pid: q.owner.pid, data: describe(q, outbound, q.owner.pid) }
}
/// Hands over what has been reported since. Not to be called with a socket locked.
pub fn deliver() {
    let f = &kernel().filters;
    if !f.reported.load(Acquire) || !f.reported.swap(false, AcqRel) {
        return;
    }
    let mut done = vec![];
    let mut s = f.reports.lock();
    while let Some(reader) = s.readers.front().cloned() {
        let Some(next) = s.pop() else { break };
        if let Some(data) = complete(next, reader.pid()) {
            s.readers.pop_front();
            reader.settle(SUCCESS, SIZE as u64, &data);
            done.push(reader);
        }
    }
    drop(s);
    io::finish(done);
}

/// LISTEN: the next report, now or later.
pub fn listen(cx: &mut Cx, h: &Arc<Handle>, c: io::Call, out: u64, room: usize) -> Result<Status> {
    if room < SIZE {
        return c.end(cx, Err(INVALID_PARAMETER));
    }
    c.run(cx, h.clone(), (out, SIZE), (None, false), |r| {
        let mut s = kernel().filters.reports.lock();
        while let Some(next) = s.pop() {
            if let Some(data) = complete(next, me().pid) {
                drop(s);
                unsafe { vm::store(out, &data) };
                return Ok((SUCCESS, SIZE as u64));
            }
        }
        s.readers.extend(r.cloned());
        Err(PENDING)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nt::filters::Place;

    #[test]
    fn who_a_program_runs_as() {
        let groups = [(sid(5, &[32, 544]), 0x10), (sid(5, &[4]), 7)];
        // A group that only denies does not count.
        assert_eq!((who(&groups, &sid(5, &[21, 1])), who(&[], &sid(5, &[18]))), (0x10, 0x20));
    }
    #[test]
    fn reports_wait_for_the_service() {
        let mut s = Reports::default();
        let (at, data) = (Instant::now(), vec![0; 8]);
        let report = |pid, later| Report { at: at + Duration::from_secs(later), pid, data: data.clone() };
        for i in 0..MOST as u32 + 1 {
            s.push(report(i, 0));
        }
        let first = s.pop().unwrap();
        assert_eq!((first.pid, &first.data[4..]), (1, &(MOST as u32).to_le_bytes()[..]));
        s.push(report(900, 121));
        let next = s.pop().unwrap();
        assert_eq!((next.pid, next.data[4]), (3, 0));
    }
    #[test]
    fn what_is_said() {
        let owner = crate::nt::wfp::Owner::of(r"\??\C:\A.exe", 0x44);
        let mut address = [0; 16];
        address[..4].copy_from_slice(&[10, 0, 0, 1]);
        let near = Some(End { address, v6: false, port: Some(80) });
        let b = describe(&Question { place: Place::Listen, owner: &owner, protocol: 6, near, far: None, error: None, flags: 0 }, false, 0x44);
        assert_eq!((b.len(), b[0x18], &b[0x30..0x34], b[0x42], b[0x44]), (SIZE, 0x44, &[1, 0, 0, 10][..], 80, 6));
        assert_eq!((&b[0x48..0x4A], b[0x64], &b[0x68..0x6C]), (&[4, 8][..], 29, &b"\\\0d\0"[..]));
    }
}

//! The kernel's end of the Windows filtering platform: `\Device\WFP`, by which the base filtering
//! engine, a service, gives its filters, and what sockets ask of them. The network itself is the
//! host's, so of everything that the real drivers can filter only the places are left where a
//! socket decides; `filters` refuses what would need others.
//!
//! Until the engine runs, and again once it is gone, nobody may connect from outside.
//!
//! There is no IPsec, and the devices for it say so to whatever they are asked.
use super::{
    Cx, access, adapter,
    filters::{self, Callout, Field, LAYERS, LOOPBACK, LOOPBACK_INTERFACE, Place, Policy, Traffic, Value, WILDCARD},
    io::{self, Io},
    firewall::{self, Reports},
    token::{self, Token, sid},
};
use crate::{
    kernel::{kernel, me},
    lock::Mutex,
    ob::{self, Object},
    status::*,
    vm,
};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::*},
    },
};

// Requests to the engine's device.
const ADD_INDEX: u32 = 0x12_8004;
const DELETE_INDEX: u32 = 0x12_8008;
const CHANGE: u32 = 0x12_8018;
const ADD_CALLOUT: u32 = 0x12_801C;
const ADD_CACHE: u32 = 0x12_8028;
const DELETE_CACHE: u32 = 0x12_802C;
const COMMIT: u32 = 0x12_8030;
const ABORT: u32 = 0x12_8034;
const RESET: u32 = 0x12_803C;
const SET_STATE: u32 = 0x12_8040;
/// Who among the drivers may use the engine, and hear of it.
const SET_ACCESS: [u32; 2] = [0x12_4048, 0x12_404C];
// Requests to that of the layers about programs.
const SET_OPTIONS: u32 = 0x12_4020;
const SET_MORE_OPTIONS: u32 = 0x12_8014;

/// The state of a service that runs.
const RUNNING: u32 = 3;
/// The first number for what is not built in.
const FIRST: u32 = 0x100;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Engine,
    Programs,
    Ipsec,
    /// That of the firewall's service: see `firewall`.
    Firewall,
}

/// An open file of one of the devices.
pub struct Handle {
    pub io: Io,
    kind: Kind,
    /// The filters are its: they go with it.
    gives: AtomicBool,
}

#[derive(Default)]
struct State {
    live: Arc<Live>,
    /// What the requests since the last commit have made of it.
    next: Option<Policy>,
    numbers: u32,
}
#[derive(Clone, Default)]
struct Live {
    policy: Policy,
    callouts: HashMap<u32, Callout>,
    running: bool,
}

/// The filters of the system.
#[derive(Default)]
pub struct Filters {
    state: Mutex<State>,
    /// Which layers have some, a bit for each.
    layers: AtomicU64,
    /// Goes up with every change.
    changes: AtomicU64,
    /// For the firewall's service, and whether there are some that it may not have got yet.
    pub reports: Mutex<Reports>,
    pub reported: AtomicBool,
}

/// The program that a socket belongs to.
pub struct Owner {
    app: Vec<u8>,
    token: Arc<Token>,
    pub pid: u32,
}
impl Owner {
    pub fn caller() -> Owner {
        Owner { app: app(&me().path), token: token::effective(), pid: me().pid }
    }
    #[cfg(test)]
    pub fn of(path: &str, pid: u32) -> Owner {
        Owner { app: app(path), token: Token::system().into(), pid }
    }
    /// The name of the program, as UTF-16 without the zero.
    pub fn path(&self) -> &[u8] {
        &self.app[..self.app.len() - 2]
    }
    /// Whether it is an app in a container.
    pub fn is_app(&self) -> bool {
        self.token.package.is_some()
    }
}
/// A program's name as filters have it: in small letters, with a zero.
fn app(path: &str) -> Vec<u8> {
    let path = path.to_lowercase();
    let path = match path.strip_prefix(r"\??\c:") {
        Some(rest) => format!(r"\device\harddiskvolume1{rest}"),
        None => path,
    };
    path.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

/// An address, and a port if it is known.
#[derive(Clone, Copy, Debug)]
pub struct End {
    pub address: [u8; 16],
    pub v6: bool,
    pub port: Option<u16>,
}
impl End {
    fn address(&self) -> Value {
        if self.v6 {
            return Value::Address(self.address);
        }
        Value::Number(u32::from_be_bytes([self.address[0], self.address[1], self.address[2], self.address[3]]).into())
    }
    /// Unspecified, to one, to a group, to all.
    fn kind(&self) -> u64 {
        match self.address {
            [0, 0, 0, 0, ..] if !self.v6 => 0,
            [0xFF, 0xFF, 0xFF, 0xFF, ..] if !self.v6 => 4,
            [224..=239, ..] if !self.v6 => 3,
            a if self.v6 && a == [0; 16] => 0,
            [0xFF, ..] if self.v6 => 3,
            _ => 1,
        }
    }
}

/// What a socket is about to do, or to get.
pub struct Question<'a> {
    pub place: Place,
    pub owner: &'a Owner,
    pub protocol: u8,
    pub near: Option<End>,
    pub far: Option<End>,
    /// The kind and the code of an error, if they are known.
    pub error: Option<(u8, u8)>,
    /// See `filters`.
    pub flags: u64,
}
impl Traffic for Question<'_> {
    fn value(&self, field: Field) -> Option<Value> {
        let port = |e: &Option<End>| e.and_then(|e| e.port).map(|p| Value::Number(p.into()));
        // There is one way outside, that of the adapter; which one a socket that waits everywhere
        // will use is open. Of the one within only the type is told.
        let way = |within: Option<u64>, outside: u64| {
            let open = adapter::adapter().is_none() || self.flags & WILDCARD != 0;
            let n = if self.flags & LOOPBACK != 0 { within } else { (!open).then_some(outside) };
            n.map(Value::Number)
        };
        match field {
            Field::App => Some(Value::Bytes(self.owner.app.clone())),
            Field::User => None,
            Field::Near => self.near.map(|e| e.address()),
            Field::NearKind => self.near.map(|e| Value::Number(e.kind())),
            Field::NearPort => port(&self.near),
            Field::Protocol => Some(Value::Number(self.protocol.into())),
            Field::Far => self.far.map(|e| e.address()),
            Field::FarPort => port(&self.far),
            Field::Flags => Some(Value::Number(self.flags)),
            // No socket can ask for one.
            Field::SystemPort => Some(Value::Number(0)),
            Field::Interface => way(Some(LOOPBACK_INTERFACE), adapter::KIND.into()),
            Field::Luid => way(None, adapter::LUID),
            Field::Kind => self.error.map(|e| Value::Number(e.0.into())),
            Field::Code => self.error.map(|e| Value::Number(e.1.into())),
            Field::Tunnel => way(Some(0), 0),
            Field::Profile => {
                let v6 = self.near.or(self.far).is_some_and(|e| e.v6);
                way(None, adapter::adapter().map_or(0, |_| u64::from(super::nsi::category(v6)) + 1))
            }
            Field::Epoch => way(None, adapter::adapter().map_or(0, |a| a.epoch.into())),
            // S-1-0-0, nobody, for who is no app.
            Field::Package => Some(Value::Sid(self.owner.token.package.as_ref().map_or(sid(0, &[0]), |p| p.sid.clone()))),
        }
    }
    fn grants(&self, descriptor: &[u8]) -> Option<bool> {
        /// The right that means that a filter is for somebody.
        const MATCH: u32 = 1;
        // `filters` has made sure that it is one.
        let r = unsafe { access::ask(descriptor.as_ptr() as u64, &self.owner.token, MATCH, &[0, 0, 0, MATCH]) };
        Some(r.is_ok())
    }
}

/// What a callout does that is not registered by any driver here, as the drivers of Windows
/// that bring it do it.
fn known(key: &[u8]) -> Callout {
    /// Those of the firewall's driver. The last two bytes say which, and for what layer.
    const FIREWALL: [u8; 14] = [0x20, 0xED, 0xDB, 0xC3, 0xB6, 0x0B, 0xF3, 0x4B, 0x82, 0x8D, 0x96, 0x73, 0x2E, 0x1E];
    match key.strip_prefix(&FIREWALL) {
        Some([0, _]) => Callout::Notifier,
        // Logs; lets in connections that an FTP session has announced, and follows such
        // sessions. Nobody does that here, so none is ever announced.
        Some([1..=4, _]) => Callout::Bystander,
        _ => Callout::Unknown,
    }
}
impl Live {
    fn callout(&self, n: u32) -> Callout {
        match n {
            // Drops without a word what came for nobody.
            17 | 18 => Callout::Drop,
            // Tell Windows that a program can be reached through a tunnel of its own (of which
            // there are none), and set options of a connection.
            27..=30 | 37..=40 => Callout::Bystander,
            _ => self.callouts.get(&n).copied().unwrap_or(Callout::Unknown),
        }
    }
}

impl Filters {
    /// Whether anything at all could be stopped at a place.
    pub fn any(&self, place: Place) -> bool {
        let layers = self.layers.load(Acquire);
        layers & (1 << place.layer(false) | 1 << place.layer(true)) != 0
    }
    /// What was allowed has to be asked again once this has changed.
    pub fn changes(&self) -> u64 {
        self.changes.load(Acquire)
    }

    pub fn allow(&self, q: &Question) -> bool {
        let live = self.state.lock().live.clone();
        if q.place == Place::Accept && q.flags & LOOPBACK == 0 && !live.running {
            return false;
        }
        let v6 = q.far.or(q.near).is_some_and(|e| e.v6);
        let mut told = false;
        let r = live.policy.decide(q.place.layer(v6), q, |n| live.callout(n), &mut told);
        if told {
            self.reports.lock().push(firewall::report(q, q.place == Place::Connect));
            self.reported.store(true, Release);
        }
        if let Err(id) = r {
            note!("filter {id:#x} stops {:?} near {:?} far {:?} flags {:#x}", q.place, q.near, q.far, q.flags);
        }
        r.is_ok()
    }

    fn set(&self, s: &mut State, live: Live) {
        self.layers.store(live.policy.layers() as u64, Release);
        s.live = Arc::new(live);
        self.changes.fetch_add(1, AcqRel);
    }
    /// As it was before the engine started.
    fn reset(&self) {
        let mut s = self.state.lock();
        s.next = None;
        self.set(&mut s, Live::default());
    }

    fn request(&self, h: &Handle, code: u32, b: &[u8]) -> Result<Vec<u8>> {
        let number = || b.first_chunk().map(|b| u32::from_le_bytes(*b)).ok_or(INVALID_PARAMETER);
        let mut s = self.state.lock();
        h.gives.store(true, Release);
        match code {
            SET_STATE => {
                let state = number()?;
                note!("the filtering engine is in state {state}");
                let live = Live { running: state == RUNNING, ..(*s.live).clone() };
                self.set(&mut s, live);
                Ok(vec![])
            }
            CHANGE => {
                let mut next = s.next.clone().unwrap_or_else(|| s.live.policy.clone());
                let change = filters::read(b).inspect_err(|e| gap!("a change of filters is not understood: {e:#x}"))?;
                next.change(change, |n| s.live.callout(n))?;
                s.next = Some(next);
                Ok(vec![])
            }
            COMMIT => {
                let Some(policy) = s.next.take() else { return Ok(vec![0; LAYERS]) };
                note!("{} filters are in force", policy.len());
                let touched = policy.layers() | s.live.policy.layers();
                let live = Live { policy, ..(*s.live).clone() };
                self.set(&mut s, live);
                // For each layer, whether anything may have changed.
                Ok((0..LAYERS).map(|l| (touched >> l & 1) as u8).collect())
            }
            ABORT => {
                s.next = None;
                Ok(vec![])
            }
            RESET => {
                s.next = None;
                let live = Live { policy: Policy::default(), ..(*s.live).clone() };
                self.set(&mut s, live);
                Ok(vec![])
            }
            ADD_CALLOUT => {
                let (key, _) = b.split_at_checked(16).ok_or(INVALID_PARAMETER)?;
                s.numbers += 1;
                let n = FIRST + s.numbers;
                let mut live = (*s.live).clone();
                live.callouts.insert(n, known(key));
                self.set(&mut s, live);
                Ok(n.to_le_bytes().to_vec())
            }
            // Ways to find filters faster, by values that many have. The filters are complete
            // without them.
            ADD_INDEX => {
                s.numbers += 1;
                Ok((FIRST + s.numbers).to_le_bytes().to_vec())
            }
            DELETE_INDEX | ADD_CACHE | DELETE_CACHE => Ok(vec![]),
            // No driver here asks the engine for anything.
            _ if SET_ACCESS.contains(&code) => Ok(vec![]),
            _ => {
                gap!("filter request {code:#x}, {} bytes", b.len());
                Err(NOT_SUPPORTED)
            }
        }
    }
}

/// Which device a path names.
fn device(path: &str) -> Option<Kind> {
    const ALL: [(&str, &str, Kind); 5] = [
        (r"\device\wfp", r"\??\wfpdev", Kind::Engine),
        (r"\device\wfpale", r"\??\wfpale", Kind::Programs),
        (r"\device\nxtipsec", r"\??\nxtipsecdevice", Kind::Ipsec),
        (r"\device\mps", r"\??\mpsdevice", Kind::Firewall),
        (r"\device\ipsecdosp", r"\??\ipsecdospdevice", Kind::Ipsec),
    ];
    ALL.iter().find(|d| path.eq_ignore_ascii_case(d.0) || path.eq_ignore_ascii_case(d.1)).map(|d| d.2)
}

/// Whether the caller may open one: the filtering engine is the service BFE, the firewall MpsSvc.
fn may_open(kind: Kind) -> bool {
    const ENABLED: u32 = 4;
    let service = match kind {
        Kind::Engine | Kind::Programs => [80, 1383147646, 27650227, 2710666058, 1662982300, 1023958487],
        Kind::Firewall => [80, 3088073201, 1464728630, 1879813800, 1107566885, 823218052],
        Kind::Ipsec => return true,
    };
    let service = sid(5, &service);
    token::effective().state.lock().groups.iter().any(|(s, a)| a & ENABLED != 0 && *s == service)
}

pub fn open(cx: &mut Cx, path: &str, options: u32) -> Result<Option<Status>> {
    let Some(kind) = device(path) else { return Ok(None) };
    if !may_open(kind) {
        note!("only its service may open {path}");
        return Err(ACCESS_DENIED);
    }
    let h = Handle { io: Io::new(options), kind, gives: false.into() };
    let flags = super::Attributes::read(cx.a(2)).handle();
    cx.put(0, ob::create_as(Object::Filters(h.into()), None, cx.d(1), flags)?.0);
    // FILE_OPENED
    cx.put(3, [0u64, 1]);
    Ok(Some(SUCCESS))
}
/// The last handle is gone.
pub fn closed(h: &Handle) {
    if h.gives.load(Acquire) {
        note!("the filtering engine is gone");
        kernel().filters.reset();
    }
}

impl Handle {
    pub fn path(&self) -> &'static str {
        match self.kind {
            Kind::Engine => r"\Device\WFP",
            Kind::Programs => r"\Device\WfpAle",
            Kind::Ipsec => r"\Device\NXTIPSEC",
            Kind::Firewall => r"\Device\MPS",
        }
    }
}

/// NtDeviceIoControlFile.
pub fn control(cx: &mut Cx, h: &Arc<Handle>) -> Result<Status> {
    let c = io::begin(cx)?;
    let (code, out, room) = (cx.d(5), cx.a(8), cx.d(9) as usize);
    if (h.kind, code) == (Kind::Firewall, firewall::LISTEN) {
        return firewall::listen(cx, h, c, out, room);
    }
    let b = if cx.a(6) == 0 { vec![] } else { unsafe { vm::bytes(cx.a(6), cx.d(7) as usize) } };
    let result = match (h.kind, code) {
        (Kind::Engine, _) => kernel().filters.request(h, code, &b),
        // No options are what there is.
        (Kind::Programs, SET_OPTIONS | SET_MORE_OPTIONS) if b.iter().all(|b| *b == 0) => Ok(vec![]),
        _ => {
            gap!("request {code:#x} to {}", h.path());
            Err(NOT_SUPPORTED)
        }
    };
    let result = result.and_then(|data| {
        if data.len() > room {
            return Err(BUFFER_TOO_SMALL);
        }
        unsafe { vm::store(out, &data) };
        Ok((SUCCESS, data.len() as u64))
    });
    c.end(cx, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn end(text: &str, port: u16) -> End {
        let mut address = [0; 16];
        let v6 = match text.parse().unwrap() {
            std::net::IpAddr::V4(a) => {
                address[..4].copy_from_slice(&a.octets());
                false
            }
            std::net::IpAddr::V6(a) => {
                address = a.octets();
                true
            }
        };
        End { address, v6, port: Some(port) }
    }

    #[test]
    fn nobody_connects_from_outside_before_the_engine_runs() {
        let owner = Owner::of(r"\??\C:\A.exe", 8);
        let f = Filters::default();
        let ask = |f: &Filters, place, flags| {
            f.allow(&Question { place, owner: &owner, protocol: 6, near: None, far: Some(end("10.0.0.1", 9)), error: None, flags })
        };
        let all = |f: &Filters| [ask(f, Place::Accept, 0), ask(f, Place::Accept, LOOPBACK), ask(f, Place::Connect, 0)];
        assert_eq!(all(&f), [false, true, true]);
        let h = Handle { io: Io::new(0), kind: Kind::Engine, gives: false.into() };
        assert_eq!(f.request(&h, SET_STATE, &[3, 0, 0, 0]), Ok(vec![]));
        assert_eq!(all(&f), [true, true, true]);
        assert_eq!(f.request(&h, SET_STATE, &[0, 0, 0, 0]), Ok(vec![]));
        assert_eq!(all(&f), [false, true, true]);
        let before = f.changes();
        f.reset();
        assert!(f.changes() > before && h.gives.load(Acquire));
        assert_eq!(f.request(&h, 0x12_8038, &[]), Err(NOT_SUPPORTED));
        assert_eq!(f.request(&h, CHANGE, &[0; 40]), Err(INVALID_PARAMETER));
    }

    #[test]
    fn what_a_socket_says_of_itself() {
        let owner = Owner::of(r"\??\C:\Windows\A.exe", 8);
        let (near, far) = (Some(end("127.0.0.1", 80)), Some(end("::1", 90)));
        let q = Question { place: Place::Connect, owner: &owner, protocol: 17, near, far, error: None, flags: LOOPBACK };
        let text = "\\device\\harddiskvolume1\\windows\\a.exe\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(q.value(Field::App), Some(Value::Bytes(text)));
        assert_eq!(q.value(Field::Near), Some(Value::Number(0x7F00_0001)));
        assert_eq!((q.value(Field::NearKind), q.value(Field::FarPort)), (Some(Value::Number(1)), Some(Value::Number(90))));
        assert_eq!(q.value(Field::Package), Some(Value::Sid(sid(0, &[0]))));
        assert_eq!(q.value(Field::Interface), Some(Value::Number(24)));
        assert_eq!([q.value(Field::Kind), q.value(Field::Code)], [None, None]);
        let e = Question { place: Place::Error, error: Some((3, 1)), ..q };
        assert_eq!([e.value(Field::Kind), e.value(Field::Code)], [3, 1].map(|n| Some(Value::Number(n))));
        assert_eq!(Question { flags: 0, ..q }.value(Field::Interface), None);
        // Without an adapter there is no way outside, and the one within has no number.
        assert_eq!([Field::Luid, Field::Profile, Field::Epoch].map(|f| q.value(f)), [None, None, None]);
        assert_eq!([end("0.0.0.0", 0), end("::", 0), end("224.0.0.1", 0), end("ff02::1", 0)].map(|e| e.kind()), [0, 0, 3, 3]);
    }

    #[test]
    fn names_of_devices() {
        assert_eq!(device(r"\??\WFPDev"), Some(Kind::Engine));
        assert_eq!(device(r"\Device\NXTIPSEC"), Some(Kind::Ipsec));
        assert_eq!(device(r"\Device\Wfp2"), None);
    }
}

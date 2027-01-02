//! What programs ask the network store: tables of interfaces, addresses, routes, connections.
//! Without `--net` guests have only sockets among themselves, so there are only these and the
//! one compartment that everything is in. With it they have the one [`adapter`].
//!
//! Services write down here what they find out about the network or are told by the user, for
//! the firewall and others to read. What the host alone decides cannot be changed.
use super::{
    Blob, Cx, access,
    adapter::{self, Adapter, Limits, adapter},
    afd::{self, LISTENS, Seen},
    echo,
    io,
    narrow,
    news::{self, Kind, Wish},
    sddl,
    security::{self, mapping},
    token::effective,
};
use crate::{
    kernel::{kernel, thread},
    lock::Mutex,
    status::*,
    vm::{self, read},
};
use std::sync::{Arc, atomic::Ordering::Relaxed};

const PARAMETER: u32 = 0x12_0007;
const SET_PARAMETER: u32 = 0x12_000B;
const ROW: u32 = 0x12_000F;
const SET_ROW: u32 = 0x12_0013;
const ROWS: u32 = 0x12_001B;
/// The service that tells of changes registers for news of a table. See [`news`].
const REGISTER: u32 = 0x12_001F;
const DEREGISTER: u32 = 0x12_0023;
/// Waits for the next change of a table, without the service, and gives up such a call.
const WAIT: u32 = 0x12_003F;
const GIVE_UP: u32 = 0x12_0040;
/// The store of what is the case, and not of what is kept.
const ACTIVE: u32 = 1;

/// The modules of interfaces and of the two versions of the protocol, by the part of their
/// identifiers that differs from others'.
const INTERFACES: u32 = 0xEB00_4A11;
pub const VERSION_4: u32 = 0xEB00_4A00;
pub const VERSION_6: u32 = 0xEB00_4A01;
/// And those of who uses them.
const DATAGRAMS: u32 = 0xEB00_4A02;
const STREAMS: u32 = 0xEB00_4A03;

// Tables of the protocols. The first tells the best way to the address in the key.
const BEST: u32 = 0;
/// How the protocol is set up in a compartment, and for all of them, with counts.
const SETUP: u32 = 2;
const PROTOCOL: u32 = 6;
/// Nothing is kept there: to write a row is to ask for an echo.
pub const ECHOES: u32 = 4;
const PROTOCOL_INTERFACES: u32 = 7;
const ADDRESSES: u32 = 10;
const NEIGHBOURS: u32 = 11;
const ROUTES: u32 = 16;

// Tables of connections: all of them, or those only that have another end or that have none.
const EVERY: u32 = 3;
const CONNECTIONS: u32 = 4;
const LISTENERS: u32 = 5;
/// And the one of sockets for datagrams.
const PORTS: u32 = 1;

// Tables of the module of interfaces. The first two have the same rows in different forms.
const ALL: u32 = 0;
const SHORT: u32 = 1;
/// Their long numbers by the short ones.
const BY_INDEX: u32 = 2;
const COMPARTMENTS: u32 = 7;
/// The compartments of the thread that asks, of a session and of a job.
const OF_THREAD: u32 = 8;
const OF_SESSION: u32 = 9;
const OF_JOB: u32 = 16;
/// Compartments by their identifiers.
const BY_GUID: u32 = 11;

/// The identifier that the default compartment has on every system.
const GUID: [u8; 16] = [0x82, 0x29, 0x06, 0xB1, 0x18, 0x2B, 0x4F, 0x4B, 0xB3, 0xD5, 0xA7, 0x8D, 0xDB, 0x9C, 0xDD, 0x49];
const DEFAULT: u32 = 1;

/// The parts of a row: what can be changed, what changes by itself, and what never does.
type Row = [Vec<u8>; 3];

/// What is kept of an interface for one version of the protocol.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct Kept {
    /// The kind of network that it leads to: 0 a public one, 1 a private one, 2 one with a domain.
    category: u32,
    /// Which of the networks that are known it is, by its identifier.
    network: [u8; 16],
    /// How far one gets, as the service has found by trying: 0 unknown, 1 nowhere, 2 nearby,
    /// 3 the internet, 4 to some of it, 5 hidden.
    reach: u32,
}
/// Where these are in the part of the row that can be changed.
const CATEGORY: usize = 0x10;
const NETWORK: usize = 0xC0;
const REACH: usize = 0xD0;
/// Members that the calls of the system leave as they are with zero, and not with all bits set:
/// times, the size of packets, and one that is not known.
const ZERO_KEEPS: [std::ops::Range<usize>; 3] = [0x20..0x2C, 0x78..0x7C, 0xD8..0xDC];

/// By version, 4 and 6.
pub type State = Mutex<[Kept; 2]>;

impl Kept {
    fn put(&self, row: &mut [u8]) {
        row[CATEGORY..CATEGORY + 4].copy_from_slice(&self.category.to_le_bytes());
        row[NETWORK..NETWORK + 16].copy_from_slice(&self.network);
        row[REACH..REACH + 4].copy_from_slice(&self.reach.to_le_bytes());
    }
    /// What is kept after a row was written over `now`. All bits of a member set is for no change.
    fn with(&self, now: &[u8], new: &[u8]) -> Result<Kept> {
        let mut kept = *self;
        let word = |at: usize, most| match u32::from_le_bytes(new[at..at + 4].try_into().unwrap()) {
            u32::MAX => Ok(None),
            n if n > most => Err(INVALID_PARAMETER),
            n => Ok(Some(n)),
        };
        kept.category = word(CATEGORY, 2)?.unwrap_or(kept.category);
        kept.reach = word(REACH, 5)?.unwrap_or(kept.reach);
        let network = &new[NETWORK..NETWORK + 16];
        if network.iter().any(|b| *b != 0xFF) {
            kept.network.copy_from_slice(network);
        }
        let ours = [CATEGORY..CATEGORY + 4, NETWORK..NETWORK + 16, REACH..REACH + 4];
        let fixed = (0..now.len()).filter(|i| !ours.iter().any(|r| r.contains(i)));
        for i in fixed.filter(|i| new[*i] != 0xFF && new[*i] != now[*i]) {
            if new[i] != 0 || !ZERO_KEEPS.iter().any(|r| r.contains(&i)) {
                gap!("network store: {:#x} at {i:#x} of an interface's row", new[i]);
                return Err(NOT_SUPPORTED);
            }
        }
        Ok(kept)
    }
}
/// The kind of network that the adapter leads to.
pub fn category(v6: bool) -> u32 {
    kernel().network.lock()[usize::from(v6)].category
}

/// Writes a part of a row that exists: the whole one that can be changed if `at` is zero.
fn write(module: u32, table: u32, key: &[u8], at: usize, data: &[u8]) -> Result<()> {
    if (module, table, at) == (INTERFACES, OF_THREAD, 4) {
        // There is only one scope: it and all of them are the same. Anybody may for himself.
        return match data.try_into().map(u32::from_le_bytes) {
            Ok(n @ (0 | u32::MAX)) => {
                thread().scope.store(n, Relaxed);
                Ok(())
            }
            _ => Err(INVALID_PARAMETER),
        };
    }
    let v6 = module == VERSION_6;
    if !(v6 || module == VERSION_4) || table != PROTOCOL_INTERFACES {
        gap!("network store: writing to module {module:x} table {table} at {at:#x}");
        return Err(NOT_SUPPORTED);
    }
    may_write()?;
    let mut all = kernel().network.lock();
    let (_, [now, ..]) = rows(module, table, adapter(), &all).into_iter().find(|r| r.0 == key).ok_or(NOT_FOUND)?;
    let mut new = vec![0xFF; now.len()];
    new.get_mut(at..at + data.len()).ok_or(INVALID_PARAMETER)?.copy_from_slice(data);
    let kept = &mut all[usize::from(v6)];
    let before = *kept;
    *kept = kept.with(&now, &new)?;
    let same = *kept == before;
    note!("network store: version {} has {kept:x?}", if v6 { 6 } else { 4 });
    drop(all);
    if !same {
        kernel().news.changed(module, table, key, Kind::Changed);
    }
    Ok(())
}
/// The part of a row that can be changed, as it is now.
pub fn changeable(module: u32, table: u32, key: &[u8]) -> Option<Vec<u8>> {
    let all = rows(module, table, adapter(), &kernel().network.lock());
    all.into_iter().find(|r| r.0 == key).map(|r| r.1[0].clone())
}

/// What has happened to the rows of a table between two ways in which the adapter was.
fn differences(module: u32, table: u32, [old, new]: [&Adapter; 2], kept: &[Kept; 2]) -> Vec<(Vec<u8>, Kind)> {
    let [old, new] = [old, new].map(|a| rows(module, table, Some(a), kept));
    let gone = old.iter().filter(|o| !new.iter().any(|n| n.0 == o.0)).map(|o| (o.0.clone(), Kind::Deleted));
    let now = new.iter().filter_map(|n| match old.iter().find(|o| o.0 == n.0) {
        None => Some((n.0.clone(), Kind::Added)),
        Some(o) => (o.1 != n.1).then(|| (n.0.clone(), Kind::Changed)),
    });
    gone.chain(now).collect()
}
/// Tells who wants to know that the adapter is another than it was.
pub fn changed(how: [&Adapter; 2]) {
    let kept = *kernel().network.lock();
    let of = |v| [PROTOCOL_INTERFACES, ADDRESSES, ROUTES].map(|t| (v, t));
    let all = [(INTERFACES, ALL), (INTERFACES, SHORT)].into_iter().chain(of(VERSION_4)).chain(of(VERSION_6));
    for (module, table) in all {
        for (key, kind) in differences(module, table, how, &kept) {
            kernel().news.changed(module, table, &key, kind);
        }
    }
}

/// Whether a request is for [`wait`]: the others never have to.
pub fn waits(code: u32) -> bool {
    matches!(code, WAIT | GIVE_UP)
}
/// Waits for the next change of a table, or gives up such a call.
pub fn wait(cx: &mut Cx) -> Result<Status> {
    let c = io::begin(cx)?;
    let wide = narrow::pointer() == 8;
    let given = bytes(cx.a(6), (cx.d(7) as usize).min(0x40));
    let word = |at: usize| {
        if wide {
            given.get(at..at + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        } else {
            given.get(at..at + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()).into())
        }
    };
    let size = narrow::pointer() as usize;
    if cx.d(5) == GIVE_UP {
        // By the place of its result.
        let found = word(0).is_some_and(news::give_up);
        return c.end(cx, if found { Ok((SUCCESS, 0)) } else { Err(NOT_FOUND) });
    }
    let what = word(size).filter(|id| *id != 0).zip(word(2 * size));
    let Some((id, table)) = what else { return c.end(cx, Err(INVALID_PARAMETER)) };
    let (module, table) = (unsafe { read::<u32>(id + 8) }, table as u32);
    note!("network store: waits for a change in module {module:x} table {table}");
    c.run(cx, Arc::new(news::Waits), (0, 0), (None, false), |r| {
        if let Some(r) = r {
            kernel().news.wait(module, table, r.clone());
        }
        Err(PENDING)
    })
}

/// The services of the network do, and who may set up the network.
fn may_write() -> Result<()> {
    let d = sddl::parse("O:BAG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;LS)(A;;FA;;;NS)(A;;FA;;;NO)")?;
    let token = effective();
    security::may_act(&token)?;
    access::granted(&d, &token, 2, &mapping("File")).map(|_| ())
}

/// The rows of a table with their keys.
fn rows(module: u32, table: u32, adapter: Option<&Adapter>, kept: &[Kept; 2]) -> Vec<(Vec<u8>, Row)> {
    if let Some(r) = compartment(module, table) {
        return vec![r];
    }
    if let Some(r) = sockets(module, table) {
        return r;
    }
    let Some(a) = adapter else { return vec![] };
    let luid = adapter::LUID.to_le_bytes().to_vec();
    match (module, table) {
        (INTERFACES, ALL) => vec![(luid, interface(a))],
        (INTERFACES, SHORT) => vec![(luid, short(a))],
        (INTERFACES, BY_INDEX) => vec![(adapter::INDEX.to_le_bytes().to_vec(), [vec![], vec![], luid])],
        (VERSION_4, PROTOCOL_INTERFACES) => vec![(luid, protocol(a, &kept[0]))],
        (VERSION_6, PROTOCOL_INTERFACES) if !a.v6.is_empty() => vec![(luid, protocol(a, &kept[1]))],
        // Without a connection neither leads anywhere.
        (VERSION_4 | VERSION_6, ADDRESSES | ROUTES) if !a.on => vec![],
        (VERSION_4, ADDRESSES) => vec![([&luid[..], &a.v4.0].concat(), address(a.v4.1))],
        (VERSION_6, ADDRESSES) => a.v6.iter().map(|v| ([&luid[..], &v.0].concat(), address(v.1))).collect(),
        (VERSION_4, ROUTES) => routes(&[a.v4], Some(a.gate4)).iter().map(|r| r.row()).collect(),
        (VERSION_6, ROUTES) => routes(&a.v6, a.gate6).iter().map(|r| r.row()).collect(),
        (VERSION_6, PROTOCOL_INTERFACES) => vec![],
        // Nobody here has looked for the hardware address of another machine.
        (VERSION_4 | VERSION_6, NEIGHBOURS) => vec![],
        // These have no rows, and answer with one.
        (VERSION_4 | VERSION_6, BEST | SETUP | PROTOCOL) => vec![],
        _ => {
            static TOLD: Mutex<Vec<(u32, u32)>> = Mutex::new(vec![]);
            let mut told = TOLD.lock();
            if !told.contains(&(module, table)) {
                gap!("network store: rows of module {module:x} table {table}");
                told.push((module, table));
            }
            vec![]
        }
    }
}

/// The rows of a table of sockets.
fn sockets(module: u32, table: u32) -> Option<Vec<(Vec<u8>, Row)>> {
    let streams = match (module, table) {
        (STREAMS, EVERY | CONNECTIONS | LISTENERS) => true,
        (DATAGRAMS, PORTS) => false,
        _ => return None,
    };
    let wanted = |s: &Seen| table != if s.state == LISTENS { CONNECTIONS } else { LISTENERS };
    let all = afd::seen(streams);
    Some(all.iter().filter(|s| !streams || wanted(s)).map(|s| if streams { stream(s) } else { port(s) }).collect())
}
/// An address as long as the longest one, or one of nobody in the family of `like`.
fn end(a: &[u8], like: &[u8]) -> Vec<u8> {
    let mut v = if a.is_empty() { like[..2].to_vec() } else { a.to_vec() };
    v.resize(0x1C, 0);
    v
}
/// A connection, by both of its ends.
fn stream(s: &Seen) -> (Vec<u8>, Row) {
    let own = Blob::default().at(3).b(s.both.into()).at(0xC).d(s.pid).q(s.born).q(s.service.into());
    ([end(&s.near, &[]), end(&s.far, &s.near)].concat(), [vec![], Blob::default().d(s.state).at(0x18).0, own.0])
}
/// A socket for datagrams, by its own address.
fn port(s: &Seen) -> (Vec<u8>, Row) {
    let own = Blob::default().d(s.pid).b(s.both.into()).at(8).q(s.born).at(0x18).q(s.service.into());
    (end(&s.near, &[]), [vec![], and(Blob::default(), &end(&s.far, &s.near)).at(0x20).0, own.0])
}

/// A text of a fixed size behind its length in bytes.
fn text(b: Blob, s: &str, size: usize) -> Blob {
    let n = 2 * s.encode_utf16().count();
    b.w(n as u16).wide(s).zero(size - 2 - n)
}
/// The hardware address behind its length.
fn hardware(b: Blob) -> Blob {
    let n = adapter::HARDWARE.len();
    and(b.w(n as u16), &adapter::HARDWARE).zero(32 - n)
}
fn and(b: Blob, more: &[u8]) -> Blob {
    Blob([&b.0[..], more].concat())
}

const ETHERNET: u16 = 6;
/// Whether it is wanted, and whether it works, where 2 is for no.
const UP: u32 = 1;
const CONNECTED: u32 = 1;
fn state(a: &Adapter) -> u32 {
    if a.on { UP } else { 2 }
}
/// What the speed is when nobody knows it.
const UNKNOWN: u64 = u64::MAX;

/// What never changes of the interface: number, description, kind, identifier. `SHORT` has the
/// hardware address among the rest, `ALL` has it here.
fn fixed(whole: bool) -> Vec<u8> {
    let b = text(Blob::default().d(adapter::INDEX), adapter::DESCRIPTION, 0x204);
    // Broadcast, in both directions, always there.
    let b = and(b.w(ETHERNET).at(0x20C).d(2).d(0).d(1), &adapter::GUID);
    // It has a connector and is a piece of hardware; the medium is 802.3, twice.
    let b = b.d(1);
    let b = if whole { and(b, &adapter::HARDWARE).at(0x24C).d(1).d(0).d(14) } else { b.d(1).d(0).d(14) };
    b.0
}
fn interface(a: &Adapter) -> Row {
    let speed = a.speed.unwrap_or(UNKNOWN);
    let b = text(Blob::default().at(0x10).d(UP), adapter::NAME, 0x204);
    let changeable = hardware(b).at(0x444).0;
    let counted = Blob::default().d(state(a)).d(0).d(state(a)).d(0).d(a.mtu).d(0).q(speed).q(speed);
    [changeable, counted.at(0xD0).d(DEFAULT).d(0).0, fixed(true)]
}
fn short(a: &Adapter) -> Row {
    let speed = a.speed.unwrap_or(UNKNOWN);
    let b = text(Blob::default().d(DEFAULT).at(0x14), adapter::NAME, 0x204);
    let b = hardware(b.d(state(a)).d(0).d(a.mtu)).at(0x248);
    let b = and(b, &adapter::HARDWARE).at(0x268).d(UP).at(0x270).q(speed).q(speed);
    [vec![], b.at(0x284).d(state(a)).at(0x290).0, fixed(false)]
}

/// How a version of the protocol is set up on the interface.
fn protocol(a: &Adapter, kept: &Kept) -> Row {
    // Neighbours are looked for, the metric is found by itself, and no router is asked.
    let b = Blob::default().at(5).b(1).b(1).at(0x1C).d(METRIC);
    // Times in milliseconds: neighbours are there for so long, are asked again after, and the
    // size of packets on a way is tried again after.
    let b = b.d(30_000).d(1000).d(600_000);
    let mut changeable = b.at(0x78).d(a.mtu).at(0xF0).0;
    kept.put(&mut changeable);
    let counted = Blob::default().d(adapter::INDEX).d(DEFAULT).d(0).d(30_000).d(if a.on { CONNECTED } else { 0 }).at(0x58).0;
    [changeable, counted, Blob::default().b(1).b(1).at(4).d(a.epoch).at(0x20).0]
}
const METRIC: u32 = 25;

/// How a version of the protocol is set up. Nobody counts its packets: those between guests never
/// become any, and those of the host are not theirs alone.
fn setup(module: u32, table: u32, adapter: Option<&Adapter>) -> Option<Row> {
    /// Nothing is passed on between networks.
    const ENDS_HERE: u32 = 1;
    if table == PROTOCOL {
        let limits = adapter.map_or_else(Limits::read, |a| a.limits);
        let all = Blob::default().at(0x18).d(limits.life).at(0x9C).0;
        return Some([all, vec![0; 0xD0], limits.parts.to_le_bytes().to_vec()]);
    }
    let count = |table| rows(module, table, adapter, &Default::default()).len() as u32;
    let found = Blob::default().d(count(PROTOCOL_INTERFACES)).d(count(ROUTES)).d(0).d(count(ADDRESSES));
    Some([Blob::default().d(ENDS_HERE).d(0).d(u32::MAX).d(0).0, found.0, vec![]])
}

/// Of an address: for ever, set by hand, and nobody else has it.
fn address(len: u8) -> Row {
    const PREFERRED: u32 = 4;
    let b = Blob::default().d(u32::MAX).d(u32::MAX).d(1).d(1).b(len).at(0x1C);
    [b.0, Blob::default().d(0).d(PREFERRED).0, vec![0; 8]]
}

/// A way to the addresses that begin like `to`. N is the length of an address.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Route<const N: usize> {
    to: [u8; N],
    len: u8,
    gate: [u8; N],
}
fn routes<const N: usize>(own: &[adapter::Address<N>], gate: Option<[u8; N]>) -> Vec<Route<N>> {
    let none = [0; N];
    let mut all = vec![];
    if let Some(gate) = gate.filter(|_| !own.is_empty()) {
        all.push(Route { to: none, len: 0, gate });
    }
    for (a, len) in own {
        let net = std::array::from_fn(|i| a[i] & !(0xFFu32 >> len.saturating_sub(8 * i as u8).min(8)) as u8);
        all.push(Route { to: net, len: *len, gate: none });
        if usize::from(*len) < 8 * N {
            all.push(Route { to: *a, len: 8 * N as u8, gate: none });
        }
    }
    all
}
impl<const N: usize> Route<N> {
    fn key(&self) -> Vec<u8> {
        let b = and(Blob::default().d(DEFAULT), &self.to).b(self.len);
        // After an address of version 6 there is room for what the sender's has to begin with.
        let b = b.at(if N == 4 { 0x18 } else { 0x28 }).q(adapter::LUID);
        let b = and(b.zero(8), &self.gate);
        b.at(if N == 4 { 0x30 } else { 0x48 }).0
    }
    /// For ever, and set by hand.
    fn changeable(&self) -> Blob {
        const BY_HAND: u32 = 3;
        let own = u8::from(usize::from(self.len) == 8 * N);
        Blob::default().d(0).d(u32::MAX).d(u32::MAX).d(0).d(BY_HAND).b(own).b(0).b(0).b(1).zero(4)
    }
    fn row(&self) -> (Vec<u8>, Row) {
        let age = vec![0; if N == 4 { 0x14 } else { 0x20 }];
        (self.key(), [self.changeable().zero(4).0, age, Blob::default().d(0).d(adapter::INDEX).0])
    }
    fn leads(&self, to: &[u8]) -> bool {
        (0..usize::from(self.len)).all(|i| (self.to[i / 8] ^ to[i / 8]) & 0x80 >> (i % 8) == 0)
    }
}
/// The best way to an address, and which of the own ones to speak from.
fn best<const N: usize>(own: &[adapter::Address<N>], gate: Option<[u8; N]>, key: &[u8]) -> Option<Row> {
    let to = key.get(4..4 + N)?;
    let r = *routes(own, gate).iter().filter(|r| r.leads(to)).max_by_key(|r| r.len)?;
    // The same network if there is a choice.
    let begins = |a: &[u8; N]| a.iter().zip(to).take_while(|(a, b)| a == b).count();
    let from = own.iter().max_by_key(|a| begins(&a.0))?.0;
    let (after, whole) = if N == 4 { (0x54, 0x68) } else { (0x78, 0x98) };
    let b = and(Blob(r.key()), &r.changeable().0).at(after).d(0).d(adapter::INDEX).d(0);
    Some([vec![], and(b, &from).at(whole).0, vec![]])
}

/// The only row of a table about compartments with its key.
fn compartment(module: u32, table: u32) -> Option<(Vec<u8>, Row)> {
    let id = DEFAULT.to_le_bytes();
    let compartment = || {
        let mut v = vec![0; 0x668];
        v[0x654..0x664].copy_from_slice(&GUID);
        v
    };
    let (key, changeable, fixed) = match (module, table) {
        (INTERFACES, COMPARTMENTS) => (id.to_vec(), compartment(), vec![]),
        (INTERFACES, BY_GUID) => (GUID.to_vec(), vec![], id.to_vec()),
        // With the scope, which is the whole compartment.
        (INTERFACES, OF_THREAD | OF_SESSION | OF_JOB) => (vec![], [id, [0; 4]].concat(), vec![]),
        _ => return None,
    };
    Some((key, [changeable, vec![], fixed]))
}

fn bytes(at: u64, len: usize) -> Vec<u8> {
    unsafe { vm::bytes(at, len) }
}
/// Copies what there is to where it is wanted, and nothing beyond.
fn copy(from: &[u8], to: u64, len: usize) {
    if to != 0 {
        unsafe { vm::store(to, &from[..from.len().min(len)]) };
    }
}

/// Takes a wish for news of a table, or takes it back.
fn register(code: u32, b: &[u8]) -> Result<()> {
    news::may_register()?;
    let word = |i: usize| b.as_chunks().0.get(i).map(|w| u64::from_le_bytes(*w)).ok_or(INVALID_PARAMETER);
    let (id, table, me) = (word(1)?, word(2)? as u32, thread().pid);
    // The service itself reads the module once the kernel has taken a wish, so there must be one.
    // Calls that reach a restarted service in another encoding than it expects have none.
    if id == 0 {
        return Err(INVALID_PARAMETER);
    }
    let module: u32 = unsafe { read(id + 8) };
    if code == DEREGISTER {
        note!("network store: no more news of module {module:x} table {table}");
        return kernel().news.remove(me, module, table, word(3)?);
    }
    let (wish, to) = Wish::read(module, table, b)?;
    note!("network store: {wish:x?}");
    // Before it is kept, as writing may fail.
    super::put(to, 0u64);
    super::put(to, kernel().news.add(me, wish)?);
    news::start();
    Ok(())
}

pub fn control(cx: &mut Cx) -> Result<(Status, u64)> {
    let (code, input) = (cx.d(5), cx.a(6));
    match code {
        PARAMETER | ROW | ROWS => {}
        SET_PARAMETER | SET_ROW if narrow::pointer() == 8 => {}
        REGISTER | DEREGISTER if narrow::pointer() == 8 => return register(code, &bytes(input, cx.d(7) as usize)).map(|()| (SUCCESS, 0)),
        _ => {
            gap!("network store request {code:#x}");
            return Err(NOT_SUPPORTED);
        }
    }
    // Only the fifth word is two numbers, and the last of a question for a parameter.
    let pointers = [0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13].map(|i| 4 * i);
    let given = narrow::widened(input, cx.d(7) as usize, if code == PARAMETER { &pointers[..8] } else { &pointers });
    let word = |i: usize| given.as_chunks().0.get(i).map(|w| u64::from_le_bytes(*w)).ok_or(INVALID_PARAMETER);
    let (id, table) = (word(2)?, word(3)? as u32);
    if id == 0 {
        return Err(INVALID_PARAMETER);
    }
    // A length and a kind come before the identifier.
    let module: u32 = unsafe { read(id + 8) };
    note!("network store {code:#x} module {module:x} table {table}");
    if let (SET_ROW, VERSION_4 | VERSION_6, ECHOES) = (code, module, table) {
        /// The other half of the word is what is to be done with the row.
        const SEND: u64 = 6 << 32 | ACTIVE as u64;
        const FORGET: u64 = 7 << 32 | ACTIVE as u64;
        let key = bytes(word(5)?, (word(6)? as u32).min(0x40) as usize);
        match word(4)? {
            SEND => echo::send(module == VERSION_6, &key, &bytes(word(7)?, (word(8)? as u32).min(0x100) as usize))?,
            FORGET => echo::cancel(&key),
            _ => return Err(NOT_SUPPORTED),
        }
        return Ok((SUCCESS, 0));
    }
    if let SET_PARAMETER | SET_ROW = code {
        // Like the questions; what would be kept for the next start, or makes a new row, is not.
        if word(4)? != ACTIVE.into() {
            gap!("network store: writing to module {module:x} table {table} with {:#x}", word(4)?);
            return Err(NOT_SUPPORTED);
        }
        let key = bytes(word(5)?, word(6)? as u32 as usize);
        let (from, len, at) = match code {
            SET_ROW => (word(7)?, word(8)?, 0),
            _ if word(7)? != 0 => return Err(INVALID_PARAMETER),
            _ => (word(8)?, word(9)? & 0xFFFF_FFFF, word(9)? >> 32),
        };
        if len > 0x1000 || at > 0x1000 {
            return Err(INVALID_PARAMETER);
        }
        return write(module, table, &key, at as usize, &bytes(from, len as usize)).map(|()| (SUCCESS, 0));
    }
    // What is kept for the next start is nothing: the adapter is found anew.
    let now = word(4)? as u32 == ACTIVE;
    let mut all = rows(module, table, adapter().filter(|_| now), &kernel().network.lock());
    if (module, table) == (INTERFACES, OF_THREAD) {
        all[0].1[0][4..].copy_from_slice(&thread().scope.load(Relaxed).to_le_bytes());
    }
    if code == ROWS {
        let room = word(13)? as u32;
        let count = input + if narrow::pointer() == 4 { 4 * 14 } else { 8 * 13 };
        super::put(count, all.len() as u32);
        let wanted = [5, 7, 9, 11].map(|i| Ok::<_, Status>((word(i)?, word(i + 1)? as usize)));
        if room < all.len() as u32 {
            let any = wanted.iter().any(|w| w.is_ok_and(|w| w.0 != 0));
            return Ok((if any { MORE_ENTRIES } else { SUCCESS }, 0));
        }
        for (i, w) in wanted.into_iter().enumerate() {
            let (to, len) = w?;
            for (n, (key, parts)) in all.iter().enumerate().filter(|_| to != 0) {
                copy(if i == 0 { key } else { &parts[i - 1] }, to + (n * len) as u64, len);
            }
        }
        return Ok((SUCCESS, 0));
    }
    let given_key = bytes(word(5)?, word(6)? as u32 as usize);
    let found = match (module, table, adapter()) {
        (VERSION_4 | VERSION_6, SETUP | PROTOCOL, _) => setup(module, table, adapter().filter(|_| now)),
        (VERSION_4, BEST, Some(a)) if a.on => best(&[a.v4], Some(a.gate4), &given_key),
        (VERSION_6, BEST, Some(a)) if a.on => best(&a.v6, a.gate6, &given_key),
        _ => all.into_iter().find(|r| r.0.is_empty() || r.0 == given_key).map(|r| r.1),
    };
    let Some(parts) = found else {
        if given_key.is_empty() {
            gap!("network store: module {module:x} table {table}, which has no key");
        }
        return Err(NOT_FOUND);
    };
    if code == ROW {
        for (part, i) in parts.iter().zip([7, 9, 11]) {
            copy(part, word(i)?, word(i + 1)? as usize);
        }
        return Ok((SUCCESS, 0));
    }
    // One member: which part, where to, its length and its place.
    let (part, to, place) = (word(7)? as u32, word(8)?, word(9)?);
    let (len, at) = (place as u32 as usize, (place >> 32) as usize);
    let member = parts.get(part as usize).and_then(|p| p.get(at..at.checked_add(len)?)).ok_or(INVALID_PARAMETER)?;
    copy(member, to, len);
    Ok((SUCCESS, 0))
}

#[cfg(test)]
mod tests {
    use super::{super::adapter::tests::one, *};

    #[test]
    fn compartments() {
        let (key, parts) = compartment(INTERFACES, COMPARTMENTS).unwrap();
        assert_eq!(key, [1, 0, 0, 0]);
        assert_eq!(parts[0][0x654..0x664], GUID);
        let (key, parts) = compartment(INTERFACES, BY_GUID).unwrap();
        assert_eq!((&key[..], &parts[2][..]), (&GUID[..], &[1, 0, 0, 0][..]));
        assert!(compartment(INTERFACES, 1).is_none() && compartment(VERSION_4, COMPARTMENTS).is_none());
    }

    #[test]
    fn what_changes_with_the_adapter() {
        let (a, kept) = (one(), Default::default());
        let of = |m, t, how| differences(m, t, how, &kept).into_iter().map(|d| d.1).collect::<Vec<_>>();
        assert_eq!(of(VERSION_4, ADDRESSES, [&a, &a]), []);
        let moved = Adapter { v4: ([10, 1, 130, 8], 17), ..one() };
        assert_eq!(of(VERSION_4, ADDRESSES, [&a, &moved]), [Kind::Deleted, Kind::Added]);
        // The ways out and to the network are the same, that to itself is not.
        assert_eq!(of(VERSION_4, ROUTES, [&a, &moved]), [Kind::Deleted, Kind::Added]);
        assert_eq!(of(INTERFACES, SHORT, [&a, &moved]), []);
        let off = Adapter { on: false, ..one() };
        assert_eq!(of(VERSION_6, ROUTES, [&a, &off]), [Kind::Deleted; 3]);
        assert_eq!(of(VERSION_6, ADDRESSES, [&off, &a]), [Kind::Added]);
        for (m, t) in [(INTERFACES, SHORT), (INTERFACES, ALL), (VERSION_4, PROTOCOL_INTERFACES)] {
            assert_eq!(of(m, t, [&a, &off]), [Kind::Changed]);
        }
    }

    #[test]
    fn sizes() {
        let a = one();
        let all = |m, t| rows(m, t, Some(&a), &Default::default());
        let size = |m, t| all(m, t).iter().map(|(k, [x, y, z])| [k.len(), x.len(), y.len(), z.len()]).collect::<Vec<_>>();
        assert_eq!(size(INTERFACES, ALL), [[8, 0x444, 0xD8, 0x258]]);
        assert_eq!(size(INTERFACES, SHORT), [[8, 0, 0x290, 0x238]]);
        assert_eq!(size(INTERFACES, BY_INDEX), [[4, 0, 0, 8]]);
        for (m, key) in [(VERSION_4, 0), (VERSION_6, 12)] {
            assert_eq!(size(m, PROTOCOL_INTERFACES), [[8, 0xF0, 0x58, 0x20]]);
            assert_eq!(size(m, ADDRESSES), [[12 + key, 0x1C, 8, 8]]);
            assert_eq!(size(m, ROUTES), [[0x30 + 2 * key, 0x20, 0x14 + key, 8]; 3]);
        }
        assert!(rows(INTERFACES, ALL, None, &Default::default()).is_empty() && rows(VERSION_4, ROUTES, None, &Default::default()).is_empty());
        assert_eq!(rows(INTERFACES, COMPARTMENTS, None, &Default::default()).len(), 1);
    }

    #[test]
    fn set_up() {
        let a = one();
        let [x, y, z] = setup(VERSION_4, PROTOCOL, Some(&a)).unwrap();
        assert_eq!((x.len(), y.len(), x[0x18], &z[..]), (0x9C, 0xD0, 100, &[20, 0, 0, 0][..]));
        let [x, y, _] = setup(VERSION_4, SETUP, Some(&a)).unwrap();
        assert_eq!((x[0], x[8], y.len(), y[0], y[4], y[0xC]), (1, 0xFF, 0x10, 1, 3, 1));
        assert_eq!(setup(VERSION_4, SETUP, None).unwrap()[1], [0; 0x10]);
    }

    #[test]
    fn rows_of_sockets() {
        let near = vec![2, 0, 0x1F, 0x90, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut s = Seen { near, far: vec![], state: LISTENS, both: true, pid: 0x1234, born: 7, service: 9 };
        let (key, [_, d, o]) = stream(&s);
        assert_eq!((key.len(), d.len(), o.len()), (0x38, 0x18, 0x20));
        assert_eq!((&key[..8], &key[0x1C..0x24]), (&s.near[..8], &[2, 0, 0, 0, 0, 0, 0, 0][..]));
        assert_eq!((d[0], o[3], &o[0xC..0x11], o[0x18]), (2, 1, &[0x34, 0x12, 0, 0, 7][..], 9));
        s.far = s.near.clone();
        let (key, [_, d, o]) = port(&s);
        assert_eq!((key.len(), d.len(), o.len()), (0x1C, 0x20, 0x20));
        assert_eq!((&d[..8], &o[..5], o[8], o[0x18]), (&s.near[..8], &[0x34, 0x12, 0, 0, 1][..], 7, 9));
    }

    #[test]
    fn what_is_kept_of_the_network() {
        let a = one();
        let now = &protocol(&a, &Kept::default())[0];
        // As SetIpInterfaceEntry has it when nothing is to change.
        let mut row = vec![0xFF; now.len()];
        ZERO_KEEPS.into_iter().for_each(|r| row[r].fill(0));
        assert_eq!(Kept::default().with(now, &row), Ok(Kept::default()));
        row[CATEGORY..CATEGORY + 4].copy_from_slice(&[1, 0, 0, 0]);
        row[REACH..REACH + 4].copy_from_slice(&[3, 0, 0, 0]);
        row[NETWORK..NETWORK + 16].fill(7);
        let kept = Kept { category: 1, network: [7; 16], reach: 3 };
        assert_eq!(Kept::default().with(now, &row), Ok(kept));
        let now = &protocol(&a, &kept)[0];
        assert_eq!((now[CATEGORY], now[REACH], now[NETWORK + 15]), (1, 3, 7));
        assert_eq!(kept.with(now, &vec![0xFF; now.len()]), Ok(kept));
        row[CATEGORY] = 3;
        assert_eq!(kept.with(now, &row), Err(INVALID_PARAMETER));
        // The metric is the host's.
        row[CATEGORY] = 0;
        row[0x1C] = 1;
        assert_eq!(kept.with(now, &row), Err(NOT_SUPPORTED));
    }

    #[test]
    fn best_ways() {
        let a = one();
        let by = |to: [u8; 4]| {
            let [_, b, _] = best(&[a.v4], Some(a.gate4), &[&[0; 4][..], &to, &[0; 24]].concat()).unwrap();
            assert_eq!((b.len(), &b[0x58..0x5C], &b[0x60..0x64]), (0x68, &[2, 0, 0, 0][..], &a.v4.0[..]));
            (b[8], [b[0x28], b[0x29], b[0x2A], b[0x2B]])
        };
        assert_eq!(by([10, 1, 200, 1]), (17, [0; 4]));
        assert_eq!(by([10, 1, 100, 1]), (0, a.gate4));
        assert_eq!(by(a.v4.0), (32, [0; 4]));
        assert_eq!(routes(&[a.v4], None)[0].to, [10, 1, 128, 0]);
        let [_, b, _] = best(&a.v6, a.gate6, &[0; 0x38]).unwrap();
        assert_eq!((b.len(), b[0x38], b[0x7C], b[0x84 + 15]), (0x98, 0xFE, 2, 7));
        assert!(best::<16>(&[], None, &[0; 0x38]).is_none());
    }
}

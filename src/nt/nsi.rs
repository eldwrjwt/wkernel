//! What programs ask the network store: tables of interfaces, addresses, routes, connections.
//! There is the one compartment that everything is in, and the loopback interface, over which guests
//! reach each other. With `--net` they also have the one [`adapter`].
//!
//! Services write down here what they find out about the network or are told by the user, for
//! the firewall and others to read. What the host alone decides cannot be changed.
use super::{
    Blob, Cx, access,
    adapter::{self, Adapter, LOOPBACK_6, Limits, adapter},
    afd::{self, LISTENS, Seen, Totals},
    echo, etw, io, narrow,
    news::{self, Kind, Wish},
    registry, sddl,
    security::{self, mapping},
    token::effective,
};
use crate::{
    kernel::{kernel, thread},
    lock::Mutex,
    status::*,
    vm::{self, read},
};
use std::sync::{Arc, OnceLock, atomic::Ordering::Relaxed};

const PARAMETER: u32 = 0x12_0007;
const SET_PARAMETER: u32 = 0x12_000B;
const ROW: u32 = 0x12_000F;
/// All that is kept of a row for the next start.
const KEPT_ROW: u32 = 0x12_004B;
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
/// Messages of ICMP that were counted.
const MESSAGES: u32 = 3;
/// Nothing is kept there: to write a row is to ask for an echo.
pub const ECHOES: u32 = 4;
const PROTOCOL_INTERFACES: u32 = 7;
const ADDRESSES: u32 = 10;
const NEIGHBOURS: u32 = 11;
const ROUTES: u32 = 16;

/// What is counted of connections and of datagrams, by the version of the protocol.
const TOTALS: u32 = 0;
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
/// The number of the first interface beside the adapter and the loopback one.
const FIRST: u32 = 3;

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

/// By version, 4 and 6, of the loopback interface and of the adapter.
pub type All = [[Kept; 2]; 2];
pub type State = Mutex<All>;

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
    kernel().network.lock()[1][usize::from(v6)].category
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
    let kept = &mut all[usize::from(key == adapter::LUID.to_le_bytes())][usize::from(v6)];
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
fn differences(module: u32, table: u32, [old, new]: [&Adapter; 2], kept: &All) -> Vec<(Vec<u8>, Kind)> {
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
    may_act("O:BAG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;LS)(A;;FA;;;NS)(A;;FA;;;NO)")
}
/// Whether the caller is one of those that the descriptor lets write.
pub fn may_act(who: &str) -> Result<()> {
    let d = sddl::parse(who)?;
    let token = effective();
    security::may_act(&token)?;
    access::granted(&d, &token, 2, &mapping("File")).map(|_| ())
}

/// The rows of a table with their keys.
fn rows(module: u32, table: u32, adapter: Option<&Adapter>, kept: &All) -> Vec<(Vec<u8>, Row)> {
    rows_with(module, table, adapter, kept, adapter::NAME.into(), &[])
}
/// The same with what the registry says of interfaces.
fn rows_now(module: u32, table: u32, adapter: Option<&Adapter>, kept: &All) -> Vec<(Vec<u8>, Row)> {
    if module != INTERFACES {
        return rows(module, table, adapter, kept);
    }
    rows_with(module, table, adapter, kept, adapter::name(), &absent(adapter.is_some()))
}
/// The adapter has this name, and these interfaces are not there.
fn rows_with(module: u32, table: u32, adapter: Option<&Adapter>, kept: &All, name: String, gone: &[Card]) -> Vec<(Vec<u8>, Row)> {
    if let Some(r) = standing(module, table) {
        return r;
    }
    let v6 = module == VERSION_6;
    let both: Vec<_> = Card::of(adapter).map(|c| Card { name, ..c }).into_iter().chain([Card::loopback()]).collect();
    let cards = || both.iter().chain(gone);
    // Of the adapter, only if it has such an address.
    let users = || both.iter().filter(|c| !v6 || if c.solid { adapter.is_some_and(|a| !a.v6.is_empty()) } else { LOOPBACK_6.load(Relaxed) });
    match (module, table) {
        (INTERFACES, ALL) => cards().map(|c| (c.key(), c.interface())).collect(),
        (INTERFACES, SHORT) => cards().map(|c| (c.key(), c.short())).collect(),
        (INTERFACES, BY_INDEX) => cards().rev().map(|c| (c.index.to_le_bytes().to_vec(), [vec![], vec![], c.key()])).collect(),
        (VERSION_4 | VERSION_6, PROTOCOL_INTERFACES) => {
            users().map(|c| (c.key(), c.protocol(&kept[usize::from(c.solid)][usize::from(v6)]))).collect()
        }
        (VERSION_4, ADDRESSES) => own4(adapter).iter().map(Own::row).collect(),
        (VERSION_6, ADDRESSES) => own6(adapter).iter().map(Own::row).collect(),
        (VERSION_4, ROUTES) => routes(&own4(adapter), gate4(adapter)).iter().map(Route::row).collect(),
        (VERSION_6, ROUTES) => routes(&own6(adapter), gate6(adapter)).iter().map(Route::row).collect(),
        // Nobody here has looked for the hardware address of another machine.
        (VERSION_4 | VERSION_6, NEIGHBOURS) => vec![],
        // These have no rows, and answer with one.
        (VERSION_4 | VERSION_6, BEST | SETUP | MESSAGES | PROTOCOL) => vec![],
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

/// The rows that have nothing to do with interfaces.
fn standing(module: u32, table: u32) -> Option<Vec<(Vec<u8>, Row)>> {
    compartment(module, table).map(|r| vec![r]).or_else(|| totals(module, table)).or_else(|| sockets(module, table))
}

/// What is counted of who uses the protocols. What is not known is 0: how many connections were
/// reset, and what was sent or came in vain.
fn totals(module: u32, table: u32) -> Option<Vec<(Vec<u8>, Row)>> {
    let row = match (module, table) {
        (STREAMS, TOTALS) => streams_counted,
        (DATAGRAMS, TOTALS) => datagrams_counted,
        _ => return None,
    };
    Some([(2u16, false), (23, true)].map(|(family, v6)| (family.to_le_bytes().to_vec(), row(&afd::totals(v6)))).into())
}
fn streams_counted(t: &Totals) -> Row {
    let b = Blob::default().d(t.calls as u32).d(t.answers as u32).d(t.failures as u32).d(0).d(t.open).d(0);
    let b = b.q(t.received).q(t.sent).d(t.repeated as u32).at(0x34).d(t.connections).at(0x68);
    // How long the host waits before it sends again, in milliseconds, and no limit for connections.
    const ANOTHER_WAY: u32 = 1;
    [vec![], b.0, Blob::default().d(ANOTHER_WAY).d(200).d(120_000).d(u32::MAX).at(0x14).0]
}
fn datagrams_counted(t: &Totals) -> Row {
    let b = Blob::default().q(t.datagrams[0]).at(0x10).q(t.datagrams[1]).d(t.ports).at(0x30);
    [vec![], b.0, vec![]]
}

/// An address of ours, and of which interface it is.
#[derive(Clone, Copy)]
struct Own<const N: usize> {
    ip: [u8; N],
    len: u8,
    card: (u32, u64),
}
const ADAPTER: (u32, u64) = (adapter::INDEX, adapter::LUID);
const LOOPBACK: (u32, u64) = (adapter::LOOPBACK, adapter::LOOPBACK_LUID);

/// All of them. Without a connection the adapter has none, and its ways lead nowhere.
fn own4(a: Option<&Adapter>) -> Vec<Own<4>> {
    let a = a.filter(|a| a.on).map(|a| Own { ip: a.v4.0, len: a.v4.1, card: ADAPTER });
    a.into_iter().chain([Own { ip: [127, 0, 0, 1], len: 8, card: LOOPBACK }]).collect()
}
fn own6(a: Option<&Adapter>) -> Vec<Own<16>> {
    let all = a.filter(|a| a.on).map_or(&[][..], |a| &a.v6);
    let near = LOOPBACK_6.load(Relaxed).then(|| Own { ip: u128::to_be_bytes(1), len: 128, card: LOOPBACK });
    all.iter().map(|a| Own { ip: a.0, len: a.1, card: ADAPTER }).chain(near).collect()
}
fn gate4(a: Option<&Adapter>) -> Option<[u8; 4]> {
    a.filter(|a| a.on).map(|a| a.gate4)
}
fn gate6(a: Option<&Adapter>) -> Option<[u8; 16]> {
    a.filter(|a| a.on && !a.v6.is_empty())?.gate6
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
fn and(b: Blob, more: &[u8]) -> Blob {
    Blob([&b.0[..], more].concat())
}

/// Whether it is wanted, and whether it works, where 2 is for no.
const UP: u32 = 1;
const DOWN: u32 = 2;
/// How an interface works that is only set up.
const NOT_PRESENT: u32 = 6;
const CONNECTED: u32 = 1;
/// What the speed is when nobody knows it.
const UNKNOWN: u64 = u64::MAX;

/// An interface as the tables have it.
struct Card {
    index: u32,
    luid: u64,
    name: String,
    description: String,
    guid: [u8; 16],
    hardware: &'static [u8],
    /// Whether it is the adapter, which is a piece of hardware with a connector.
    solid: bool,
    /// Whether it is there, and not only set up.
    present: bool,
    /// How others are reached: 1 not at all, 2 also all at once, 3 only one is there.
    access: u32,
    /// The kinds of the medium, for programs and as it is.
    medium: [u32; 2],
    on: bool,
    epoch: u32,
    mtu: u32,
    speed: u64,
    metric: u32,
}
impl Card {
    fn of(a: Option<&Adapter>) -> Option<Card> {
        a.map(|a| Card {
            index: adapter::INDEX,
            luid: adapter::LUID,
            name: adapter::NAME.into(),
            description: adapter::DESCRIPTION.into(),
            guid: adapter::GUID,
            hardware: &adapter::HARDWARE,
            solid: true,
            present: true,
            access: 2,
            // 802.3, twice.
            medium: [0, adapter::MEDIUM],
            on: a.on,
            epoch: a.epoch,
            mtu: a.mtu,
            speed: a.speed.unwrap_or(UNKNOWN),
            metric: 25,
        })
    }
    fn loopback() -> Card {
        static MTU: OnceLock<u32> = OnceLock::new();
        Card {
            index: adapter::LOOPBACK,
            luid: adapter::LOOPBACK_LUID,
            name: "Loopback Pseudo-Interface 1".into(),
            description: "Software Loopback Interface 1".into(),
            guid: adapter::LOOPBACK_GUID,
            hardware: &[],
            solid: false,
            present: true,
            access: 1,
            medium: [17, 0],
            on: true,
            epoch: 0,
            mtu: *MTU.get_or_init(|| adapter::mtu("lo").unwrap_or(0x1_0000)),
            speed: UNKNOWN,
            metric: 75,
        }
    }
    /// One that the network setup service has written down, by its identifier. `known` is which of
    /// them have a number, by which it stays known until the next start.
    fn set_up(name: &str, known: &mut Vec<u64>) -> Option<Card> {
        const TUNNEL: u32 = 131;
        let key = format!(r"{}\{name}\Kernel", adapter::SET_UP);
        let number = |n| registry::number(&key, n);
        let text = |n| registry::text(&key, n).map(|s| s.chars().take(128).collect::<String>()).unwrap_or_default();
        let kind = number("IfType")?;
        let luid = u64::from(kind & 0xFFFF) << 48 | u64::from(number("NetLuidIndex")? & 0xFF_FFFF) << 24;
        let ours = luid == adapter::LUID;
        let place = known.iter().position(|l| *l == luid).unwrap_or_else(|| {
            known.push(luid);
            known.len() - 1
        });
        Some(Card {
            index: if ours { adapter::INDEX } else { place as u32 + FIRST },
            luid,
            name: text("IfAlias"),
            description: text("IfDescr"),
            guid: etw::guid(name)?,
            hardware: &[],
            solid: ours,
            present: false,
            access: if kind == TUNNEL { 3 } else { 2 },
            medium: [number("MediaType")?, number("PhysicalMediaType")?],
            on: false,
            epoch: 0,
            mtu: 0,
            speed: 0,
            metric: 0,
        })
    }
    fn key(&self) -> Vec<u8> {
        self.luid.to_le_bytes().to_vec()
    }
    fn wanted(&self) -> u32 {
        if self.present { UP } else { DOWN }
    }
    fn state(&self) -> u32 {
        if !self.present {
            NOT_PRESENT
        } else if self.on {
            UP
        } else {
            DOWN
        }
    }
    /// Why it does not work: nothing is connected.
    fn lacks(&self) -> u32 {
        if self.on || !self.present { 0 } else { 2 }
    }
    /// Whether the medium is connected, which nobody knows of what is not there.
    fn line(&self) -> u32 {
        if self.present { self.state() } else { 0 }
    }
    /// The hardware address behind its length.
    fn hardware(&self, b: Blob) -> Blob {
        let n = self.hardware.len();
        and(b.w(n as u16), self.hardware).zero(32 - n)
    }

    /// What never changes of the interface: number, description, kind, identifier. `SHORT` has the
    /// hardware address among the rest, `ALL` has it here.
    fn fixed(&self, whole: bool) -> Vec<u8> {
        let b = text(Blob::default().d(self.index), &self.description, 0x204);
        // In both directions, always there.
        let b = and(b.w((self.luid >> 48) as u16).at(0x20C).d(self.access).d(0).d(1), &self.guid);
        // Whether it has a connector and is a piece of hardware.
        let b = b.d(self.solid.into());
        let b = if whole { and(b, self.hardware).at(0x24C) } else { b };
        b.d(1).d(self.medium[0]).d(self.medium[1]).0
    }
    fn interface(&self) -> Row {
        let b = text(Blob::default().at(0x10).d(self.wanted()), &self.name, 0x204);
        let changeable = self.hardware(b).at(0x444).0;
        let counted = Blob::default().d(self.state()).d(self.lacks()).d(self.line()).d(0).d(self.mtu).d(0).q(self.speed).q(self.speed);
        [changeable, counted.at(0xD0).d(DEFAULT).d(0).0, self.fixed(true)]
    }
    fn short(&self) -> Row {
        let b = text(Blob::default().d(DEFAULT).at(0x14), &self.name, 0x204);
        let b = self.hardware(b.d(self.state()).d(self.lacks()).d(self.mtu)).at(0x248);
        let b = and(b, self.hardware).at(0x268).d(self.wanted()).at(0x270).q(self.speed).q(self.speed);
        [vec![], b.at(0x284).d(self.line()).at(0x290).0, self.fixed(false)]
    }

    /// How a version of the protocol is set up on the interface.
    fn protocol(&self, kept: &Kept) -> Row {
        // Whether neighbours are looked for. The metric is found by itself, and no router is asked.
        let b = Blob::default().at(5).b(self.solid.into()).b(1).at(0x1C).d(self.metric);
        // Times in milliseconds: neighbours are there for so long, are asked again after, and the
        // size of packets on a way is tried again after.
        let b = b.d(30_000).d(1000).d(600_000);
        let mut changeable = b.at(0x78).d(self.mtu).at(0xF0).0;
        kept.put(&mut changeable);
        let counted = Blob::default().d(self.index).d(DEFAULT).d(0).d(30_000).d(if self.on { CONNECTED } else { 0 }).at(0x58).0;
        let able = self.solid.into();
        [changeable, counted, Blob::default().b(able).b(able).at(4).d(self.epoch).at(0x20).0]
    }
}

/// The interfaces that are set up but not there, such as those of the tunnels for version 6.
fn absent(adapter: bool) -> Vec<Card> {
    let mut known = kernel().interfaces.lock();
    let all = registry::names(adapter::SET_UP);
    all.iter().filter_map(|n| Card::set_up(n, &mut known)).filter(|c| !adapter || c.luid != adapter::LUID).collect()
}

/// How a version of the protocol is set up. Nobody counts its packets: those between guests never
/// become any, and those of the host are not theirs alone.
fn setup(module: u32, table: u32, adapter: Option<&Adapter>, now: bool) -> Option<Row> {
    /// Nothing is passed on between networks.
    const ENDS_HERE: u32 = 1;
    if table == PROTOCOL {
        let limits = adapter.map_or_else(Limits::read, |a| a.limits);
        let all = Blob::default().at(0x18).d(limits.life).at(0x9C).0;
        return Some([all, vec![0; 0xD0], limits.parts.to_le_bytes().to_vec()]);
    }
    let count = |table| if now { rows(module, table, adapter, &Default::default()).len() as u32 } else { 0 };
    let found = Blob::default().d(count(PROTOCOL_INTERFACES)).d(count(ROUTES)).d(0).d(count(ADDRESSES));
    Some([Blob::default().d(ENDS_HERE).d(0).d(u32::MAX).d(0).0, found.0, vec![]])
}

impl<const N: usize> Own<N> {
    /// For ever, and nobody else has it. The adapter's are set by hand, the others are known to all.
    fn row(&self) -> (Vec<u8>, Row) {
        const PREFERRED: u32 = 4;
        let from = if self.card == LOOPBACK { 2 } else { 1 };
        let b = Blob::default().d(u32::MAX).d(u32::MAX).d(from).d(from).b(self.len).at(0x1C);
        let key = [&self.card.1.to_le_bytes()[..], &self.ip].concat();
        (key, [b.0, Blob::default().d(0).d(PREFERRED).0, vec![0; 8]])
    }
}

/// A way to the addresses that begin like `to`. N is the length of an address.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Route<const N: usize> {
    to: [u8; N],
    len: u8,
    gate: [u8; N],
    card: (u32, u64),
}
/// The gateway is the adapter's.
fn routes<const N: usize>(own: &[Own<N>], gate: Option<[u8; N]>) -> Vec<Route<N>> {
    let none = [0; N];
    let mut all = vec![];
    if let Some(gate) = gate {
        all.push(Route { to: none, len: 0, gate, card: ADAPTER });
    }
    for Own { ip: a, len, card } in own {
        let card = *card;
        let net = std::array::from_fn(|i| a[i] & !(0xFFu32 >> len.saturating_sub(8 * i as u8).min(8)) as u8);
        all.push(Route { to: net, len: *len, gate: none, card });
        if usize::from(*len) < 8 * N {
            all.push(Route { to: *a, len: 8 * N as u8, gate: none, card });
        }
    }
    all
}
impl<const N: usize> Route<N> {
    fn key(&self) -> Vec<u8> {
        let b = and(Blob::default().d(DEFAULT), &self.to).b(self.len);
        // After an address of version 6 there is room for what the sender's has to begin with.
        let b = b.at(if N == 4 { 0x18 } else { 0x28 }).q(self.card.1);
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
        (self.key(), [self.changeable().zero(4).0, age, Blob::default().d(0).d(self.card.0).0])
    }
    fn leads(&self, to: &[u8]) -> bool {
        (0..usize::from(self.len)).all(|i| (self.to[i / 8] ^ to[i / 8]) & 0x80 >> (i % 8) == 0)
    }
}
/// The best way to an address, and which of the own ones to speak from.
fn best<const N: usize>(own: &[Own<N>], gate: Option<[u8; N]>, key: &[u8]) -> Option<Row> {
    let to = key.get(4..4 + N)?;
    let r = *routes(own, gate).iter().filter(|r| r.leads(to)).max_by_key(|r| r.len)?;
    // The same network if there is a choice.
    let begins = |a: &[u8; N]| a.iter().zip(to).take_while(|(a, b)| a == b).count();
    let from = own.iter().filter(|a| a.card == r.card).max_by_key(|a| begins(&a.ip))?.ip;
    let (after, whole) = if N == 4 { (0x54, 0x68) } else { (0x78, 0x98) };
    let b = and(Blob(r.key()), &r.changeable().0).at(after).d(0).d(r.card.0).d(0);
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
        PARAMETER | ROW | ROWS | SET_PARAMETER | SET_ROW => {}
        REGISTER | DEREGISTER if narrow::pointer() == 8 => return register(code, &bytes(input, cx.d(7) as usize)).map(|()| (SUCCESS, 0)),
        // What is kept for the next start is nothing: the adapter is found anew.
        KEPT_ROW => return Err(NOT_FOUND),
        _ => {
            gap!("network store request {code:#x}");
            return Err(NOT_SUPPORTED);
        }
    }
    // Only the fifth word is two numbers, and the last of one for a parameter.
    let pointers = [0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13].map(|i| 4 * i);
    let given = narrow::widened(input, cx.d(7) as usize, if let PARAMETER | SET_PARAMETER = code { &pointers[..8] } else { &pointers });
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
    let (a, kept) = (adapter(), *kernel().network.lock());
    let mut all = if now { rows_now(module, table, a, &kept) } else { standing(module, table).unwrap_or_default() };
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
    let found = match (module, table) {
        (VERSION_4 | VERSION_6, SETUP | PROTOCOL) => setup(module, table, a, now),
        (VERSION_4 | VERSION_6, MESSAGES) => Some([vec![], echo::counted(module == VERSION_6), vec![]]),
        (VERSION_4, BEST) => best(&own4(a), gate4(a), &given_key),
        (VERSION_6, BEST) => best(&own6(a), gate6(a), &given_key),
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
        // So that it does not change meanwhile: another test has it so.
        LOOPBACK_6.store(true, Relaxed);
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
        assert_eq!(size(INTERFACES, ALL), [[8, 0x444, 0xD8, 0x258]; 2]);
        assert_eq!(size(INTERFACES, SHORT), [[8, 0, 0x290, 0x238]; 2]);
        assert_eq!(size(INTERFACES, BY_INDEX), [[4, 0, 0, 8]; 2]);
        LOOPBACK_6.store(true, Relaxed);
        for (m, key, ways) in [(VERSION_4, 0, 5), (VERSION_6, 12, 4)] {
            assert_eq!(size(m, PROTOCOL_INTERFACES), [[8, 0xF0, 0x58, 0x20]; 2]);
            assert_eq!(size(m, ADDRESSES), [[12 + key, 0x1C, 8, 8]; 2]);
            assert_eq!(size(m, ROUTES), vec![[0x30 + 2 * key, 0x20, 0x14 + key, 8]; ways]);
        }
        // The loopback interface is always there, after the adapter but for its number.
        let alone = |m, t| rows(m, t, None, &Default::default());
        assert_eq!(alone(INTERFACES, ALL)[..], all(INTERFACES, ALL)[1..]);
        assert_eq!(alone(VERSION_4, ROUTES)[..], all(VERSION_4, ROUTES)[3..]);
        assert_eq!(alone(INTERFACES, BY_INDEX)[..], all(INTERFACES, BY_INDEX)[..1]);
        assert!(standing(INTERFACES, ALL).is_none());
        assert_eq!(rows(INTERFACES, COMPARTMENTS, None, &Default::default()).len(), 1);
    }

    #[test]
    fn set_up() {
        let a = one();
        let [x, y, z] = setup(VERSION_4, PROTOCOL, Some(&a), true).unwrap();
        assert_eq!((x.len(), y.len(), x[0x18], &z[..]), (0x9C, 0xD0, 100, &[20, 0, 0, 0][..]));
        let [x, y, _] = setup(VERSION_4, SETUP, Some(&a), true).unwrap();
        assert_eq!((x[0], x[8], y.len(), y[0], y[4], y[0xC]), (1, 0xFF, 0x10, 2, 5, 2));
        assert_eq!(setup(VERSION_4, SETUP, Some(&a), false).unwrap()[1], [0; 0x10]);
    }

    #[test]
    fn what_is_only_set_up_is_not_there() {
        let a = adapter::tests::one();
        let gone = Card { index: 3, luid: 131 << 48, name: "T".into(), present: false, on: false, ..Card::of(Some(&a)).unwrap() };
        let all = |table| rows_with(INTERFACES, table, Some(&a), &Default::default(), "N".into(), std::slice::from_ref(&gone));
        let [ours, _, last] = &all(ALL)[..] else { panic!() };
        assert_eq!((ours.1[0][0x10], &ours.1[0][0x14..0x18]), (1, &[2, 0, b'N', 0][..]));
        assert_eq!((&last.0, last.1[0][0x10], last.1[1][0], last.1[1][8]), (&gone.key(), 2, 6, 0));
        assert_eq!(all(BY_INDEX)[0], (vec![3, 0, 0, 0], [vec![], vec![], gone.key()]));
        // It takes no part in a protocol.
        assert_eq!(rows_with(VERSION_4, PROTOCOL_INTERFACES, Some(&a), &Default::default(), "N".into(), &[gone]).len(), 2);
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
    fn rows_of_counts() {
        let t = Totals { calls: 1, answers: 2, failures: 3, received: 1 << 32 | 4, sent: 5, repeated: 6, connections: 7, open: 8, datagrams: [9, 10], ports: 11 };
        let [_, d, o] = streams_counted(&t);
        assert_eq!((d.len(), o.len(), o[4]), (0x68, 0x14, 200));
        let words: Vec<_> = d.as_chunks().0.iter().map(|w| u32::from_le_bytes(*w)).take(15).collect();
        assert_eq!(words, [1, 2, 3, 0, 8, 0, 4, 1, 5, 0, 6, 0, 0, 7, 0]);
        let [_, d, o] = datagrams_counted(&t);
        assert_eq!((d.len(), o.len(), d[0], d[8], d[0x10], d[0x18]), (0x30, 0, 9, 0, 10, 11));
    }

    #[test]
    fn what_is_kept_of_the_network() {
        let a = one();
        let a = Card::of(Some(&a)).unwrap();
        let now = &a.protocol(&Kept::default())[0];
        // As SetIpInterfaceEntry has it when nothing is to change.
        let mut row = vec![0xFF; now.len()];
        ZERO_KEEPS.into_iter().for_each(|r| row[r].fill(0));
        assert_eq!(Kept::default().with(now, &row), Ok(Kept::default()));
        row[CATEGORY..CATEGORY + 4].copy_from_slice(&[1, 0, 0, 0]);
        row[REACH..REACH + 4].copy_from_slice(&[3, 0, 0, 0]);
        row[NETWORK..NETWORK + 16].fill(7);
        let kept = Kept { category: 1, network: [7; 16], reach: 3 };
        assert_eq!(Kept::default().with(now, &row), Ok(kept));
        let now = &a.protocol(&kept)[0];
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
            let [_, b, _] = best(&own4(Some(&a)), gate4(Some(&a)), &[&[0; 4][..], &to, &[0; 24]].concat()).unwrap();
            let near = to[0] == 127;
            let (n, from) = if near { (1, [127, 0, 0, 1]) } else { (2, a.v4.0) };
            assert_eq!((b.len(), &b[0x58..0x5C], &b[0x60..0x64]), (0x68, &[n, 0, 0, 0][..], &from[..]));
            (b[8], [b[0x28], b[0x29], b[0x2A], b[0x2B]])
        };
        assert_eq!(by([10, 1, 200, 1]), (17, [0; 4]));
        assert_eq!(by([10, 1, 100, 1]), (0, a.gate4));
        assert_eq!(by(a.v4.0), (32, [0; 4]));
        assert_eq!((by([127, 0, 0, 1]).0, by([127, 9, 9, 9]).0), (32, 8));
        assert_eq!(routes(&own4(Some(&a)), None)[0].to, [10, 1, 128, 0]);
        let [_, b, _] = best(&own6(Some(&a)), gate6(Some(&a)), &[0; 0x38]).unwrap();
        assert_eq!((b.len(), b[0x38], b[0x7C], b[0x84 + 15]), (0x98, 0xFE, 2, 7));
        assert!(best(&own6(None), gate6(None), &[0; 0x38]).is_none());
    }
}

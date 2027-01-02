//! Filters of network traffic: how the base filtering engine writes them, and what they decide.
//!
//! The engine, a service, keeps the rules of the firewall and gives those in force to the kernel
//! as numbered conditions and actions, in the network data representation of DCE RPC. Here they
//! are read, and asked about one piece of traffic at a time. Nothing else is done: who asks, and
//! what becomes of the traffic, is not known here.
//!
//! What cannot be told is not taken for harmless. A filter that blocks does so also if it only
//! may be meant, one that permits has to be meant for certain, and what no answer could ever be
//! given for is not taken from the engine.
use crate::status::*;
use std::{
    cmp::Reverse,
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::*},
    },
};

/// How many layers there are.
pub const LAYERS: usize = 0x63;

// Layers, those of version 4. Version 6 has the number two above.
const DISCARDED: u16 = 13;
const STREAM: u16 = 20;
const ERROR_IN: u16 = 28;
const ERROR_OUT: u16 = 32;
const ASSIGNMENT: u16 = 36;
const LISTEN: u16 = 40;
const ACCEPT: u16 = 44;
const CONNECT: u16 = 48;
const FLOW: u16 = 52;

// Kinds of actions.
const BLOCK: u32 = 0x1001;
const PERMIT: u32 = 0x1002;
const CALLOUT_DECIDES: u32 = 0x5003;
const CALLOUT_LOOKS: u32 = 0x6004;
const CALLOUT: u32 = 0x4005;

// Flags of filters.
/// No sublayer below has a say after it.
const LAST_WORD: u16 = 1;
/// The program need not be told, and no security association is to be sought.
const QUIET: u16 = 0x40 | 0x80;

// Flags of traffic.
pub const LOOPBACK: u64 = 1;
/// Bound to all addresses.
pub const WILDCARD: u64 = 8;
pub const RAW: u64 = 0x10;
/// Loopback from an app in a container, and from others.
pub const FROM_APP: u64 = 0x40_0000;
pub const FROM_NO_APP: u64 = 0x80_0000;

/// The type of the loopback interface.
pub const LOOPBACK_INTERFACE: u64 = 24;

/// Where traffic can be stopped.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Place {
    Bind,
    Listen,
    Connect,
    Accept,
    /// Word from elsewhere that something could not be delivered.
    Error,
}
impl Place {
    pub fn layer(self, v6: bool) -> u16 {
        let layer = match self {
            Place::Bind => ASSIGNMENT,
            Place::Listen => LISTEN,
            Place::Connect => CONNECT,
            Place::Accept => ACCEPT,
            Place::Error => ERROR_IN,
        };
        layer + if v6 { 2 } else { 0 }
    }
}

/// What a condition can be about.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Field {
    App,
    User,
    Near,
    NearKind,
    NearPort,
    Protocol,
    Far,
    FarPort,
    Flags,
    /// Whether the program asked for one of the ports that the system opens for its own.
    SystemPort,
    /// The type of the interface, its long number, and that of a tunnel.
    Interface,
    Luid,
    Tunnel,
    /// What kind of network it leads to: public, private, of a domain, from 1.
    Profile,
    /// A number that is another one after each change of its medium. Services compare it.
    Epoch,
    Package,
    /// Of a message that says that something could not be delivered.
    Kind,
    Code,
}

/// The field with a number in a layer; `None` for those of which nothing is known here.
fn field(layer: u16, number: u16) -> Option<Field> {
    use Field::*;
    const FIRST: [Field; 8] = [App, User, Near, NearKind, NearPort, Protocol, Far, FarPort];
    let v4 = layer & !2;
    let rest: &[(u16, Field)] = match v4 {
        ASSIGNMENT => &[(8, Flags), (9, Interface), (10, Tunnel), (13, Package)],
        LISTEN => &[(6, Flags), (7, Interface), (8, Tunnel), (11, Package)],
        ACCEPT => &[
            (10, Luid),
            (11, Flags),
            (12, SystemPort),
            (14, Interface),
            (15, Tunnel),
            (18, Luid),
            (19, Interface),
            (20, Tunnel),
            (23, Luid),
            (24, Interface),
            (25, Tunnel),
            (27, Profile),
            (28, Profile),
            (31, Epoch),
            (32, Package),
        ],
        CONNECT => &[
            (11, Luid),
            (12, Flags),
            (13, Interface),
            (14, Tunnel),
            (17, Luid),
            (18, Interface),
            (19, Tunnel),
            (22, Luid),
            (23, Interface),
            (24, Tunnel),
            (26, Profile),
            (27, Profile),
            (31, Epoch),
            (33, Package),
        ],
        DISCARDED => &[(9, Flags)],
        ERROR_IN => &[
            (7, Luid),
            (8, Kind),
            (9, Code),
            (12, Interface),
            (13, Tunnel),
            (14, Luid),
            (16, Interface),
            (17, Tunnel),
            (18, Flags),
            (19, Profile),
            (20, Epoch),
        ],
        ERROR_OUT => &[(4, Kind), (10, Flags)],
        _ => &[],
    };
    let first = match v4 {
        ASSIGNMENT => 6,
        LISTEN => 5,
        ACCEPT | CONNECT => 8,
        _ => 0,
    };
    FIRST[..first].get(number as usize).copied().or_else(|| rest.iter().find(|r| r.0 == number).map(|r| r.1))
}

#[derive(Clone, PartialEq, Debug)]
pub enum Value {
    Empty,
    Number(u64),
    Bytes(Vec<u8>),
    Address([u8; 16]),
    Sid(Vec<u8>),
    /// A security descriptor; what it grants is asked for.
    Descriptor(Vec<u8>),
    Network4(u32, u32),
    Network6([u8; 16], u8),
    Range(Box<(Value, Value)>),
    /// Of a type that nothing is known about, by number.
    Other(u32),
}

/// One piece of traffic, or a wish to have some.
pub trait Traffic {
    /// `None` if it is not known.
    fn value(&self, field: Field) -> Option<Value>;
    /// Whether a security descriptor lets the owner through.
    fn grants(&self, descriptor: &[u8]) -> Option<bool>;
}

#[derive(Debug)]
struct Condition {
    field: u16,
    how: u32,
    value: Value,
}

#[derive(Debug)]
pub struct Filter {
    pub id: u64,
    layer: u16,
    /// That of its sublayer, and its own.
    weight: (u16, u64),
    flags: u16,
    action: u32,
    callout: u32,
    conditions: Vec<Condition>,
    /// Whether it has been said that it could not be told whether it is meant.
    told: AtomicBool,
}

/// What a driver's part in a decision comes to.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Callout {
    /// It looks, tells somebody or sets something, and never stops anything.
    Bystander,
    /// It tells the firewall's service, which may ask the user.
    Notifier,
    /// It blocks.
    Drop,
    Unknown,
}

fn mask(bits: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(bits.min(128))).unwrap_or(0)
}

impl Condition {
    /// Whether it is so; `None` if that cannot be told.
    fn holds(&self, layer: u16, t: &dyn Traffic) -> Option<bool> {
        use std::cmp::Ordering::*;
        let field = field(layer, self.field)?;
        if let (Field::User, Value::Descriptor(d)) = (field, &self.value) {
            let granted = || sound(d).then(|| t.grants(d)).flatten();
            return match self.how {
                0 => granted(),
                10 => granted().map(|g| !g),
                _ => None,
            };
        }
        let is = t.value(field)?;
        let compare = |with: &Value| match (&is, with) {
            (Value::Number(a), Value::Number(b)) => Some(a.cmp(b)),
            (Value::Address(a), Value::Address(b)) => Some(a.cmp(b)),
            _ => None,
        };
        let equal = || match (&is, &self.value) {
            (Value::Number(a), Value::Network4(net, mask)) => Some(*a as u32 & mask == net & mask),
            (Value::Address(a), Value::Network6(net, bits)) => {
                Some((u128::from_be_bytes(*a) ^ u128::from_be_bytes(*net)) & mask(*bits) == 0)
            }
            (Value::Bytes(a), Value::Bytes(b)) | (Value::Sid(a), Value::Sid(b)) => Some(a == b),
            (_, v) => compare(v).map(|o| o == Equal),
        };
        let within = || match &self.value {
            Value::Range(r) => Some(compare(&r.0)? != Less && compare(&r.1)? != Greater),
            _ => None,
        };
        let bits = || match (&is, &self.value) {
            (Value::Number(a), Value::Number(b)) => Some((a & b, *b)),
            _ => None,
        };
        match self.how {
            0 => equal(),
            1 => compare(&self.value).map(|o| o == Greater),
            2 => compare(&self.value).map(|o| o == Less),
            3 => compare(&self.value).map(|o| o != Less),
            4 => compare(&self.value).map(|o| o != Greater),
            5 => within(),
            6 => bits().map(|(a, b)| a == b),
            7 => bits().map(|(a, _)| a != 0),
            8 => bits().map(|(a, _)| a == 0),
            10 => equal().map(|e| !e),
            _ => None,
        }
    }
}

impl Filter {
    /// Whether it is meant for `t`. Of conditions about the same field one has to hold.
    fn meant(&self, t: &dyn Traffic) -> Option<bool> {
        let mut all = Some(true);
        for (i, c) in self.conditions.iter().enumerate() {
            if self.conditions[..i].iter().any(|b| b.field == c.field) {
                continue;
            }
            let mut any = Some(false);
            for c in self.conditions[i..].iter().filter(|b| b.field == c.field) {
                any = match (any, c.holds(self.layer, t)) {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    _ => None,
                };
            }
            match any {
                Some(true) => {}
                Some(false) => return Some(false),
                None => all = None,
            }
        }
        all
    }

    /// Whether what it asks for can be done.
    fn can_be_kept(&self, callout: Callout) -> bool {
        /// What only is known to come from this machine.
        struct Within;
        impl Traffic for Within {
            fn value(&self, field: Field) -> Option<Value> {
                (field == Field::Flags).then_some(Value::Number(LOOPBACK))
            }
            fn grants(&self, _: &[u8]) -> Option<bool> {
                None
            }
        }
        /// A message about an error, of this kind.
        struct Said(u8);
        impl Traffic for Said {
            fn value(&self, field: Field) -> Option<Value> {
                (field == Field::Kind).then_some(Value::Number(self.0.into()))
            }
            fn grants(&self, _: &[u8]) -> Option<bool> {
                None
            }
        }
        /// All kinds of them, of both versions of the protocol.
        const ERRORS: [u8; 9] = [1, 2, 3, 4, 5, 11, 12, 100, 137];
        if self.flags & !(LAST_WORD | QUIET) != 0 {
            return false;
        }
        let stops = match self.action {
            BLOCK => true,
            PERMIT | CALLOUT_LOOKS => false,
            CALLOUT_DECIDES | CALLOUT => callout != Callout::Bystander,
            _ => return false,
        };
        match self.layer & !2 {
            ERROR_IN | ASSIGNMENT | LISTEN | ACCEPT | CONNECT => true,
            // Nobody asks there. What comes and goes within the machine must not depend on it;
            // the rest the host drops or answers itself, and guests never see it.
            // A rule about echoes also comes to the layer of errors, where it can stop nothing.
            ERROR_OUT if stops && ERRORS.iter().all(|k| self.meant(&Said(*k)) == Some(false)) => true,
            DISCARDED | STREAM | ERROR_OUT | FLOW => !stops || self.meant(&Within) == Some(false),
            _ => false,
        }
    }
}

/// The filters in force.
#[derive(Clone, Default)]
pub struct Policy {
    /// By layer, those first that are asked first.
    layers: BTreeMap<u16, Vec<Arc<Filter>>>,
}

impl Policy {
    pub fn len(&self) -> usize {
        self.layers.values().map(Vec::len).sum()
    }
    /// The layers that have filters, a bit for each.
    pub fn layers(&self) -> u128 {
        self.layers.iter().filter(|l| !l.1.is_empty()).fold(0, |a, l| a | 1 << l.0)
    }

    /// Takes what a request says; then `self` is as it was if that is an error.
    pub fn change(&mut self, change: Change, callout: impl Fn(u32) -> Callout) -> Result<()> {
        let mut new = self.clone();
        for (layer, id) in change.remove {
            let all = new.layers.get_mut(&layer).ok_or(NOT_FOUND)?;
            let i = all.iter().position(|f| f.id == id).ok_or(NOT_FOUND)?;
            all.remove(i);
        }
        for f in change.add {
            if !f.can_be_kept(callout(f.callout)) {
                gap!("a filter at layer {} that could not be kept is refused: {f:x?}", f.layer);
                return Err(NOT_SUPPORTED);
            }
            let all = new.layers.entry(f.layer).or_default();
            if all.iter().any(|g| g.id == f.id) {
                return Err(OBJECT_NAME_COLLISION);
            }
            // Of equals those that block come first.
            let key = |f: &Filter| (Reverse(f.weight), f.action != BLOCK);
            let i = all.partition_point(|g| key(g) <= key(&f));
            all.insert(i, Arc::new(f));
        }
        *self = new;
        Ok(())
    }

    /// Whether traffic may pass a layer; if not, which filter stops it.
    ///
    /// In each sublayer the first filter that decides ends the matter. One that blocks is final;
    /// one that permits is so only if it says that it has the last word. `told` becomes true if the
    /// firewall's service is to hear of it.
    pub fn decide(
        &self,
        layer: u16,
        t: &dyn Traffic,
        callout: impl Fn(u32) -> Callout,
        told: &mut bool,
    ) -> std::result::Result<(), u64> {
        let mut decided = None;
        for f in self.layers.get(&layer).into_iter().flatten() {
            if decided == Some(f.weight.0) {
                continue;
            }
            let meant = f.meant(t);
            if meant == Some(false) {
                continue;
            }
            let what = if f.callout != 0 { callout(f.callout) } else { Callout::Unknown };
            let blocks = match f.action {
                PERMIT => false,
                CALLOUT_LOOKS => continue,
                CALLOUT_DECIDES | CALLOUT if what == Callout::Bystander => continue,
                CALLOUT_DECIDES | CALLOUT if what == Callout::Notifier => {
                    *told |= meant == Some(true);
                    // The firewall's driver leaves it to others whether a program may wait for
                    // connections, and stops what it is asked about else.
                    if matches!(layer & !2, ASSIGNMENT | LISTEN) {
                        continue;
                    }
                    true
                }
                _ => true,
            };
            let certain = meant.is_some() && (f.action == BLOCK || f.action == PERMIT || matches!(what, Callout::Drop | Callout::Notifier));
            if !certain && !f.told.swap(true, Relaxed) {
                let then = if blocks { "blocks" } else { "does not permit" };
                gap!("whether filter {:#x} is meant cannot be told, so it {then}: {f:x?}", f.id);
            }
            match (blocks, meant) {
                (true, _) => return Err(f.id),
                (false, None) => {}
                (false, _) if f.flags & LAST_WORD != 0 => return Ok(()),
                (false, _) => decided = Some(f.weight.0),
            }
        }
        Ok(())
    }
}

/// Whether a security descriptor of one piece is whole, and has nothing but entries that allow
/// or deny.
fn sound(d: &[u8]) -> bool {
    let word = |at: usize| d.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let long = |at: usize| d.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    let sid = |at: usize, end: usize| {
        let n = d.get(at + 1).map(|n| 8 + 4 * usize::from(*n));
        d.get(at) == Some(&1) && n.is_some_and(|n| n <= 68 && at + n <= end.min(d.len()))
    };
    let whole = || {
        let (control, owner, group, sacl, dacl) = (word(2)?, long(4)?, long(8)?, long(12)?, long(16)?);
        let present = control & 4 != 0;
        // A list for audits can have a label, which also counts.
        if d[0] != 1 || control & 0x8000 == 0 || control & 0x10 != 0 && sacl != 0 || !present || dacl == 0 {
            return None;
        }
        if [owner, group].iter().any(|s| *s != 0 && !sid(*s, d.len())) {
            return None;
        }
        let (size, count) = (usize::from(word(dacl + 2)?), word(dacl + 4)?);
        let end = dacl + size;
        if size < 8 || end > d.len() {
            return None;
        }
        let mut at = dacl + 8;
        for _ in 0..count {
            let n = usize::from(word(at + 2)?);
            if at + n > end || n < 16 || d[at] > 1 || !sid(at + 8, at + n) {
                return None;
            }
            at += n;
        }
        Some(())
    };
    whole().is_some()
}

/// What is to be added and removed.
#[derive(Debug, Default)]
pub struct Change {
    pub add: Vec<Filter>,
    /// Layers and identifiers.
    pub remove: Vec<(u16, u64)>,
}

/// Reads the network data representation. Nothing is taken on trust: a length beyond the data
/// is an error before any memory is set aside for it.
struct Reader<'a> {
    all: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    /// A request starts with two headers: version, byte order and the like, and its length.
    fn new(all: &'a [u8]) -> Result<Reader<'a>> {
        const HEAD: [u8; 8] = [1, 0x10, 8, 0, 0xCC, 0xCC, 0xCC, 0xCC];
        let (head, rest) = all.split_at_checked(16).ok_or(INVALID_PARAMETER)?;
        let size = u32::from_le_bytes([head[8], head[9], head[10], head[11]]) as usize;
        if head[..8] != HEAD || size != rest.len() {
            return Err(INVALID_PARAMETER);
        }
        Ok(Reader { all: rest, at: 0 })
    }
    fn align(&mut self, to: usize) {
        self.at = self.at.next_multiple_of(to);
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let b = self.all.get(self.at..).and_then(|b| b.get(..n)).ok_or(INVALID_PARAMETER)?;
        self.at += n;
        Ok(b)
    }
    fn fixed<const N: usize>(&mut self, align: usize) -> Result<[u8; N]> {
        self.align(align);
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.fixed::<1>(1)?[0])
    }
    fn word(&mut self) -> Result<u16> {
        self.fixed(2).map(u16::from_le_bytes)
    }
    fn long(&mut self) -> Result<u32> {
        self.fixed(4).map(u32::from_le_bytes)
    }
    fn quad(&mut self) -> Result<u64> {
        self.fixed(8).map(u64::from_le_bytes)
    }
    fn guid(&mut self) -> Result<[u8; 16]> {
        self.fixed(4)
    }
    /// Whether a pointer has something behind it.
    fn pointer(&mut self) -> Result<bool> {
        Ok(self.long()? != 0)
    }
    /// The head of an array behind a pointer, which says again how long it is. Each element has
    /// at least `least` bytes.
    fn count(&mut self, there: bool, n: u32, least: usize) -> Result<usize> {
        if !there {
            return if n == 0 { Ok(0) } else { Err(INVALID_PARAMETER) };
        }
        let again = self.long()?;
        if again != n || n as usize > (self.all.len() - self.at.min(self.all.len())) / least {
            return Err(INVALID_PARAMETER);
        }
        Ok(n as usize)
    }
    fn bytes(&mut self, there: bool, n: u32) -> Result<&'a [u8]> {
        let n = self.count(there, n, 1)?;
        self.take(n)
    }
    /// A text with its zero.
    fn text(&mut self) -> Result<()> {
        let (most, from, n) = (self.long()?, self.long()?, self.long()?);
        if from != 0 || n > most {
            return Err(INVALID_PARAMETER);
        }
        self.take((n as usize).checked_mul(2).ok_or(INVALID_PARAMETER)?)?;
        Ok(())
    }
    fn sid(&mut self) -> Result<Vec<u8>> {
        let n = self.long()?;
        let head: [u8; 8] = self.fixed(4)?;
        if u32::from(head[1]) != n || n > 15 || head[0] != 1 {
            return Err(INVALID_PARAMETER);
        }
        Ok([&head[..], self.take(4 * n as usize)?].concat())
    }

    /// The first part of a value: all of it, or its type if the rest comes later.
    fn value(&mut self) -> Result<Half> {
        let kind = self.long()?;
        if self.long()? != kind {
            return Err(INVALID_PARAMETER);
        }
        Ok(match kind {
            0 => Half::Whole(Value::Empty),
            1 => Half::Whole(Value::Number(self.byte()?.into())),
            2 => Half::Whole(Value::Number(self.word()?.into())),
            3 => Half::Whole(Value::Number(self.long()?.into())),
            4 | 11..=14 | 17 | 18 | 256..=258 => {
                if !self.pointer()? {
                    return Err(INVALID_PARAMETER);
                }
                Half::Later(kind)
            }
            _ => {
                gap!("a filter has a value of type {kind}");
                return Err(NOT_SUPPORTED);
            }
        })
    }
    fn rest(&mut self, half: Half) -> Result<Value> {
        let kind = match half {
            Half::Whole(v) => return Ok(v),
            Half::Later(kind) => kind,
        };
        Ok(match kind {
            4 => Value::Number(self.quad()?),
            11 => Value::Address(self.fixed(1)?),
            12 | 14 => {
                let (n, there) = (self.long()?, self.pointer()?);
                let b = self.bytes(there, n)?.to_vec();
                if kind == 12 { Value::Bytes(b) } else { Value::Descriptor(b) }
            }
            13 => Value::Sid(self.sid()?),
            17 => {
                self.text()?;
                Value::Other(kind)
            }
            18 => {
                self.take(6)?;
                Value::Other(kind)
            }
            256 => Value::Network4(self.long()?, self.long()?),
            257 => Value::Network6(self.fixed(1)?, self.byte()?),
            _ => {
                let halves = (self.value()?, self.value()?);
                // No ranges of ranges.
                if [&halves.0, &halves.1].iter().any(|h| matches!(h, Half::Later(258))) {
                    return Err(INVALID_PARAMETER);
                }
                Value::Range(Box::new((self.rest(halves.0)?, self.rest(halves.1)?)))
            }
        })
    }

    /// What comes with a filter for others: where it is from, or options. Only its end matters.
    fn context(&mut self) -> Result<()> {
        self.guid()?;
        let texts = [self.pointer()?, self.pointer()?];
        self.long()?;
        let provider = self.pointer()?;
        let (n, data) = (self.long()?, self.pointer()?);
        let kind = self.long()?;
        if self.long()? != kind {
            return Err(INVALID_PARAMETER);
        }
        let there = self.pointer()?;
        self.quad()?;
        for _ in texts.iter().filter(|t| **t) {
            self.text()?;
        }
        if provider {
            self.guid()?;
        }
        self.bytes(data, n)?;
        if !there {
            return Ok(());
        }
        let n = self.long()?;
        let data = self.pointer()?;
        match kind {
            // Options by number.
            7 => {
                let n = self.count(data, n, 9)?;
                let halves = (0..n).map(|_| self.long().and_then(|_| self.value())).collect::<Result<Vec<_>>>()?;
                halves.into_iter().try_for_each(|h| self.rest(h).map(|_| ()))
            }
            8 => self.bytes(data, n).map(|_| ()),
            // The others are for IPsec.
            _ => {
                gap!("a filter has a context of type {kind}");
                Err(NOT_SUPPORTED)
            }
        }
    }

    fn filter(&mut self, layer: u16) -> Result<Filter> {
        self.align(8);
        let id = self.quad()?;
        let weight = self.value()?;
        let (sublayer, flags, n) = (self.word()?, self.word()?, self.long()?);
        let there = self.pointer()?;
        let (action, callout) = (self.long()?, self.long()?);
        self.quad()?;
        let context = self.pointer()?;
        let weight = match self.rest(weight)? {
            Value::Number(n) => n,
            Value::Empty => 0,
            _ => return Err(INVALID_PARAMETER),
        };
        // Conditions: all first parts, then what comes later.
        let n = self.count(there, n, 16)?;
        let mut halves = vec![];
        for _ in 0..n {
            self.align(4);
            halves.push((self.word()?, self.word()?, self.long()?, self.value()?));
        }
        let mut conditions = vec![];
        for (field, _, how, half) in halves {
            conditions.push(Condition { field, how, value: self.rest(half)? });
        }
        if context {
            self.align(8);
            self.context()?;
        }
        let weight = (sublayer, weight);
        Ok(Filter { id, layer, weight, flags, action, callout, conditions, told: AtomicBool::new(false) })
    }
}

enum Half {
    Whole(Value),
    Later(u32),
}

fn layer(n: u32) -> Result<u16> {
    if (n as usize) < LAYERS { Ok(n as u16) } else { Err(INVALID_PARAMETER) }
}

/// Reads a request to change filters.
pub fn read(data: &[u8]) -> Result<Change> {
    let mut r = Reader::new(data)?;
    if !r.pointer()? {
        return Err(INVALID_PARAMETER);
    }
    r.long()?;
    let adds = r.long()?;
    r.word()?;
    let (places, filters) = (r.pointer()?, r.pointer()?);
    let removes = r.long()?;
    let removed = r.pointer()?;

    // For each filter its key, layer and index.
    let n = r.count(places, adds, 24)?;
    let layers = (0..n).map(|_| { r.guid()?; let l = layer(r.long()?)?; r.long()?; Ok(l) }).collect::<Result<Vec<_>>>()?;
    let n = r.count(filters, adds, 4)?;
    for _ in 0..n {
        if !r.pointer()? {
            return Err(INVALID_PARAMETER);
        }
    }
    let add = layers.iter().map(|l| r.filter(*l)).collect::<Result<Vec<_>>>()?;
    let n = r.count(removed, removes, 16)?;
    let mut remove = vec![];
    for _ in 0..n {
        r.align(8);
        let at = layer(r.long()?)?;
        r.long()?;
        remove.push((at, r.quad()?));
    }
    // Only what fills it up to a multiple of eight may follow.
    if r.at > r.all.len() || r.all.len() - r.at >= 8 {
        return Err(INVALID_PARAMETER);
    }
    Ok(Change { add, remove })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nt::token::sid;

    /// Writes what `Reader` reads.
    #[derive(Default)]
    struct Writer(Vec<u8>);
    impl Writer {
        fn put(&mut self, align: usize, b: &[u8]) -> &mut Self {
            self.0.resize(self.0.len().next_multiple_of(align), 0);
            self.0.extend(b);
            self
        }
        fn w(&mut self, n: u16) -> &mut Self {
            self.put(2, &n.to_le_bytes())
        }
        fn d(&mut self, n: u32) -> &mut Self {
            self.put(4, &n.to_le_bytes())
        }
        fn q(&mut self, n: u64) -> &mut Self {
            self.put(8, &n.to_le_bytes())
        }
        fn value(&mut self, kind: u32, v: &Value) {
            self.d(kind).d(kind);
            match (kind, v) {
                (1, Value::Number(n)) => self.put(1, &[*n as u8]),
                (2, Value::Number(n)) => self.w(*n as u16),
                (3, Value::Number(n)) => self.d(*n as u32),
                _ => self.d(0x2_0000),
            };
        }
        fn rest(&mut self, kind: u32, v: &Value) {
            match v {
                Value::Number(n) if kind == 4 => {
                    self.q(*n);
                }
                Value::Number(_) | Value::Empty | Value::Other(_) => {}
                Value::Address(a) => {
                    self.put(1, a);
                }
                Value::Bytes(b) | Value::Descriptor(b) => {
                    self.d(b.len() as u32).d(0x2_0004).d(b.len() as u32).put(1, b);
                }
                Value::Sid(s) => {
                    self.d(s[1].into()).put(4, s);
                }
                Value::Network4(a, m) => {
                    self.d(*a).d(*m);
                }
                Value::Network6(a, n) => {
                    self.put(1, a).put(1, &[*n]);
                }
                Value::Range(r) => {
                    let kind = if matches!(r.0, Value::Address(_)) { 11 } else { 2 };
                    self.value(kind, &r.0);
                    self.value(kind, &r.1);
                    self.rest(kind, &r.0);
                    self.rest(kind, &r.1);
                }
            }
        }
    }

    struct Wanted {
        layer: u32,
        id: u64,
        weight: (u16, u64),
        flags: u16,
        action: u32,
        callout: u32,
        conditions: Vec<(u16, u32, u32, Value)>,
        context: bool,
    }
    fn wanted(layer: u16, id: u64, weight: (u16, u64), action: u32, conditions: Vec<(u16, u32, u32, Value)>) -> Wanted {
        Wanted { layer: layer.into(), id, weight, flags: 0, action, callout: 0, conditions, context: false }
    }
    fn request(add: &[Wanted], remove: &[(u32, u64)]) -> Vec<u8> {
        let mut w = Writer::default();
        let there = |n: usize| if n == 0 { 0 } else { 0x2_0000 };
        let n = add.len();
        w.d(1).d(u32::MAX).d(n as u32).w(0).d(there(n)).d(there(n)).d(remove.len() as u32).d(there(remove.len()));
        if n > 0 {
            w.d(n as u32);
            add.iter().for_each(|f| { w.put(4, &[7; 16]).d(f.layer).d(0); });
            w.d(n as u32);
            add.iter().for_each(|_| { w.d(0x2_0000); });
        }
        for f in add {
            let weight = Value::Number(f.weight.1);
            w.q(f.id).value(4, &weight);
            w.w(f.weight.0).w(f.flags).d(f.conditions.len() as u32).d(there(f.conditions.len())).d(f.action).d(f.callout);
            w.q(0).d(f.context.into()).rest(4, &weight);
            if !f.conditions.is_empty() {
                w.d(f.conditions.len() as u32);
                for (field, how, kind, v) in &f.conditions {
                    w.put(4, &[]).w(*field).w(0).d(*how).value(*kind, v);
                }
                f.conditions.iter().for_each(|(_, _, kind, v)| w.rest(*kind, v));
            }
            if f.context {
                w.put(8, &[9; 16]).d(1).d(0).d(0).d(0).d(0).d(0).d(8).d(8).d(1).q(5);
                w.d(3).d(0).d(3).put(2, b"a\0b\0\0\0").d(5).d(1).d(5).put(1, b"where");
            }
        }
        if !remove.is_empty() {
            w.d(remove.len() as u32);
            remove.iter().for_each(|(layer, id)| { w.put(8, &[]).d(*layer).d(0).q(*id); });
        }
        let mut all = vec![1, 0x10, 8, 0, 0xCC, 0xCC, 0xCC, 0xCC];
        all.extend((w.0.len() as u32).to_le_bytes());
        all.extend([0; 4]);
        all.extend(w.0);
        all
    }
    fn policy(add: &[Wanted]) -> Policy {
        let mut p = Policy::default();
        p.change(read(&request(add, &[])).unwrap(), kinds).unwrap();
        p
    }
    fn kinds(n: u32) -> Callout {
        [Callout::Unknown, Callout::Bystander, Callout::Notifier, Callout::Drop][(n as usize).min(4) % 4]
    }
    fn number(n: u64) -> Value {
        Value::Number(n)
    }

    /// Traffic of which some is known.
    struct Known(Vec<(Field, Value)>, Option<bool>);
    impl Traffic for Known {
        fn value(&self, field: Field) -> Option<Value> {
            self.0.iter().find(|f| f.0 == field).map(|f| f.1.clone())
        }
        fn grants(&self, _: &[u8]) -> Option<bool> {
            self.1
        }
    }
    fn connect(port: u64) -> Known {
        Known(vec![(Field::FarPort, number(port)), (Field::Protocol, number(6)), (Field::Flags, number(LOOPBACK))], None)
    }

    /// One of each kind of value, with what comes after short ones and with a context.
    fn example() -> Vec<u8> {
        let conditions = vec![
            (5, 0, 1, number(6)),
            (4, 0, 2, number(80)),
            (0, 0, 12, Value::Bytes(b"program".to_vec())),
            (1, 0, 14, Value::Descriptor(vec![1, 2, 3])),
            (7, 5, 258, Value::Range(Box::new((number(1024), number(65535))))),
            (6, 0, 256, Value::Network4(0x0A00_0000, 0xFF00_0000)),
            (33, 10, 13, Value::Sid(sid(0, &[0]))),
            (12, 6, 3, number(1)),
        ];
        let first = Wanted { context: true, flags: 0x40, ..wanted(CONNECT, 10, (2, 1 << 63), PERMIT, conditions) };
        let v6 = vec![
            (6, 0, 257, Value::Network6([0xFE; 16], 10)),
            (2, 5, 258, Value::Range(Box::new((Value::Address([0; 16]), Value::Address([9; 16]))))),
        ];
        request(&[first, wanted(CONNECT + 2, 11, (2, 7), BLOCK, v6)], &[(44, 3), (46, 4)])
    }

    #[test]
    fn requests_are_read_to_their_end() {
        let c = read(&example()).unwrap();
        assert_eq!((c.add.len(), &c.remove[..]), (2, &[(44, 3), (46, 4)][..]));
        let f = &c.add[0];
        assert_eq!((f.id, f.layer, f.weight, f.flags, f.action), (10, CONNECT, (2, 1 << 63), 0x40, PERMIT));
        let fields: Vec<_> = f.conditions.iter().map(|c| (c.field, c.how)).collect();
        assert_eq!(fields, [(5, 0), (4, 0), (0, 0), (1, 0), (7, 5), (6, 0), (33, 10), (12, 6)]);
        assert_eq!(f.conditions[2].value, Value::Bytes(b"program".to_vec()));
        assert_eq!(f.conditions[4].value, Value::Range(Box::new((number(1024), number(65535)))));
        assert_eq!(f.conditions[6].value, Value::Sid(sid(0, &[0])));
        assert_eq!(c.add[1].conditions[0].value, Value::Network6([0xFE; 16], 10));
    }

    #[test]
    fn broken_requests_are_errors() {
        let all = example();
        for n in 0..all.len() {
            assert!(read(&all[..n]).is_err());
            // Also with a head that says so.
            if n >= 16 {
                let mut cut = all[..n].to_vec();
                cut[8..12].copy_from_slice(&(n as u32 - 16).to_le_bytes());
                assert!(read(&cut).is_err(), "{n} of {}", all.len());
            }
        }
        // Whatever is changed, it ends, and does not ask for memory that the data does not fill.
        for i in 0..all.len() {
            for v in [0, 1, 0x7F, 0xFF] {
                let mut b = all.clone();
                b[i] = v;
                let _ = read(&b);
            }
        }
        let mut longer = all.clone();
        longer.extend([0; 8]);
        let n = longer.len() as u32 - 16;
        longer[8..12].copy_from_slice(&n.to_le_bytes());
        assert_eq!(read(&longer).unwrap_err(), INVALID_PARAMETER);
    }

    #[test]
    fn the_first_that_decides_in_a_sublayer_wins_and_blocking_is_final() {
        let port = |n| vec![(7, 0, 2, number(n))];
        let ask = |p: &Policy, n| p.decide(CONNECT, &connect(n), kinds, &mut false);
        let p = policy(&[
            wanted(CONNECT, 1, (2, 0), BLOCK, vec![]),
            wanted(CONNECT, 2, (2, 9), PERMIT, port(80)),
            wanted(CONNECT, 3, (2, 9), PERMIT, port(81)),
            wanted(CONNECT, 4, (1, 0), BLOCK, port(81)),
        ]);
        assert_eq!((ask(&p, 80), ask(&p, 81), ask(&p, 82)), (Ok(()), Err(4), Err(1)));
        // Another layer has none of them.
        assert_eq!(p.decide(ACCEPT, &connect(82), kinds, &mut false), Ok(()));
        // The last word.
        let last = Wanted { flags: LAST_WORD, ..wanted(CONNECT, 2, (2, 9), PERMIT, port(81)) };
        let p = policy(&[last, wanted(CONNECT, 4, (1, 0), BLOCK, port(81))]);
        assert_eq!(ask(&p, 81), Ok(()));
        // Equals: the one that blocks.
        let p = policy(&[wanted(CONNECT, 5, (2, 9), PERMIT, vec![]), wanted(CONNECT, 6, (2, 9), BLOCK, vec![])]);
        assert_eq!(ask(&p, 1), Err(6));
    }

    /// As the firewall's service sets it up: nothing comes in over an interface whose medium has
    /// changed until it has looked at it, and then only what a rule lets in.
    #[test]
    fn who_is_let_in_from_outside() {
        let p = policy(&[
            wanted(ACCEPT, 1, (4, 9), PERMIT, vec![(31, 0, 3, number(0)), (18, 0, 4, number(7)), (11, 8, 3, number(1))]),
            wanted(ACCEPT, 2, (4, 1), BLOCK, vec![(11, 8, 3, number(1))]),
            wanted(ACCEPT, 3, (2, 9), PERMIT, vec![(4, 0, 2, number(80))]),
            wanted(ACCEPT, 4, (2, 8), BLOCK, vec![(27, 0, 3, number(1))]),
        ]);
        let ask = |luid, epoch, port, profile| {
            let about = [(Field::Luid, luid), (Field::Epoch, epoch), (Field::NearPort, port), (Field::Profile, profile)];
            let mut known = vec![(Field::Flags, number(0))];
            known.extend(about.into_iter().filter_map(|(f, n)| Some((f, number(n?)))));
            p.decide(ACCEPT, &Known(known, None), kinds, &mut false)
        };
        assert_eq!(ask(Some(7), Some(0), Some(80), Some(1)), Ok(()));
        assert_eq!(ask(Some(7), Some(0), Some(81), Some(1)), Err(4));
        assert_eq!(ask(Some(7), Some(0), Some(81), Some(2)), Ok(()));
        assert_eq!(ask(Some(7), Some(1), Some(80), Some(1)), Err(2));
        assert_eq!(ask(Some(8), Some(0), Some(80), Some(1)), Err(2));
        assert_eq!(ask(None, None, Some(80), None), Err(2));
    }

    #[test]
    fn what_cannot_be_told_blocks() {
        let ask = |p: &Policy| p.decide(CONNECT, &connect(80), kinds, &mut false);
        // The user, and a field without a meaning here.
        let unknown = || vec![(2, 0, 3, number(1))];
        assert_eq!(ask(&policy(&[wanted(CONNECT, 1, (1, 1), BLOCK, unknown())])), Err(1));
        assert_eq!(ask(&policy(&[wanted(CONNECT, 1, (1, 1), BLOCK, vec![(29, 0, 3, number(1))])])), Err(1));
        assert_eq!(ask(&policy(&[wanted(CONNECT, 1, (1, 1), BLOCK, vec![(7, 99, 2, number(80))])])), Err(1));
        // It is not what permits.
        let p = policy(&[wanted(CONNECT, 1, (1, 1), PERMIT, unknown()), wanted(CONNECT, 2, (1, 0), BLOCK, vec![])]);
        assert_eq!(ask(&p), Err(2));
        // Another condition that is false settles it.
        let p = policy(&[wanted(CONNECT, 1, (1, 1), BLOCK, [unknown(), vec![(7, 0, 2, number(81))]].concat())]);
        assert_eq!(ask(&p), Ok(()));
    }

    #[test]
    fn what_drivers_would_do() {
        let with = |action, callout| {
            let p = policy(&[Wanted { callout, ..wanted(CONNECT, 1, (1, 1), action, vec![]) }]);
            p.decide(CONNECT, &connect(80), kinds, &mut false)
        };
        assert_eq!((with(CALLOUT, 1), with(CALLOUT, 2), with(CALLOUT_DECIDES, 3)), (Ok(()), Err(1), Err(1)));
        // One that is not known may only look.
        // Whether a program may wait for connections, others decide, but the firewall hears of it.
        let p = policy(&[Wanted { callout: 2, ..wanted(LISTEN, 1, (1, 1), CALLOUT, vec![]) }]);
        let mut told = false;
        assert_eq!((p.decide(LISTEN, &connect(80), kinds, &mut told), told), (Ok(()), true));
        assert_eq!((with(CALLOUT_LOOKS, 9), with(CALLOUT_DECIDES, 9), with(CALLOUT, 9)), (Ok(()), Err(1), Err(1)));
    }

    #[test]
    fn conditions() {
        let t = Known(
            vec![
                (Field::Near, number(0x0A01_0203)),
                (Field::NearPort, number(80)),
                (Field::App, Value::Bytes(b"a".to_vec())),
                (Field::Package, Value::Sid(sid(0, &[0]))),
                (Field::Flags, number(5)),
            ],
            None,
        );
        let v6 = Known(vec![(Field::Near, Value::Address([0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]))], None);
        let holds = |field, how, value| Condition { field, how, value }.holds(CONNECT, &t);
        let range = |a, b| Value::Range(Box::new((number(a), number(b))));
        assert_eq!((holds(4, 5, range(80, 90)), holds(4, 5, range(81, 90))), (Some(true), Some(false)));
        assert_eq!((holds(4, 1, number(79)), holds(4, 2, number(80)), holds(4, 10, number(80))), (Some(true), Some(false), Some(false)));
        assert_eq!((holds(12, 6, number(4)), holds(12, 6, number(6)), holds(12, 7, number(6))), (Some(true), Some(false), Some(true)));
        assert_eq!((holds(12, 8, number(2)), holds(12, 8, number(1))), (Some(true), Some(false)));
        assert_eq!(holds(2, 0, Value::Network4(0x0A00_0000, 0xFF00_0000)), Some(true));
        assert_eq!(holds(2, 0, Value::Network4(0x0B00_0000, 0xFF00_0000)), Some(false));
        assert_eq!((holds(0, 0, Value::Bytes(b"b".to_vec())), holds(33, 10, Value::Sid(sid(0, &[0])))), (Some(false), Some(false)));
        // Of another type than the field.
        assert_eq!(holds(4, 0, Value::Bytes(vec![80])), None);
        let net = |bits| {
            let net = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
            Condition { field: 2, how: 0, value: Value::Network6(net, bits) }.holds(CONNECT + 2, &v6)
        };
        assert_eq!((net(0), net(64), net(126), net(127), net(128)), (Some(true), Some(true), Some(true), Some(false), Some(false)));
        // One of several about the same field is enough.
        let twice = policy(&[wanted(CONNECT, 1, (1, 1), BLOCK, vec![(4, 0, 2, number(81)), (4, 0, 2, number(80))])]);
        assert_eq!(twice.decide(CONNECT, &t, kinds, &mut false), Err(1));
    }

    #[test]
    fn users_by_descriptor() {
        let mut d = vec![1, 0, 4, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0];
        d.extend([2, 0, 28, 0, 1, 0, 0, 0, 0, 0, 20, 0, 1, 0, 0, 0]);
        d.extend(sid(5, &[18]));
        let t = |g| Known(vec![], g);
        let holds = |d: &[u8], how, g| {
            Condition { field: 1, how, value: Value::Descriptor(d.to_vec()) }.holds(CONNECT, &t(g))
        };
        assert!(sound(&d));
        assert_eq!((holds(&d, 0, Some(true)), holds(&d, 10, Some(true)), holds(&d, 0, None)), (Some(true), Some(false), None));
        for n in 0..d.len() {
            assert!(!sound(&d[..n]));
        }
        // An entry with a condition, and a list that reaches beyond the end.
        for (at, v) in [(28, 9), (22, 29), (24, 2), (30, 24), (37, 2)] {
            let mut b = d.clone();
            b[at] = v;
            assert_eq!(holds(&b, 0, Some(true)), None, "{at}");
        }
    }

    #[test]
    fn what_could_not_be_kept_is_refused() {
        let add = |f: Wanted| Policy::default().change(read(&request(&[f], &[])).unwrap(), kinds);
        let outside = || vec![(10, 8, 3, number(LOOPBACK))];
        assert_eq!(add(wanted(ERROR_OUT, 1, (1, 1), BLOCK, outside())), Ok(()));
        assert_eq!(add(wanted(ERROR_OUT, 1, (1, 1), BLOCK, vec![])), Err(NOT_SUPPORTED));
        assert_eq!(add(wanted(ERROR_OUT, 1, (1, 1), PERMIT, vec![])), Ok(()));
        assert_eq!([8, 3].map(|k| add(wanted(ERROR_OUT, 1, (1, 1), BLOCK, vec![(4, 0, 2, number(k))])).is_ok()), [true, false]);
        assert_eq!(add(Wanted { callout: 1, ..wanted(STREAM, 1, (1, 1), CALLOUT, vec![]) }), Ok(()));
        assert_eq!(add(Wanted { callout: 9, ..wanted(STREAM, 1, (1, 1), CALLOUT, vec![]) }), Err(NOT_SUPPORTED));
        assert_eq!(add(wanted(DISCARDED + 2, 1, (1, 1), BLOCK, vec![(9, 8, 3, number(3))])), Ok(()));
        // Layers that nobody asks at, actions and flags that are not known.
        assert_eq!(add(wanted(0, 1, (1, 1), BLOCK, vec![])), Err(NOT_SUPPORTED));
        assert_eq!(add(wanted(CONNECT, 1, (1, 1), 0x2006, vec![])), Err(NOT_SUPPORTED));
        assert_eq!(add(Wanted { flags: 4, ..wanted(CONNECT, 1, (1, 1), BLOCK, vec![]) }), Err(NOT_SUPPORTED));
        assert_eq!(read(&request(&[wanted(200, 1, (1, 1), BLOCK, vec![])], &[])).unwrap_err(), INVALID_PARAMETER);
    }

    #[test]
    fn changes_are_made_whole_or_not_at_all() {
        let mut p = policy(&[wanted(CONNECT, 1, (1, 1), BLOCK, vec![]), wanted(ACCEPT, 2, (1, 1), BLOCK, vec![])]);
        assert_eq!((p.len(), p.layers()), (2, 1 << CONNECT | 1 << ACCEPT));
        let change = |p: &mut Policy, add: &[Wanted], remove: &[(u32, u64)]| p.change(read(&request(add, remove)).unwrap(), kinds);
        assert_eq!(change(&mut p, &[], &[(48, 1), (48, 7)]), Err(NOT_FOUND));
        assert_eq!(change(&mut p, &[wanted(ACCEPT, 2, (1, 1), BLOCK, vec![])], &[(48, 1)]), Err(OBJECT_NAME_COLLISION));
        assert_eq!(p.len(), 2);
        // One in the place of another with the same number.
        assert_eq!(change(&mut p, &[wanted(CONNECT, 1, (1, 1), PERMIT, vec![])], &[(48, 1)]), Ok(()));
        assert_eq!((p.decide(CONNECT, &connect(1), kinds, &mut false), p.len()), (Ok(()), 2));
        assert_eq!(change(&mut p, &[], &[(48, 1), (44, 2)]), Ok(()));
        assert_eq!(p.layers(), 0);
    }
}

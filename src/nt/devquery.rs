//! Queries for devices: `\Device\DeviceApi\Dev\Query`, which the functions DevGetObjects and
//! DevCreateObjectQuery are made of.
//!
//! An open file is one query. The first request says what is looked for, and each answer names
//! the request to send next and the room it needs. Results come as records, one for each object
//! and then one that says that these were all; after that requests wait for changes. Both the
//! question and the records have the form in which RPC writes a structure to a file, version 1.
use super::{
    Attributes, Blob, Cx,
    io::{self, Call, Device, Io, Request},
    pnp, swdevice,
};
use crate::{
    km,
    lock::Mutex,
    ob::{self, Object, Tables},
    status::*,
    vm,
};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};

pub const PATH: &str = r"\Device\DeviceApi\Dev\Query";
const START: u32 = 0x47_0000;
const FETCH: u32 = 0x47_0007;
const WAIT: u32 = 0x47_0008;
/// What is before the records: the next request, its room, and nothing more.
const HEAD: usize = 0x10;
/// The same and what RPC begins with: version, order of bytes, its own length.
const START_OF_RECORDS: usize = HEAD + 8;
const COMMON: [u8; 8] = [1, 0x10, 8, 0, 0xCC, 0xCC, 0xCC, 0xCC];
/// The most room that is asked for if no single record needs more.
const ROOM: usize = 0x1_0000;

/// Kinds of objects.
const INTERFACE: u32 = 1;
const DEVICE: u32 = 3;
/// Flags: changes are wanted too, and all properties, not only those that are named.
const CHANGES: u32 = 1;
const ALL: u32 = 2;

/// What records say of an object.
const ADDED: u32 = 1;
const CHANGED: u32 = 2;
const REMOVED: u32 = 3;

// Types of properties.
const EMPTY: u32 = 0;
pub const DATE: u32 = 0x10;
pub const NUMBER: u32 = 7;
pub const GUID: u32 = 0xD;
pub const TRUTH: u32 = 0x11;
pub const TEXT: u32 = 0x12;
pub const LIST: u32 = 0x2000;

/// A group of properties and the number in it.
pub type Key = ([u8; 16], u32);
pub type Value = (u32, Vec<u8>);

struct Filter {
    operator: u32,
    key: Key,
    value: Value,
}
/// What is looked for.
#[derive(Default)]
struct Question {
    kind: u32,
    /// Only objects with these names.
    names: Option<Vec<String>>,
    flags: u32,
    /// Each with the place to look in and a language, which are only given back.
    wanted: Vec<(Key, u32)>,
    filters: Vec<Filter>,
}

/// Reads what RPC has written.
pub struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}
impl Reader<'_> {
    fn bytes(&mut self, n: usize) -> Result<&[u8]> {
        let part = self.at.checked_add(n).and_then(|end| self.b.get(self.at..end)).ok_or(INVALID_PARAMETER)?;
        self.at += n;
        Ok(part)
    }
    pub fn number(&mut self) -> Result<u32> {
        self.at = self.at.next_multiple_of(4);
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into().unwrap()))
    }
    /// Whether a pointer leads somewhere; what it points to comes after the structure.
    pub fn pointer(&mut self) -> Result<bool> {
        Ok(self.number()? != 0)
    }
    pub fn guid(&mut self) -> Result<[u8; 16]> {
        self.at = self.at.next_multiple_of(4);
        Ok(self.bytes(16)?.try_into().unwrap())
    }
    fn key(&mut self) -> Result<Key> {
        Ok((self.guid()?, self.number()?))
    }
    fn wide(&mut self, n: u32) -> Result<String> {
        let b = self.bytes(2 * n as usize)?;
        let all: Vec<_> = b.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        Ok(String::from_utf16_lossy(&all))
    }
    /// Text with its room, where it begins, and its length with the zero.
    pub fn text(&mut self) -> Result<String> {
        let [_, _, n] = [self.number()?, self.number()?, self.number()?];
        Ok(self.wide(n)?.trim_end_matches('\0').into())
    }
    /// An array, which begins with its size.
    fn array<T>(&mut self, there: bool, mut f: impl FnMut(&mut Self) -> Result<T>) -> Result<Vec<T>> {
        let n = if there { self.number()? } else { 0 };
        (0..n).map(|_| f(self)).collect()
    }
    pub fn data(&mut self, there: bool) -> Result<Vec<u8>> {
        let n = if there { self.number()? } else { 0 };
        Ok(self.bytes(n as usize)?.to_vec())
    }
    /// A list of texts with an empty one at its end.
    pub fn names(&mut self, there: bool) -> Result<Vec<String>> {
        let n = if there { self.number()? } else { 0 };
        Ok(self.wide(n)?.split('\0').filter(|s| !s.is_empty()).map(Into::into).collect())
    }
    /// A property without its data, and whether there is a language and data.
    fn property(&mut self) -> Result<(Key, u32, [bool; 2])> {
        let key = self.key()?;
        // Where to look.
        self.number()?;
        let (language, ty, _, data) = (self.pointer()?, self.number()?, self.number()?, self.pointer()?);
        Ok((key, ty, [language, data]))
    }
    /// The rest of it.
    fn value(&mut self, ty: u32, [language, data]: [bool; 2]) -> Result<Value> {
        if language {
            self.text()?;
        }
        Ok((ty, self.data(data)?))
    }
    pub fn properties(&mut self, there: bool) -> Result<Vec<(Key, Value)>> {
        let heads = self.array(there, Self::property)?;
        heads.into_iter().map(|(key, ty, rest)| Ok((key, self.value(ty, rest)?))).collect()
    }
}

/// The structure behind the start and its own size.
pub fn body(b: &[u8]) -> Result<Reader<'_>> {
    if b.len() < 16 || b[..4] != COMMON[..4] {
        return Err(INVALID_PARAMETER);
    }
    Ok(Reader { b: &b[16..], at: 0 })
}

fn question(b: &[u8]) -> Result<Question> {
    let mut r = body(b)?;
    if !r.pointer()? {
        return Err(INVALID_PARAMETER);
    }
    // The activity in whose name it is asked.
    r.bytes(16)?;
    let kind = r.number()?;
    // The same number twice, as the switch of a union is also a field.
    let [by, _] = [r.number()?, r.number()?];
    let named = match by {
        0 => {
            r.bytes(1)?;
            false
        }
        1 => r.pointer()?,
        2 => {
            r.number()?;
            r.pointer()?
        }
        _ => return Err(INVALID_PARAMETER),
    };
    let flags = r.number()?;
    // Languages, properties, filters, and parameters for objects that are found by asking.
    let mut there = [false; 4];
    for t in &mut there {
        r.number()?;
        *t = r.pointer()?;
    }
    let names = match by {
        0 => None,
        1 if named => Some(vec![r.text()?]),
        _ => Some(r.names(named)?),
    };
    r.names(there[0])?;
    let mut wanted = r.array(there[1], |r| Ok((r.key()?, r.number()?, r.pointer()?)))?;
    for w in &mut wanted {
        if w.2 {
            r.text()?;
        }
    }
    let heads = r.array(there[2], |r| Ok((r.number()?, r.property()?)))?;
    let mut filters = vec![];
    for (operator, (key, ty, rest)) in heads {
        filters.push(Filter { operator, key, value: r.value(ty, rest)? });
    }
    Ok(Question { kind, names, flags, wanted: wanted.into_iter().map(|w| (w.0, w.1)).collect(), filters })
}

/// A structure with what its pointers lead to, which comes after it, and the size before it.
fn record(action: u32, rest: impl FnOnce(Blob) -> Blob) -> Vec<u8> {
    const POINTER: u32 = 0x2_0000;
    let mut b = rest(Blob::default().d(POINTER).d(action).d(action)).0;
    b.resize(b.len().next_multiple_of(8), 0);
    [Blob::default().d(b.len() as u32).d(0).0, b].concat()
}
/// That all results have been given.
fn complete() -> Vec<u8> {
    record(0, |b| b.d(1))
}
fn result(action: u32, kind: u32, name: &str, properties: &[((Key, u32), Value)]) -> Vec<u8> {
    fn pad(mut b: Blob) -> Blob {
        b.0.resize(b.0.len().next_multiple_of(4), 0);
        b
    }
    let there = |yes: bool| if yes { 0x2_0004 } else { 0 };
    record(action, |b| {
        let n = properties.len() as u32;
        let len = name.encode_utf16().count() as u32 + 1;
        let mut b = b.d(kind).d(there(true)).d(n).d(there(n != 0));
        b = pad(b.d(len).d(0).d(len).wide(name).w(0));
        if n != 0 {
            b = b.d(n);
        }
        for (((group, number), store), (ty, data)) in properties {
            b.0.extend(group);
            b = b.d(*number).d(*store).d(0).d(*ty).d(data.len() as u32).d(there(!data.is_empty()));
        }
        for (_, (_, data)) in properties.iter().filter(|p| !p.1.1.is_empty()) {
            b = b.d(data.len() as u32);
            b.0.extend(data);
            b = pad(b);
        }
        b
    })
}

/// Something that can be found.
struct Thing {
    kind: u32,
    name: String,
    /// The instance and its driver.
    device: (String, String),
    /// Its class, and whether it can be used now.
    interface: Option<([u8; 16], bool)>,
}

/// Of an interface: its name for people, whether it can be used, its class.
const OF_INTERFACE: [u8; 16] = [0x6E, 0x51, 0x6E, 0x02, 0x14, 0xB8, 0x4B, 0x41, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22];

impl Thing {
    fn value(&self, key: Key) -> Option<Value> {
        let truth = |t| (TRUTH, vec![if t { 0xFF } else { 0 }]);
        match (key, self.interface) {
            ((OF_INTERFACE, 3), Some(i)) => Some(truth(i.1)),
            ((OF_INTERFACE, 4), Some(i)) => Some((GUID, i.0.to_vec())),
            // An interface has nothing of its device but the name.
            (k, Some(_)) if k != pnp::INSTANCE => swdevice::of_interface(&self.name, k),
            _ => pnp::about(&self.device, key).ok(),
        }
    }
    fn keys(&self) -> Vec<Key> {
        let (mut keys, given) = match self.interface {
            Some(_) => (vec![(OF_INTERFACE, 3), (OF_INTERFACE, 4), pnp::INSTANCE], swdevice::keys_of_interface(&self.name)),
            None => (pnp::keys().collect(), swdevice::with(&self.name, |d| d.keys()).unwrap_or_default()),
        };
        keys.extend(given.into_iter().filter(|k| !keys.contains(k)).collect::<Vec<_>>());
        keys
    }
}

fn things(kind: u32) -> Vec<Thing> {
    let all = km::pnp::devices();
    match kind {
        DEVICE => all.into_iter().map(|d| Thing { kind, name: d.0.clone(), device: d, interface: None }).collect(),
        INTERFACE => {
            let on = |name: &str| all.iter().find(|d| pnp::offered_by(name, &d.0)).cloned();
            let some = km::pnp::interfaces().into_iter();
            some.filter_map(|(name, class, now)| {
                Some(Thing { kind, device: on(&name)?, name, interface: Some((class, now)) })
            })
            .collect()
        }
        _ => {
            gap!("a query for devices of kind {kind}");
            vec![]
        }
    }
}

mod operator {
    pub const NOT: u32 = 0x1_0000;
    pub const ANY_CASE: u32 = 0x2_0000;
    /// The comparison is with each element of a list.
    pub const OF_LIST: u32 = 0xF000;
    pub const AND: u32 = 0x10_0000;
    pub const OR: u32 = 0x30_0000;
    pub const NONE_OF: u32 = 0x50_0000;
    /// From the beginning of a group to its end.
    pub const END: u32 = 0x10_0000;
}
use operator::*;

/// Whether what is there and what is asked for compare as an operator without changes says.
fn compares(operator: u32, a: &[u8], b: &[u8]) -> bool {
    let n = |v: &[u8]| v.iter().rev().fold(0u64, |n, b| n << 8 | u64::from(*b));
    let numbers = a.len() == b.len() && a.len() <= 8;
    match operator {
        2 => a == b,
        3 => numbers && n(a) > n(b),
        4 => numbers && n(a) < n(b),
        5 => numbers && n(a) >= n(b),
        6 => numbers && n(a) <= n(b),
        7 => a.starts_with(b),
        8 => a.ends_with(b),
        // Characters have two bytes.
        9 => b.is_empty() || a.chunks(2).enumerate().any(|(i, _)| a[2 * i..].starts_with(b)),
        _ => {
            gap!("a query for devices compares by {operator:#x}");
            false
        }
    }
}

impl Filter {
    fn lets(&self, value: Option<Value>) -> bool {
        let yes = match (self.operator & 0xFFF, value) {
            (1, v) => v.is_some(),
            (_, None) => false,
            (op, Some((ty, data))) => {
                let list = self.operator & OF_LIST;
                let is_text = ty & !LIST == TEXT;
                // Each kind of comparison has its own number for elements of lists.
                let op = if list == 0 { op } else { [2, 7, 8, 9].get((list >> 12) as usize - 1).copied().unwrap_or(0) };
                let form = |b: &[u8]| {
                    let text: Vec<_> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                    let text = String::from_utf16_lossy(&text);
                    let text = text.trim_end_matches('\0');
                    if self.operator & ANY_CASE != 0 { text.to_lowercase() } else { text.into() }
                };
                let wide = |s: &str| Blob::default().wide(s).0;
                match (is_text, list != 0) {
                    (_, false) if ty != self.value.0 => false,
                    (false, _) => compares(op, &data, &self.value.1),
                    (true, false) => compares(op, &wide(&form(&data)), &wide(&form(&self.value.1))),
                    (true, true) => {
                        let b = wide(&form(&self.value.1));
                        form(&data).split('\0').any(|e| compares(op, &wide(e), &b))
                    }
                }
            }
        };
        yes != (self.operator & NOT != 0)
    }
}

/// Goes through filters up to the end of a group; all of them or any must let through.
fn group(f: &mut std::slice::Iter<Filter>, end: u32, any: bool, value: &dyn Fn(Key) -> Option<Value>) -> bool {
    let mut r = !any;
    while let Some(x) = f.next() {
        let yes = match x.operator {
            o if o == end => break,
            0 => continue,
            AND => group(f, AND + END, false, value),
            OR => group(f, OR + END, true, value),
            NONE_OF => !group(f, NONE_OF + END, false, value),
            _ => x.lets(value(x.key)),
        };
        r = if any { r | yes } else { r & yes };
    }
    r
}

/// What there is for a question: names and properties.
type Found = BTreeMap<String, Vec<((Key, u32), Value)>>;

fn results(q: &Question) -> Found {
    let mut all = Found::new();
    for t in things(q.kind) {
        let named = |n: &Vec<String>| n.iter().any(|n| n.eq_ignore_ascii_case(&t.name));
        if !q.names.as_ref().is_none_or(named) || !group(&mut q.filters.iter(), !0, false, &|k| t.value(k)) {
            continue;
        }
        let properties: Vec<_> = if q.flags & ALL != 0 {
            t.keys().into_iter().filter_map(|k| Some(((k, 0), t.value(k)?))).collect()
        } else {
            q.wanted.iter().map(|w| (*w, t.value(w.0).unwrap_or((EMPTY, vec![])))).collect()
        };
        all.insert(t.name, properties);
    }
    all
}
/// Records that lead from what was there to what is.
fn steps(kind: u32, old: &Found, new: &Found) -> Vec<Vec<u8>> {
    let gone = old.keys().filter(|n| !new.contains_key(*n)).map(|n| result(REMOVED, kind, n, &[]));
    let others = new.iter().filter_map(|(n, p)| match old.get(n) {
        None => Some(result(ADDED, kind, n, p)),
        Some(before) => (before != p).then(|| result(CHANGED, kind, n, p)),
    });
    gone.chain(others).collect()
}

/// As many records as fit, and what to do next.
fn answer(records: &mut VecDeque<Vec<u8>>, room: usize) -> Vec<u8> {
    let mut b = vec![];
    while records.front().is_some_and(|r| START_OF_RECORDS + b.len() + r.len() <= room) {
        b.extend(records.pop_front().unwrap());
    }
    let (next, room) = match records.front() {
        None => (WAIT, 0x400),
        Some(r) => (FETCH, (START_OF_RECORDS + records.iter().map(Vec::len).sum::<usize>()).min(ROOM.max(START_OF_RECORDS + r.len()))),
    };
    let head = Blob::default().d(next).d(room as u32).q(0).0;
    if b.is_empty() { head } else { [&head[..], &COMMON, &b].concat() }
}

#[derive(Default)]
struct State {
    question: Question,
    /// What the program knows of or will when it has fetched all.
    known: Found,
    /// What has not been fetched, once the query has started.
    records: Option<VecDeque<Vec<u8>>>,
    /// Requests for changes.
    waiting: Vec<Arc<Request>>,
}
/// An open file of the device.
pub struct Query {
    pub io: Io,
    state: Mutex<State>,
}
impl Device for Query {
    fn withdraw(&self, r: &Arc<Request>, status: Status) -> Vec<Arc<Request>> {
        let mut s = self.state.lock();
        let Some(i) = s.waiting.iter().position(|w| Arc::ptr_eq(w, r)) else { return vec![] };
        let r = s.waiting.remove(i);
        r.settle(status, 0, &[]);
        vec![r]
    }
}

pub fn open(cx: &mut Cx, path: &str, options: u32) -> Result<Option<Status>> {
    if !path.eq_ignore_ascii_case(PATH) {
        return Ok(None);
    }
    let has = super::device_security::admit(path, cx.d(1))?;
    let q = Arc::new(Query { io: Io::new(options), state: Mutex::default() });
    km::pnp::queries().lock().push(Arc::downgrade(&q));
    let flags = Attributes::read(cx.a(2)).handle();
    cx.put(0, ob::create_as(Object::Query(q), None, has, flags)?.0);
    // FILE_OPENED
    cx.put(3, [0u64, 1]);
    Ok(Some(SUCCESS))
}
/// The last handle is gone, and with it the interest in changes.
pub fn closed(t: &mut Tables, q: &Query) {
    let waiting = std::mem::take(&mut q.state.lock().waiting);
    for r in waiting {
        r.settle(CANCELLED, 0, &[]);
        io::finish_in(t, &r);
    }
}

/// Devices have come, changed or gone: tells those who wait.
pub fn changed() {
    let all: Vec<_> = {
        let mut all = km::pnp::queries().lock();
        all.retain(|q| q.strong_count() != 0);
        all.iter().filter_map(|q| q.upgrade()).collect()
    };
    for q in all {
        let mut s = q.state.lock();
        if s.question.flags & CHANGES == 0 || s.records.is_none() {
            continue;
        }
        let now = results(&s.question);
        let new = steps(s.question.kind, &s.known, &now);
        s.known = now;
        let State { records: Some(records), waiting, .. } = &mut *s else { continue };
        records.extend(new);
        let mut done = vec![];
        while !records.is_empty() && !waiting.is_empty() {
            let r = waiting.remove(0);
            let b = answer(records, r.len);
            r.settle(SUCCESS, b.len() as u64, &b);
            done.push(r);
        }
        drop(s);
        io::finish(done);
    }
}

pub fn control(cx: &mut Cx, q: &Arc<Query>) -> Result<Status> {
    let c: Call = io::begin(cx)?;
    let (code, out, room) = (cx.d(5), cx.a(8), cx.d(9) as usize);
    if room < HEAD {
        return c.end(cx, Err(BUFFER_TOO_SMALL));
    }
    match code {
        START => {
            let b = unsafe { vm::bytes(cx.a(6), cx.d(7) as usize) };
            let asked = match question(&b) {
                Ok(a) => a,
                Err(e) => {
                    gap!("a query for devices that is not understood: {b:02x?}");
                    return c.end(cx, Err(e));
                }
            };
            // Under the lock, so that no change is missed.
            let mut s = q.state.lock();
            let found = results(&asked);
            note!("query for devices of kind {} {:?}: {} found", asked.kind, asked.names, found.len());
            for f in &asked.filters {
                note!("  by {:#x} {:02x?} {:02x?}", f.operator, f.key, f.value);
            }
            let mut records = steps(asked.kind, &Found::new(), &found);
            records.push(complete());
            *s = State { question: asked, known: found, records: Some(records.into()), waiting: std::mem::take(&mut s.waiting) };
        }
        FETCH => {}
        WAIT => {
            return c.run(cx, q.clone(), (out, room), (None, false), |r| {
                let mut s = q.state.lock();
                if let Some(records) = s.records.as_mut().filter(|r| !r.is_empty()) {
                    let b = answer(records, room);
                    unsafe { vm::store(out, &b) };
                    return Ok((SUCCESS, b.len() as u64));
                }
                s.waiting.extend(r.cloned());
                Err(PENDING)
            });
        }
        _ => {
            gap!("device query request {code:#x}");
            return c.end(cx, Err(INVALID_DEVICE_REQUEST));
        }
    }
    let b = match &mut q.state.lock().records {
        Some(r) => answer(r, room),
        None => return c.end(cx, Err(INVALID_PARAMETER)),
    };
    unsafe { vm::store(out, &b) };
    c.end(cx, Ok((SUCCESS, b.len() as u64)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(operator: u32, ty: u32, value: &[u8]) -> Filter {
        Filter { operator, key: ([7; 16], 2), value: (ty, value.to_vec()) }
    }
    fn wide(s: &str) -> Vec<u8> {
        Blob::default().wide(s).0
    }

    #[test]
    fn reads_what_is_asked() {
        // Interfaces, one property, and a filter for the class.
        let mut b = Blob::default().b(1).b(0x10).w(8).d(0xCCCC_CCCC).d(0).d(0).d(1).zero(16).d(INTERFACE).d(0).d(0).b(0).zero(3);
        b = b.d(ALL).d(0).d(0).d(1).d(2).d(1).d(3).d(0).d(0);
        b = b.d(1).q(5).q(6).d(3).d(0).d(0);
        b = b.d(1).d(2).q(7).q(8).d(4).d(0).d(0).d(GUID).d(16).d(4).d(16).q(9).q(10);
        let q = question(&b.0).unwrap();
        assert_eq!((q.kind, q.names.is_none(), q.flags, q.wanted.len(), q.wanted[0].0.1), (INTERFACE, true, ALL, 1, 3));
        assert_eq!((q.filters[0].operator, q.filters[0].key.1, q.filters[0].value.0), (2, 4, GUID));
        assert_eq!(q.filters[0].value.1[..], [9, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0]);
        assert!(question(&b.0[..b.0.len() - 1]).is_err() && question(&[]).is_err());
    }

    #[test]
    fn records_are_read_back() {
        let r = result(ADDED, DEVICE, "ab", &[((([7; 16], 2), 0), (TEXT, wide("x\0"))), ((([8; 16], 3), 0), (EMPTY, vec![]))]);
        assert_eq!((r.len() % 8, r.len()), (0, 8 + u32::from_le_bytes(r[..4].try_into().unwrap()) as usize));
        let mut b = Reader { b: &r[8..], at: 0 };
        let head: Vec<_> = (0..7).map(|_| b.number().unwrap()).collect();
        assert_eq!((head[1], head[2], head[3], head[5]), (1, 1, DEVICE, 2));
        assert_eq!((b.text().unwrap(), b.number().unwrap(), b.key().unwrap()), ("ab".into(), 2, ([7; 16], 2)));
        let rest: Vec<_> = (0..5).map(|_| b.number().unwrap()).collect();
        assert_eq!((rest[2], rest[3], b.key().unwrap().1), (TEXT, 4, 3));
        assert_eq!([0; 5].map(|_| b.number().unwrap()), [0; 5]);
        assert_eq!((b.number().unwrap(), b.wide(2).unwrap()), (4, "x\0".into()));
    }

    #[test]
    fn filters_form_groups() {
        let text = |_| Some((TEXT, wide("Mouse\0")));
        let is = |f: &[Filter]| group(&mut f.iter(), !0, false, &text);
        let (yes, no) = (|| filter(2 | ANY_CASE, TEXT, &wide("mouse")), || filter(2, TEXT, &wide("mouse")));
        let mark = |o| filter(o, 0, &[]);
        assert!(is(&[]) && is(&[yes()]) && !is(&[no()]) && !is(&[yes(), no()]));
        assert!(is(&[mark(OR), no(), yes(), mark(OR + END), yes()]));
        assert!(!is(&[mark(NONE_OF), yes(), mark(NONE_OF + END)]) && is(&[filter(2 | NOT, NUMBER, &[1; 4])]));
        assert!(is(&[filter(7, TEXT, &wide("Mo"))]) && is(&[filter(9, TEXT, &wide("us"))]));
    }

    #[test]
    fn changes_are_steps() {
        let with = |all: &[(&str, u8)]| -> Found {
            all.iter().map(|(n, v)| (n.to_string(), vec![((([7; 16], 2), 0), (NUMBER, vec![*v; 4]))])).collect()
        };
        let (old, new) = (with(&[("a", 1), ("b", 1), ("c", 1)]), with(&[("b", 2), ("c", 1), ("d", 1)]));
        let actions: Vec<_> = steps(DEVICE, &old, &new).iter().map(|r| r[12]).collect();
        assert_eq!(actions, [REMOVED, CHANGED, ADDED].map(|a| a as u8));
        assert!(steps(DEVICE, &new, &new).is_empty());
    }

    #[test]
    fn answers_say_what_comes_next() {
        let mut r: VecDeque<_> = [vec![1; 0x20], complete()].into();
        let n = complete().len();
        let first = answer(&mut r, HEAD);
        assert_eq!((first.len(), first[0], first[4] as usize), (HEAD, 7, START_OF_RECORDS + 0x20 + n));
        assert_eq!(answer(&mut r, START_OF_RECORDS + 0x20 + n - 1).len(), START_OF_RECORDS + 0x20);
        let last = answer(&mut r, 0x400);
        assert_eq!((last.len(), last[0], &last[HEAD..START_OF_RECORDS]), (START_OF_RECORDS + n, 8, &COMMON[..]));
    }
}

//! Performance counters of the kernel, `\Device\PcwDrv`.
//!
//! A query has items, each with the name of a counter set, a pattern for the names of its
//! instances and a mask of counters. Collecting writes, for every item, the instances that
//! fit and their counters, each with its size in front.
//!
//! Counter sets of programs are in `counterset`.
use super::{Blob, Cx, counterset, file, put, usage};
use crate::{
    lock::Mutex,
    ob::{self, Object},
    status::*,
    vm,
};
use std::sync::Arc;

pub const KIND: &str = "PcwObject";
const PROCESSORS: &str = "Processor Information";
/// Those that NT's kernel has besides.
const OTHERS: [&str; 5] =
    ["Synchronization", "SynchronizationNuma", "Process V2", "Event Tracing for Windows", "Event Tracing for Windows Session"];

/// Codes in the order of the driver, with the size their input must have and the least output.
const CREATE: u32 = 0x22_4003;
const ADD: u32 = 0x22_4007;
const REMOVE: u32 = 0x22_400B;
const SET_USER_DATA: u32 = 0x22_400F;
const COLLECT: u32 = 0x22_4013;
const ENUMERATE: u32 = 0x22_4017;
const REGISTER: u32 = 0x22_4023;
const FETCH: u32 = 0x22_4027;
const COMPLETE: u32 = 0x22_402B;
const UNREGISTER: u32 = 0x22_402F;
const NOTIFIER: u32 = 0x22_4033;
const NOTIFY: u32 = 0x22_4037;
const NOTIFY_BY_NAME: u32 = 0x22_403B;

struct Item {
    id: u32,
    set: String,
    pattern: Vec<char>,
    /// The id an instance must have; all ones for any.
    instance: u32,
    /// Every instance that fits, not only the first.
    all: bool,
    counters: u64,
    user_data: u64,
}
#[derive(Default)]
pub struct Query {
    /// By ids, which start at 1.
    items: Mutex<Vec<Item>>,
}

struct Instance {
    id: u32,
    name: String,
    counters: Blob,
}

/// Where each counter of "Processor Information" is in the record below: offset and size. Its
/// index is the counter's id.
const LAYOUT: [(usize, usize); 35] = [
    (0, 8),
    (16, 8),
    (24, 8),
    (32, 4),
    (40, 8),
    (48, 8),
    (60, 4),
    (64, 4),
    (0, 8),
    (72, 8),
    (80, 8),
    (88, 8),
    (96, 8),
    (104, 8),
    (112, 8),
    (8, 8),
    (128, 4),
    (132, 4),
    (136, 4),
    (140, 4),
    (56, 4),
    (168, 8),
    (176, 8),
    (176, 8),
    (152, 8),
    (148, 4),
    (152, 8),
    (144, 4),
    (160, 8),
    (144, 4),
    (184, 4),
    (188, 4),
    (120, 8),
    (192, 8),
    (148, 4),
];
/// The base of the averages counts in units of 0.1 ms, a thousand of the other times.
const UNIT: u64 = 1000;

/// What the counters of a processor are taken from. The host does not say how fast a processor
/// has run, so the nominal speed is assumed. What is not known is zero: interrupts, deferred
/// calls and idle states.
fn processor(t: &usage::Times, mhz: u32) -> Blob {
    let busy = t.user + t.kernel;
    let b = Blob::default().q(t.idle).q(t.idle + t.low).q(t.user).q(t.kernel).q(0);
    let b = b.q(t.deferred).q(t.interrupt).zero(132 - 56);
    // Its frequency, and how much of the maximum that is.
    let b = b.d(mhz).d(100).d(0).d(((busy + t.idle) / UNIT) as u32).d((busy / UNIT) as u32);
    // Work in percent of what the processor can do, all and that of the kernel.
    let b = b.q(busy / UNIT * 100).q(t.kernel / UNIT * 100).q(0).q(0);
    // The guaranteed part of the speed, and no reason for a limit.
    b.d(100).d(0).q(busy / UNIT * u64::from(mhz))
}

/// Each processor, the average of the group and that of all, which here is the same.
fn processors(times: &[usage::Times], mhz: u32) -> Vec<Instance> {
    let n = times.len() as u64;
    let sum = |f: fn(&usage::Times) -> u64| times.iter().map(f).sum::<u64>() / n.max(1);
    let all = usage::Times {
        idle: sum(|t| t.idle),
        user: sum(|t| t.user),
        kernel: sum(|t| t.kernel),
        low: sum(|t| t.low),
        interrupt: sum(|t| t.interrupt),
        deferred: sum(|t| t.deferred),
    };
    let one = |(i, t)| Instance { id: i as u32, name: format!("0,{i}"), counters: processor(t, mhz) };
    let mut v: Vec<_> = times.iter().enumerate().map(one).collect();
    v.push(Instance { id: n as u32, name: "0,_Total".into(), counters: processor(&all, mhz) });
    v.push(Instance { id: n as u32 + 1, name: "_Total".into(), counters: processor(&all, mhz) });
    v
}

fn instances(set: &str) -> Vec<Instance> {
    if set.eq_ignore_ascii_case(PROCESSORS) {
        return processors(&usage::of_processors(), usage::megahertz());
    }
    // Sets of programs are named by a GUID. Their providers are not asked on this way.
    if set.starts_with('{') || OTHERS.iter().any(|o| set.eq_ignore_ascii_case(o)) {
        gap!("performance counters of {set}");
    }
    vec![]
}

fn fits(pattern: &[char], name: &str) -> bool {
    file::fits(pattern, &name.chars().collect::<Vec<_>>())
}
fn set_size(b: &mut Blob, start: usize) {
    b.0.resize(b.0.len().next_multiple_of(8), 0);
    let n = (b.0.len() - start) as u32;
    b.0[start..start + 4].copy_from_slice(&n.to_le_bytes());
}

/// One item of collected data.
fn collected(b: &mut Blob, item: &Item, from: &[Instance]) {
    let fit = from.iter().filter(|i| item.instance == u32::MAX || item.instance == i.id);
    let fit = fit.filter(|i| fits(&item.pattern, &i.name)).take(if item.all { usize::MAX } else { 1 });
    let fit: Vec<_> = fit.collect();
    let mask = if fit.is_empty() { item.counters } else { item.counters & ((1 << LAYOUT.len()) - 1) };
    let start = b.0.len();
    *b = std::mem::take(b).d(0).d(0x20).d(fit.len() as u32).d(0).q(mask).q(item.user_data);
    for i in fit {
        let at = b.0.len();
        let data = (i.name.encode_utf16().count() * 2 + 0x12).next_multiple_of(8);
        *b = std::mem::take(b).d(0).d(i.id).d(data as u32).d(mask.count_ones()).wide(&i.name);
        b.0.resize(at + data, 0);
        for (id, (from, n)) in LAYOUT.iter().enumerate().filter(|(id, _)| mask >> id & 1 != 0) {
            let at = b.0.len();
            *b = std::mem::take(b).d(0).w(id as u16).w(*n as u16);
            b.0.extend(&i.counters.0[*from..from + n]);
            set_size(b, at);
        }
        set_size(b, at);
    }
    set_size(b, start);
}

fn collect(items: &[Item], of: impl Fn(&str) -> Vec<Instance>) -> Blob {
    let mut b = Blob::default().d(0).d(0x10).d(items.len() as u32).d(0);
    for i in items {
        collected(&mut b, i, &of(&i.set));
    }
    set_size(&mut b, 0);
    b
}
fn names(from: &[Instance], pattern: &[char]) -> Blob {
    let fit: Vec<_> = from.iter().filter(|i| fits(pattern, &i.name)).collect();
    let mut b = Blob::default().d(fit.len() as u32).d(8);
    for i in fit {
        let at = b.0.len();
        b = b.d(0).d(i.id).wide(&i.name).w(0);
        set_size(&mut b, at);
    }
    b
}

fn query(handle: u64) -> Result<Arc<Query>> {
    let Object::Counters(q) = ob::get(handle)? else { return Err(OBJECT_TYPE_MISMATCH) };
    Ok(q)
}

/// A string in what a caller gives: where its length in bytes is and where its address.
pub fn text_at(input: u64, len: u64, at: u64) -> String {
    unsafe {
        let n = vm::read::<u16>(input + len) / 2;
        String::from_utf16_lossy(&vm::elements::<u16>(vm::read(input + at), n.into()))
    }
}

pub fn control(cx: &mut Cx) -> Result<(Status, u64)> {
    let (code, input, given, out, room) = (cx.d(5), cx.a(6), cx.d(7), cx.a(8), cx.d(9) as usize);
    let (size, least, exact) = match code {
        CREATE => (8, 8, true),
        ADD => (0x38, 4, true),
        REMOVE => (0x10, 0, true),
        SET_USER_DATA => (0x18, 0, true),
        COLLECT => (8, 0, false),
        ENUMERATE => (0x20, 0, false),
        REGISTER => (0x18, 8, true),
        FETCH => (8, 0, false),
        COMPLETE => (0x18, 1, true),
        UNREGISTER => (8, 1, true),
        NOTIFIER => (0x10, 8, true),
        NOTIFY | NOTIFY_BY_NAME => (0x28, 0, false),
        _ => {
            gap!("performance counter control {code:#x}");
            return Err(INVALID_DEVICE_REQUEST);
        }
    };
    if given != size || (exact && room != least) {
        return Err(INVALID_BUFFER_SIZE);
    }
    let (d, q) = (|i: u64| unsafe { vm::read::<u32>(input + i) }, |i: u64| unsafe { vm::read::<u64>(input + i) });
    let text = |len, at| text_at(input, len, at);
    let b = match code {
        REGISTER => return counterset::register(input, out),
        FETCH => return counterset::fetch(input, out, room),
        COMPLETE => return counterset::complete(input, out),
        UNREGISTER => return counterset::unregister(input, out),
        NOTIFIER => return counterset::notifier(input, out),
        NOTIFY => return counterset::notify(input, out, room),
        NOTIFY_BY_NAME => return counterset::notify_by_name(input, out, room),
        CREATE => {
            // An event that ends a collection early; here none takes long.
            if q(0) != 0 && !matches!(ob::get(q(0))?, Object::Event { .. }) {
                return Err(OBJECT_TYPE_MISMATCH);
            }
            let h = ob::create_as(Object::Counters(Arc::default()), None, 0xF_0003, 0)?.0;
            put(out, h);
            return Ok((SUCCESS, 8));
        }
        ADD => {
            let (query, set) = (query(q(0x10))?, text(2, 0x18));
            let pattern = text(4, 0x20).chars().collect();
            if set.is_empty() {
                return Err(INVALID_BUFFER_SIZE);
            }
            note!("counters {:#x} of {set}", q(0x30));
            let mut items = query.items.lock();
            let at = items.iter().zip(1..).position(|(i, id)| i.id != id).unwrap_or(items.len());
            let (id, all) = (at as u32 + 1, d(0) & 0xFF != 0);
            items.insert(at, Item { id, set, pattern, instance: d(8), all, counters: q(0x30), user_data: q(0x28) });
            put(out, id);
            return Ok((SUCCESS, 4));
        }
        REMOVE => {
            let query = query(q(8))?;
            let mut items = query.items.lock();
            let at = items.iter().position(|i| i.id == d(0)).ok_or(NOT_FOUND)?;
            items.remove(at);
            return Ok((SUCCESS, 0));
        }
        SET_USER_DATA => {
            let query = query(q(8))?;
            let mut items = query.items.lock();
            items.iter_mut().find(|i| i.id == d(0)).ok_or(NOT_FOUND)?.user_data = q(0x10);
            return Ok((SUCCESS, 0));
        }
        COLLECT => collect(&query(q(0))?.items.lock(), instances),
        _ => names(&instances(&text(0, 8)), &text(2, 0x10).chars().collect::<Vec<_>>()),
    };
    // The caller learns how much it is, and asks again.
    if b.0.len() > room {
        return Ok((BUFFER_OVERFLOW, b.0.len() as u64));
    }
    unsafe { vm::store(out, &b.0) };
    Ok((SUCCESS, b.0.len() as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(pattern: &str, all: bool, counters: u64) -> Item {
        let pattern = pattern.chars().collect();
        Item { id: 1, set: PROCESSORS.into(), pattern, instance: u32::MAX, all, counters, user_data: 7 }
    }
    fn two(_: &str) -> Vec<Instance> {
        let t = |idle| usage::Times { idle, user: 20_000, kernel: 10_000, low: 5, interrupt: 3, deferred: 4 };
        processors(&[t(30_000), t(50_000)], 3000)
    }
    fn d(b: &Blob, at: usize) -> u32 {
        u32::from_le_bytes(b.0[at..at + 4].try_into().unwrap())
    }
    #[test]
    fn each_counter_follows_its_size() {
        // Utility and its base, of the whole.
        let b = collect(&[item("_total", false, 0xC00_0000)], two);
        assert_eq!([0, 4, 8].map(|i| d(&b, i) as usize), [b.0.len(), 0x10, 1]);
        assert_eq!([0x10, 0x14, 0x18, 0x1C].map(|i| d(&b, i)), [b.0.len() as u32 - 0x10, 0x20, 1, 0]);
        assert_eq!((d(&b, 0x20), d(&b, 0x28)), (0xC00_0000, 7));
        // Third after the two processors and the group; the name takes 14 bytes and its end.
        assert_eq!([0x30, 0x34, 0x38, 0x3C].map(|i| d(&b, i)), [0x40, 3, 0x20, 2]);
        assert_eq!([0x50, 0x54, 0x58].map(|i| d(&b, i)), [0x10, 8 << 16 | 26, 3000]);
        assert_eq!([0x60, 0x64, 0x68].map(|i| d(&b, i)), [0x10, 4 << 16 | 27, 70]);
    }
    #[test]
    fn a_pattern_finds_all_or_the_first() {
        let count = |p, all| d(&collect(&[item(p, all, 1)], two), 0x18);
        assert_eq!((count("*", true), count("*", false), count("0,?", true), count("1,*", true)), (4, 1, 2, 0));
        assert_eq!(d(&names(&two(""), &['*']), 0), 4);
    }
    #[test]
    fn the_record_ends_where_the_last_counter_does() {
        assert_eq!(two("")[0].counters.0.len(), 200);
        let end = LAYOUT.iter().map(|(at, n)| at + n).max();
        assert_eq!(end, Some(200));
    }
}

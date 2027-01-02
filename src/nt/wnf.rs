//! The Windows Notification Facility: named states that anybody may publish and watch.
//!
//! Every name counts as registered. A state nobody has published has no data and change
//! stamp zero, which is what publishers and watchers of permanent names expect.
use super::{Cx, Handler, misc::ok, put};
use crate::{
    kernel::{kernel, me},
    ob::{ObjId, Object, tables},
    status::*,
    vm::read,
    vm,
};
use std::{
    collections::{BTreeMap, HashMap},
    sync::atomic::Ordering::Relaxed,
};

/// Undoes the scrambling of state names.
const KEY: u64 = 0x41C6_4E6D_A3BC_0074;
const RETRY: u32 = 0xC000_022D;
/// The event of new data.
const PUBLISHED: u32 = 1;

/// A name and, if its scope is a session or a process, which one.
type Key = (u64, u32);

#[derive(Default)]
pub struct Wnf {
    states: HashMap<Key, State>,
    /// By process id.
    watchers: HashMap<u32, Watcher>,
    next: u64,
    /// The states of power settings.
    power: super::power::Names,
}
#[derive(Default)]
struct State {
    data: Vec<u8>,
    stamp: u32,
}
#[derive(Default)]
struct Watcher {
    /// Set when there is something to fetch.
    event: Option<ObjId>,
    /// By subscription id.
    subscriptions: BTreeMap<u64, Subscription>,
}
struct Subscription {
    key: Key,
    mask: u32,
    /// The last stamp the process has dealt with.
    seen: u32,
    /// The last stamp handed out to it.
    delivered: u32,
}

fn key(name: u64) -> Key {
    let raw: u64 = unsafe { read(name) };
    let scope = (raw ^ KEY) >> 6 & 0xF;
    let of = match scope {
        1 => me().session.load(Relaxed) + 1,
        3 => me().pid,
        _ => 0,
    };
    (raw, of)
}

fn signal(event: ObjId) {
    let mut t = tables();
    if let Object::Event { signaled, .. } = t.object(event) {
        *signaled = true;
        t.changed(event);
    }
}

/// Forgets a process that has ended.
pub fn forget(pid: u32) -> Option<ObjId> {
    kernel().wnf.lock().watchers.remove(&pid)?.event
}

fn update(cx: &mut Cx) -> Result<Status> {
    let (k, len, only, check) = (key(cx.a(0)), cx.d(2) as usize, cx.d(5), cx.d(6) & 0xFF != 0);
    if len > 0x1000 {
        return Err(INVALID_PARAMETER);
    }
    let data = if len == 0 {
        vec![]
    } else {
        unsafe { vm::bytes(cx.a(1), len) }
    };
    note!("state {:x} stamp {only} {data:02x?}", k.0);
    let events: Vec<_> = {
        let mut w = kernel().wnf.lock();
        let s = w.states.entry(k).or_default();
        if check && s.stamp != only {
            return Err(UNSUCCESSFUL);
        }
        s.data = data;
        s.stamp += 1;
        let wants = |s: &Subscription| s.key == k && s.mask & PUBLISHED != 0;
        w.watchers.values().filter(|w| w.subscriptions.values().any(wants)).filter_map(|w| w.event).collect()
    };
    events.into_iter().for_each(signal);
    Ok(SUCCESS)
}

fn query(cx: &mut Cx) -> Result<Status> {
    let k = key(cx.a(0));
    let (buf, size) = (cx.a(4), cx.a(5));
    let room: u32 = unsafe { read(size) };
    let w = kernel().wnf.lock();
    let (data, stamp) = w.states.get(&k).map_or((&[][..], 0), |s| (&s.data[..], s.stamp));
    cx.put(3, stamp);
    put(size, data.len() as u32);
    if data.is_empty() {
        return Ok(SUCCESS);
    }
    if (room as usize) < data.len() {
        return Err(BUFFER_TOO_SMALL);
    }
    unsafe { vm::store(buf, data) };
    Ok(SUCCESS)
}

fn subscribe(cx: &mut Cx) -> Result<Status> {
    let (k, seen, mask) = (key(cx.a(0)), cx.d(1), cx.d(2));
    let (id, event) = {
        let mut w = kernel().wnf.lock();
        w.next += 1;
        let (id, now) = (w.next, w.states.get(&k).map_or(0, |s| s.stamp));
        let own = w.watchers.entry(me().pid).or_default();
        own.subscriptions.insert(id, Subscription { key: k, mask, seen, delivered: seen });
        (id, own.event.filter(|_| now > seen && mask & PUBLISHED != 0))
    };
    note!("state {:x} from {seen} mask {mask:#x}", k.0);
    cx.put(3, id);
    event.into_iter().for_each(signal);
    Ok(SUCCESS)
}

/// Acknowledges one delivery and fetches the next: WNF_DELIVERY_DESCRIPTOR and the data.
fn next(cx: &mut Cx) -> Result<Status> {
    const HEADER: usize = 48;
    let (old, to, room) = (cx.a(1), cx.a(4), cx.d(5) as usize);
    let mut w = kernel().wnf.lock();
    let Wnf { states, watchers, .. } = &mut *w;
    let own = watchers.entry(me().pid).or_default();
    if old != 0
        && let Some(s) = own.subscriptions.get_mut(&unsafe { read::<u64>(old) })
    {
        // A program that could not deal with it now gets it again.
        if cx.a(3) != 0 && unsafe { read::<u32>(cx.a(3)) } == RETRY {
            s.delivered = s.seen;
        } else {
            s.seen = s.delivered;
        }
    }
    for (id, sub) in &mut own.subscriptions {
        let Some(s) = states.get(&sub.key) else { continue };
        if s.stamp <= sub.delivered || sub.mask & PUBLISHED == 0 {
            continue;
        }
        if room < HEADER + s.data.len() {
            return Err(BUFFER_TOO_SMALL);
        }
        put(to, [*id, sub.key.0]);
        put(to + 16, [s.stamp, s.data.len() as u32, PUBLISHED, 0, 0, 0, 0, HEADER as u32]);
        unsafe { vm::store(to + HEADER as u64, &s.data) };
        sub.delivered = s.stamp;
        return Ok(SUCCESS);
    }
    Err(NO_MORE_ENTRIES)
}

fn new_name(life: u32, scope: u32) -> u64 {
    let n = {
        let mut w = kernel().wnf.lock();
        w.next += 1;
        w.next
    };
    (1 | u64::from(life & 3) << 4 | u64::from(scope & 0xF) << 6 | n << 11) ^ KEY
}
/// The name of a state of the whole machine that lasts as long as its maker.
pub fn temporary() -> u64 {
    new_name(3, 4)
}
/// The name of the state of a power setting, which begins with the given data.
pub fn setting(id: u128, data: impl FnOnce() -> Vec<u8>) -> u64 {
    if let Some(&n) = kernel().wnf.lock().power.get(&id) {
        return n;
    }
    let (new, data) = (new_name(0, 4), data());
    let mut w = kernel().wnf.lock();
    let n = *w.power.entry(id).or_insert(new);
    if n == new && !data.is_empty() {
        w.states.insert((n, 0), State { data, stamp: 1 });
    }
    n
}

fn name(cx: &mut Cx) -> Result<Status> {
    // name, lifetime, scope, permanent, type, maximum size, security
    cx.put(0, new_name(cx.d(1), cx.d(2)));
    Ok(SUCCESS)
}

pub const TABLE: &[(&str, Handler)] = &[
    ("NtSetWnfProcessNotificationEvent", |cx| {
        let id = {
            let mut t = tables();
            let id = t.find(cx.a(0), super::rights::NONE)?;
            t.hold(id);
            id
        };
        let old = {
            let mut w = kernel().wnf.lock();
            w.watchers.entry(me().pid).or_default().event.replace(id)
        };
        old.into_iter().for_each(|o| tables().unref(o));
        Ok(SUCCESS)
    }),
    ("NtSubscribeWnfStateChange", subscribe),
    ("NtUnsubscribeWnfStateChange", |cx| {
        let k = key(cx.a(0));
        if let Some(w) = kernel().wnf.lock().watchers.get_mut(&me().pid) {
            w.subscriptions.retain(|_, s| s.key != k);
        }
        Ok(SUCCESS)
    }),
    ("NtUpdateWnfStateData", update),
    ("NtCreateWnfStateName", name),
    ("NtDeleteWnfStateName", ok),
    ("NtDeleteWnfStateData", |cx| {
        if let Some(s) = kernel().wnf.lock().states.get_mut(&key(cx.a(0))) {
            s.data.clear();
        }
        Ok(SUCCESS)
    }),
    ("NtQueryWnfStateNameInformation", |cx| {
        // Whether the name exists, has subscribers, is at rest.
        let k = key(cx.a(0));
        let v = match cx.d(1) {
            1 => {
                let w = kernel().wnf.lock();
                w.watchers.values().any(|w| w.subscriptions.values().any(|s| s.key == k))
            }
            _ => true,
        };
        cx.put(3, u32::from(v));
        Ok(SUCCESS)
    }),
    ("NtQueryWnfStateData", query),
    ("NtGetCompleteWnfStateSubscription", next),
];

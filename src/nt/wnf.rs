//! The Windows Notification Facility: named states that anybody may publish and watch.
//!
//! Every name but a temporary one counts as registered. A state nobody has published has no data
//! and change stamp zero, which is what publishers and watchers of permanent names expect.
//!
//! A name has a state of its own in each session or for each user, if that is its scope. The
//! system may name another one than its own: so the User Manager tells winlogon about its session.
use super::{
    Cx, Handler, put,
    token::{self, Sid},
};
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
const TEMPORARY: u32 = 3;
/// The event of new data.
const PUBLISHED: u32 = 1;

/// Of whom a state is.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
enum Whose {
    All,
    Session(u32),
    User(Sid),
    Process(u32),
}
type Key = (u64, Whose);

#[derive(Default)]
pub struct Wnf {
    states: HashMap<Key, State>,
    /// By process id.
    watchers: HashMap<u32, Watcher>,
    /// The temporary names: the process that made each, 0 for the kernel, and whose state it is.
    temporary: HashMap<u64, (u32, Whose)>,
    next: u64,
    /// The states of power settings.
    power: super::power::Names,
}
#[derive(Default)]
struct State {
    data: Vec<u8>,
    /// How often it was published, also when that was deleted since.
    stamp: u32,
    deleted: bool,
}
impl State {
    fn publish(&mut self, data: Vec<u8>) {
        *self = State { data, stamp: self.stamp + 1, deleted: false };
    }
    /// The stamp as it is told.
    fn shown(&self) -> u32 {
        if self.deleted { 0 } else { self.stamp }
    }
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

/// The scope in a name: 0 the system, 1 a session, 2 a user, 3 a process, 4 and 5 the machine.
fn scope(raw: u64) -> u32 {
    ((raw ^ KEY) >> 6 & 0xF) as u32
}
fn lifetime(raw: u64) -> u32 {
    ((raw ^ KEY) >> 4 & 3) as u32
}

/// Whose state a name stands for to the caller, or to whom `other` points.
fn whose(scope: u32, other: u64) -> Result<Whose> {
    if other == 0 {
        return Ok(match scope {
            1 => Whose::Session(me().session.load(Relaxed)),
            2 => Whose::User(token::effective().user.clone()),
            3 => Whose::Process(me().pid),
            _ => Whose::All,
        });
    }
    let other = match scope {
        1 => {
            let n = unsafe { read(other) };
            if !tables().processes.values().any(|p| p.session.load(Relaxed) == n) {
                return Err(INVALID_PARAMETER);
            }
            Whose::Session(n)
        }
        2 => Whose::User(token::read_sid(other)),
        3 => {
            gap!("a state of another process");
            return Err(INVALID_PARAMETER);
        }
        _ => return Err(INVALID_PARAMETER),
    };
    token::demand_system()?;
    Ok(other)
}

fn key(name: u64, other: u64) -> Result<Key> {
    let raw: u64 = unsafe { read(name) };
    let whose = whose(scope(raw), other)?;
    // A temporary name has the state of who made it only.
    if lifetime(raw) == TEMPORARY && kernel().wnf.lock().temporary.get(&raw).is_none_or(|t| t.1 != whose) {
        return Err(OBJECT_NAME_NOT_FOUND);
    }
    Ok((raw, whose))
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
    let mut w = kernel().wnf.lock();
    let Wnf { states, temporary, .. } = &mut *w;
    temporary.retain(|name, (by, whose)| {
        if *by == pid {
            states.remove(&(*name, whose.clone()));
        }
        *by != pid
    });
    w.watchers.remove(&pid)?.event
}

fn update(cx: &mut Cx) -> Result<Status> {
    let (k, len, only, check) = (key(cx.a(0), cx.a(4))?, cx.d(2) as usize, cx.d(5), cx.d(6) & 0xFF != 0);
    if len > 0x1000 {
        return Err(INVALID_PARAMETER);
    }
    let data = if len == 0 {
        vec![]
    } else {
        unsafe { vm::bytes(cx.a(1), len) }
    };
    note!("state {:x} of {:?} stamp {only} {data:02x?}", k.0, k.1);
    let events: Vec<_> = {
        let mut w = kernel().wnf.lock();
        let s = w.states.entry(k.clone()).or_default();
        if check && s.shown() != only {
            return Err(UNSUCCESSFUL);
        }
        s.publish(data);
        let wants = |s: &Subscription| s.key == k && s.mask & PUBLISHED != 0;
        w.watchers.values().filter(|w| w.subscriptions.values().any(wants)).filter_map(|w| w.event).collect()
    };
    events.into_iter().for_each(signal);
    Ok(SUCCESS)
}

fn query(cx: &mut Cx) -> Result<Status> {
    let k = key(cx.a(0), cx.a(2))?;
    let (buf, size) = (cx.a(4), cx.a(5));
    let room: u32 = unsafe { read(size) };
    let w = kernel().wnf.lock();
    let (data, stamp) = w.states.get(&k).map_or((&[][..], 0), |s| (&s.data[..], s.shown()));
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
    let (k, seen, mask) = (key(cx.a(0), 0)?, cx.d(1), cx.d(2));
    note!("state {:x} of {:?} from {seen} mask {mask:#x}", k.0, k.1);
    let (id, event) = {
        let mut w = kernel().wnf.lock();
        w.next += 1;
        let (id, now) = (w.next, w.states.get(&k).map_or(0, |s| s.stamp));
        let own = w.watchers.entry(me().pid).or_default();
        own.subscriptions.insert(id, Subscription { key: k, mask, seen, delivered: seen });
        (id, own.event.filter(|_| now > seen && mask & PUBLISHED != 0))
    };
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
        if s.deleted || s.stamp <= sub.delivered || sub.mask & PUBLISHED == 0 {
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

fn new_name(life: u32, scope: u32, by: u32, whose: Whose) -> u64 {
    let mut w = kernel().wnf.lock();
    w.next += 1;
    let name = (1 | u64::from(life & 3) << 4 | u64::from(scope & 0xF) << 6 | w.next << 11) ^ KEY;
    if life == TEMPORARY {
        w.temporary.insert(name, (by, whose));
    }
    name
}
/// The name of a state of the whole machine, made by the kernel.
pub fn temporary() -> u64 {
    new_name(TEMPORARY, 4, 0, Whose::All)
}
/// The name of the state of a power setting, which begins with the given data.
pub fn setting(id: u128, data: impl FnOnce() -> Vec<u8>) -> u64 {
    if let Some(&n) = kernel().wnf.lock().power.get(&id) {
        return n;
    }
    let (new, data) = (new_name(0, 4, 0, Whose::All), data());
    let mut w = kernel().wnf.lock();
    let n = *w.power.entry(id).or_insert(new);
    if n == new && !data.is_empty() {
        w.states.entry((n, Whose::All)).or_default().publish(data);
    }
    n
}

fn name(cx: &mut Cx) -> Result<Status> {
    // name, lifetime, scope, permanent, type, maximum size, security
    let (life, scope) = (cx.d(1), cx.d(2));
    // Only names that Windows knows from the start are of a process or of the hardware.
    if life > TEMPORARY || !matches!(scope, 0..=2 | 4) {
        return Err(INVALID_PARAMETER);
    }
    cx.put(0, new_name(life, scope, me().pid, whose(scope, 0)?));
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
        // Also when the name is no more.
        let raw: u64 = unsafe { read(cx.a(0)) };
        let k = (raw, whose(scope(raw), 0)?);
        if let Some(w) = kernel().wnf.lock().watchers.get_mut(&me().pid) {
            w.subscriptions.retain(|_, s| s.key != k);
        }
        Ok(SUCCESS)
    }),
    ("NtUpdateWnfStateData", update),
    ("NtCreateWnfStateName", name),
    ("NtDeleteWnfStateName", |cx| {
        let raw: u64 = unsafe { read(cx.a(0)) };
        let mut w = kernel().wnf.lock();
        if let Some((_, whose)) = w.temporary.remove(&raw) {
            w.states.remove(&(raw, whose));
        }
        Ok(SUCCESS)
    }),
    ("NtDeleteWnfStateData", |cx| {
        let k = key(cx.a(0), cx.a(1))?;
        if let Some(s) = kernel().wnf.lock().states.get_mut(&k) {
            s.data.clear();
            s.deleted = true;
        }
        Ok(SUCCESS)
    }),
    ("NtQueryWnfStateNameInformation", |cx| {
        // Whether the name exists, has subscribers, is at rest.
        let k = match key(cx.a(0), cx.a(2)) {
            Err(OBJECT_NAME_NOT_FOUND) if cx.d(1) == 0 => {
                cx.put(3, 0u32);
                return Ok(SUCCESS);
            }
            k => k?,
        };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_tell_scope_and_lifetime() {
        // The well-known one that the shell host of a session is ready.
        let ready = 0x1381_0338_A3BC_0835;
        assert_eq!((scope(ready), lifetime(ready)), (1, 0));
        let own = (1 | 3 << 4 | 2 << 6 | 7 << 11) ^ KEY;
        assert_eq!((scope(own), lifetime(own)), (2, TEMPORARY));
    }
    #[test]
    fn deleted_data_keeps_the_count() {
        let mut s = State::default();
        s.publish(vec![1]);
        assert_eq!(s.shown(), 1);
        s.deleted = true;
        assert_eq!(s.shown(), 0);
        s.publish(vec![2]);
        assert_eq!((s.shown(), &s.data[..]), (2, &[2][..]));
    }
}

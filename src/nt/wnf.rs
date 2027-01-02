//! The Windows Notification Facility: named states that anybody may publish and watch.
//!
//! Every name but a temporary one counts as registered. A state nobody has published has no data
//! and change stamp zero, which is what publishers and watchers of permanent names expect.
//!
//! A name has a state of its own in each session or for each user, if that is its scope. The
//! system may name another one than its own: so the User Manager tells winlogon about its session.
//!
//! Only the newest data of a state are kept. Who publishes one message after the other waits in
//! between until the state is at rest: everybody who watches its data has fetched the last ones
//! and said that he is done with them. That, and whether anybody watches, are events of their own.
use super::{
    Cx, Handler, put,
    token::{self, Sid},
};
use crate::{
    kernel::{kernel, me},
    ob::{ObjId, Object, Tables, tables},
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
/// The events: new data; the first one to watch the data has come, the last one has gone; the state
/// has come to rest; the name has been deleted.
const PUBLISHED: u32 = 1;
const WATCHED: u32 = 2;
const UNWATCHED: u32 = 4;
const AT_REST: u32 = 8;
const NAME_DELETED: u32 = 16;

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
    /// The events it wants.
    mask: u32,
    /// Those to be fetched. New data stay one when they are deleted before.
    pending: u32,
    /// Those fetched last, until the process says that it has dealt with them.
    out: u32,
    /// It could not, and waits for newer ones.
    postponed: bool,
}
impl Subscription {
    fn of_data(&self, key: &Key) -> bool {
        self.key == *key && self.mask & PUBLISHED != 0
    }
    /// Whether there is something that may be fetched.
    fn ready(&self) -> bool {
        self.pending != 0 && (self.out == 0 || self.postponed)
    }
}

impl Wnf {
    fn of(&self, key: &Key) -> impl Iterator<Item = &Subscription> {
        self.watchers.values().flat_map(|w| w.subscriptions.values()).filter(move |s| s.key == *key)
    }
    fn watched(&self, key: &Key) -> bool {
        self.of(key).any(|s| s.of_data(key))
    }
    fn at_rest(&self, key: &Key) -> bool {
        !self.of(key).any(|s| s.of_data(key) && (s.pending | s.out) & PUBLISHED != 0)
    }
    /// Gives events to those who want them, and tells whom to wake.
    fn happens(&mut self, key: &Key, events: u32) -> Vec<ObjId> {
        let mut wake = vec![];
        for w in self.watchers.values_mut() {
            let mut ready = false;
            for s in w.subscriptions.values_mut().filter(|s| s.key == *key && s.mask & events != 0) {
                s.pending |= s.mask & events;
                ready |= s.ready();
            }
            wake.extend(w.event.filter(|_| ready));
        }
        wake
    }
    /// Lets `change` change who watches or who is done, with the events that follow from that.
    fn watch<R>(&mut self, key: &Key, change: impl FnOnce(&mut Self) -> R) -> (R, Vec<ObjId>) {
        let (watched, rest) = (self.watched(key), self.at_rest(key));
        let r = change(self);
        let mut events = match (watched, self.watched(key)) {
            (false, true) => WATCHED,
            (true, false) => UNWATCHED,
            _ => 0,
        };
        if !rest && self.at_rest(key) {
            events |= AT_REST;
        }
        (r, self.happens(key, events))
    }
    fn publish(&mut self, key: &Key, data: Vec<u8>) -> Vec<ObjId> {
        self.states.entry(key.clone()).or_default().publish(data);
        // What nobody waits for has been taken in at once.
        let events = if self.watched(key) { PUBLISHED } else { AT_REST };
        self.happens(key, events)
    }
    /// Deletes the data. Who has not fetched them will not, and is behind until there are others.
    fn delete(&mut self, key: &Key) {
        if let Some(s) = self.states.get_mut(key) {
            s.data.clear();
            s.deleted = true;
        }
    }
    fn delete_name(&mut self, key: &Key) -> Vec<ObjId> {
        self.states.remove(key);
        self.happens(key, NAME_DELETED)
    }
    /// A process has one subscription to a state: the next one only changes what it wants.
    fn subscribe(&mut self, pid: u32, key: &Key, seen: u32, mask: u32) -> (u64, Vec<ObjId>) {
        let rested = self.at_rest(key);
        let (id, mut wake) = self.watch(key, |w| {
            let now = w.states.get(key).map_or(0, State::shown);
            w.next += 1;
            let (next, own) = (w.next, w.watchers.entry(pid).or_default());
            let id = own.subscriptions.iter().find(|(_, s)| s.key == *key).map_or(next, |(id, _)| *id);
            let new = || Subscription { key: key.clone(), mask, pending: 0, out: 0, postponed: false };
            let s = own.subscriptions.entry(id).or_insert_with(new);
            s.mask = mask;
            let data = if now != 0 && now != seen { PUBLISHED } else { 0 };
            s.pending = (s.pending & !PUBLISHED | data) & mask;
            id
        });
        // To begin with it is told how things were before its own data.
        let now = if self.watched(key) { WATCHED } else { UNWATCHED } | if rested { AT_REST } else { 0 };
        let own = self.watchers.get_mut(&pid).unwrap();
        let s = own.subscriptions.get_mut(&id).unwrap();
        s.pending |= now & mask;
        wake.extend(own.event.filter(|_| s.ready()));
        (id, wake)
    }
    fn unsubscribe(&mut self, pid: u32, key: &Key) -> Vec<ObjId> {
        let leave = |w: &mut Self| {
            if let Some(w) = w.watchers.get_mut(&pid) {
                w.subscriptions.retain(|_, s| s.key != *key);
            }
        };
        self.watch(key, leave).1
    }
    /// The process is done with what it fetched from a subscription, or wants to come back to it:
    /// then it has it still.
    fn done(&mut self, pid: u32, (name, id): (u64, u64), events: u32, postponed: bool) -> Result<Vec<ObjId>> {
        // One that has ended in the meantime does not matter.
        let own = self.watchers.get_mut(&pid).and_then(|w| w.subscriptions.get_mut(&id));
        let Some(s) = own.filter(|s| s.key.0 == name) else { return Ok(vec![]) };
        if events == 0 {
            return Err(INVALID_PARAMETER);
        }
        if postponed {
            s.postponed = s.out != 0;
            return Ok(vec![]);
        }
        let key = s.key.clone();
        let finish = |w: &mut Self| {
            let s = w.watchers.get_mut(&pid).and_then(|w| w.subscriptions.get_mut(&id)).unwrap();
            (s.out, s.postponed) = (0, false);
        };
        Ok(self.watch(&key, finish).1)
    }
    /// Hands out the next events to a process that has room for so many data, or not even for the
    /// events: then they stay.
    fn fetch(&mut self, pid: u32, room: Option<usize>) -> Result<Delivery> {
        let Wnf { states, watchers, .. } = self;
        let own = watchers.get_mut(&pid).ok_or(NO_MORE_ENTRIES)?;
        for (&id, sub) in own.subscriptions.iter_mut().filter(|(_, s)| s.ready()) {
            let s = states.get(&sub.key).filter(|s| !s.deleted && sub.pending & PUBLISHED != 0);
            let events = sub.pending & !PUBLISHED | if s.is_some() { PUBLISHED } else { 0 };
            if events == 0 {
                continue;
            }
            let (stamp, data) = s.map_or((0, vec![]), |s| (s.stamp, s.data.clone()));
            if room.is_none_or(|room| room < data.len()) {
                return Err(BUFFER_TOO_SMALL);
            }
            sub.pending &= !events;
            (sub.out, sub.postponed) = (events, false);
            return Ok(Delivery { id, name: sub.key.0, stamp, events, data });
        }
        Err(NO_MORE_ENTRIES)
    }
}
struct Delivery {
    id: u64,
    name: u64,
    stamp: u32,
    events: u32,
    data: Vec<u8>,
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

fn signal(t: &mut Tables, event: ObjId) {
    if let Object::Event { signaled, .. } = t.object(event) {
        *signaled = true;
        t.changed(event);
    }
}
/// Does something to the states and wakes those for whom that gave events.
fn change<R>(f: impl FnOnce(&mut Wnf) -> Result<(R, Vec<ObjId>)>) -> Result<R> {
    // Locked first and held, so that no process to be woken ends in between.
    let mut t = tables();
    let (r, events) = f(&mut kernel().wnf.lock())?;
    events.into_iter().for_each(|e| signal(&mut t, e));
    Ok(r)
}

/// Forgets a process that has ended.
pub fn forget(t: &mut Tables, pid: u32) {
    let (own, events) = {
        let mut w = kernel().wnf.lock();
        let keys: Vec<_> =
            w.watchers.get(&pid).map_or(vec![], |w| w.subscriptions.values().map(|s| s.key.clone()).collect());
        let mut events: Vec<_> = keys.iter().flat_map(|k| w.unsubscribe(pid, k)).collect();
        w.watchers.get_mut(&pid).into_iter().for_each(|w| w.subscriptions.clear());
        let made: Vec<_> = w.temporary.extract_if(|_, (by, _)| *by == pid).map(|(name, (_, whose))| (name, whose)).collect();
        events.extend(made.iter().flat_map(|k| w.delete_name(k)).collect::<Vec<_>>());
        (w.watchers.remove(&pid).and_then(|w| w.event), events)
    };
    events.into_iter().filter(|e| Some(*e) != own).for_each(|e| signal(t, e));
    if let Some(e) = own {
        t.unref(e);
    }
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
    change(|w| {
        if check && w.states.get(&k).map_or(0, State::shown) != only {
            return Err(UNSUCCESSFUL);
        }
        Ok((SUCCESS, w.publish(&k, data)))
    })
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
    let id = change(|w| Ok(w.subscribe(me().pid, &k, seen, mask)))?;
    cx.put(3, id);
    Ok(SUCCESS)
}

/// Acknowledges one delivery and fetches the next: WNF_DELIVERY_DESCRIPTOR and the data.
fn next(cx: &mut Cx) -> Result<Status> {
    const HEADER: usize = 48;
    // name, subscription, events and status of the last one, buffer, size
    let (name, old, to, room) = (cx.a(0), cx.a(1), cx.a(4), cx.d(5) as usize);
    if name != 0 && old != 0 {
        let last = unsafe { (read(name), read(old)) };
        change(|w| Ok(((), w.done(me().pid, last, cx.d(2), cx.d(3) == RETRY)?)))?;
    }
    let d = kernel().wnf.lock().fetch(me().pid, room.checked_sub(HEADER))?;
    put(to, [d.id, d.name]);
    put(to + 16, [d.stamp, d.data.len() as u32, d.events, 0, 0, 0, 0, HEADER as u32]);
    unsafe { vm::store(to + HEADER as u64, &d.data) };
    Ok(SUCCESS)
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
        let mut t = tables();
        let id = t.find(cx.a(0), super::rights::NONE)?;
        let mut w = kernel().wnf.lock();
        let event = &mut w.watchers.entry(me().pid).or_default().event;
        if event.is_some() {
            return Err(ALREADY_REGISTERED);
        }
        t.hold(id);
        *event = Some(id);
        Ok(SUCCESS)
    }),
    ("NtSubscribeWnfStateChange", subscribe),
    ("NtUnsubscribeWnfStateChange", |cx| {
        // Also when the name is no more.
        let raw: u64 = unsafe { read(cx.a(0)) };
        let k = (raw, whose(scope(raw), 0)?);
        change(|w| Ok(((), w.unsubscribe(me().pid, &k))))?;
        Ok(SUCCESS)
    }),
    ("NtUpdateWnfStateData", update),
    ("NtCreateWnfStateName", name),
    ("NtDeleteWnfStateName", |cx| {
        let raw: u64 = unsafe { read(cx.a(0)) };
        change(|w| {
            let whose = w.temporary.remove(&raw).map(|t| t.1);
            Ok(((), whose.map_or(vec![], |whose| w.delete_name(&(raw, whose)))))
        })?;
        Ok(SUCCESS)
    }),
    ("NtDeleteWnfStateData", |cx| {
        let k = key(cx.a(0), cx.a(1))?;
        kernel().wnf.lock().delete(&k);
        Ok(SUCCESS)
    }),
    ("NtQueryWnfStateNameInformation", |cx| {
        // Whether the name exists, somebody watches its data, the state is at rest.
        let k = match key(cx.a(0), cx.a(2)) {
            Err(OBJECT_NAME_NOT_FOUND) if cx.d(1) == 0 => {
                cx.put(3, 0u32);
                return Ok(SUCCESS);
            }
            k => k?,
        };
        let v = match cx.d(1) {
            0 => true,
            1 => kernel().wnf.lock().watched(&k),
            2 => kernel().wnf.lock().at_rest(&k),
            _ => return Err(INVALID_INFO_CLASS),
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

    const ONE: Key = (1, Whose::All);
    /// What a process is handed out next, as events and stamp.
    fn fetch(w: &mut Wnf, pid: u32) -> Option<(u32, u32)> {
        w.fetch(pid, Some(99)).ok().map(|d| (d.events, d.stamp))
    }
    fn done(w: &mut Wnf, pid: u32, id: u64, events: u32) -> Vec<ObjId> {
        w.done(pid, (1, id), events, false).unwrap()
    }
    fn two() -> Wnf {
        let mut w = Wnf::default();
        for pid in [1, 2] {
            w.watchers.entry(pid).or_default().event = Some(ObjId(pid));
        }
        w
    }
    #[test]
    fn a_state_rests_when_its_data_are_taken_in() {
        let mut w = two();
        assert!(w.at_rest(&ONE) && !w.watched(&ONE));
        let (reader, _) = w.subscribe(1, &ONE, 0, PUBLISHED);
        let (watcher, wake) = w.subscribe(2, &ONE, 0, AT_REST | WATCHED | UNWATCHED);
        assert_eq!((wake, fetch(&mut w, 2)), (vec![ObjId(2)], Some((AT_REST | WATCHED, 0))));
        assert_eq!(done(&mut w, 2, watcher, AT_REST | WATCHED), []);
        assert_eq!((w.publish(&ONE, vec![1]), w.at_rest(&ONE)), (vec![ObjId(1)], false));
        assert_eq!((fetch(&mut w, 1), w.at_rest(&ONE)), (Some((PUBLISHED, 1)), false));
        // Newer data wait for him to be done.
        assert_eq!((w.publish(&ONE, vec![2]), fetch(&mut w, 1)), (vec![], None));
        assert_eq!((done(&mut w, 1, reader, PUBLISHED), w.at_rest(&ONE)), (vec![], false));
        assert_eq!(fetch(&mut w, 1), Some((PUBLISHED, 2)));
        assert_eq!((done(&mut w, 1, 99, PUBLISHED), w.at_rest(&ONE)), (vec![], false));
        assert!(w.done(1, (1, reader), 0, false).is_err());
        assert_eq!((done(&mut w, 1, reader, PUBLISHED), w.at_rest(&ONE)), (vec![ObjId(2)], true));
        assert_eq!(fetch(&mut w, 2), Some((AT_REST, 0)));
        // What happens in the meantime comes together.
        w.publish(&ONE, vec![3]);
        assert_eq!(w.unsubscribe(1, &ONE), []);
        done(&mut w, 2, watcher, AT_REST);
        assert_eq!(fetch(&mut w, 2), Some((AT_REST | UNWATCHED, 0)));
    }
    #[test]
    fn a_postponed_delivery_is_still_open() {
        let mut w = two();
        let (id, _) = w.subscribe(1, &ONE, 0, PUBLISHED);
        w.publish(&ONE, vec![1]);
        fetch(&mut w, 1);
        w.done(1, (1, id), PUBLISHED, true).unwrap();
        assert_eq!((fetch(&mut w, 1), w.at_rest(&ONE)), (None, false));
        assert_eq!((w.publish(&ONE, vec![2]), fetch(&mut w, 1)), (vec![ObjId(1)], Some((PUBLISHED, 2))));
        done(&mut w, 1, id, PUBLISHED);
        assert!(w.at_rest(&ONE));
    }
    #[test]
    fn subscribing_again_changes_what_is_wanted() {
        let mut w = two();
        w.publish(&ONE, vec![1]);
        let (id, _) = w.subscribe(1, &ONE, 1, PUBLISHED);
        assert_eq!(fetch(&mut w, 1), None);
        assert_eq!(w.subscribe(1, &ONE, 0, PUBLISHED).0, id);
        assert_eq!(fetch(&mut w, 1), Some((PUBLISHED, 1)));
        w.subscribe(1, &ONE, 0, AT_REST);
        assert!(w.at_rest(&ONE) && !w.watched(&ONE));
        // What it has not fetched yet stays.
        w.subscribe(2, &ONE, 1, WATCHED | UNWATCHED);
        w.subscribe(1, &ONE, 1, PUBLISHED);
        w.subscribe(2, &ONE, 1, WATCHED | UNWATCHED);
        assert_eq!(fetch(&mut w, 2), Some((WATCHED | UNWATCHED, 0)));
    }
    #[test]
    fn deleted_data_are_not_taken_in() {
        let mut w = two();
        w.subscribe(1, &ONE, 0, PUBLISHED);
        w.publish(&ONE, vec![1]);
        w.delete(&ONE);
        assert_eq!((fetch(&mut w, 1), w.at_rest(&ONE)), (None, false));
        w.publish(&ONE, vec![2]);
        assert_eq!(fetch(&mut w, 1), Some((PUBLISHED, 2)));
    }
    #[test]
    fn without_room_nothing_is_handed_out() {
        let mut w = two();
        w.subscribe(1, &ONE, 0, AT_REST | PUBLISHED);
        assert_eq!(w.fetch(1, None).err(), Some(BUFFER_TOO_SMALL));
        w.publish(&ONE, vec![1, 2]);
        assert_eq!(w.fetch(1, Some(1)).err(), Some(BUFFER_TOO_SMALL));
        assert_eq!(fetch(&mut w, 1), Some((AT_REST | PUBLISHED, 1)));
        assert_eq!(w.fetch(1, None).err(), Some(NO_MORE_ENTRIES));
    }
    #[test]
    fn who_watches_hears_that_the_name_is_deleted() {
        let mut w = two();
        let (id, _) = w.subscribe(1, &ONE, 0, PUBLISHED | NAME_DELETED);
        w.subscribe(2, &ONE, 0, PUBLISHED);
        w.publish(&ONE, vec![1]);
        fetch(&mut w, 1);
        assert_eq!(w.delete_name(&ONE), []);
        done(&mut w, 1, id, PUBLISHED);
        assert_eq!((fetch(&mut w, 1), fetch(&mut w, 2)), (Some((NAME_DELETED, 0)), None));
    }
}

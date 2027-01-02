//! Counter sets of programs, the other half of `\Device\PcwDrv`.
//!
//! The kernel does not know what counts there, it only passes messages. A program that offers a
//! set registers its name with a file that has a completion port. Who wants the counters sends
//! a message to all who have registered the name, and waits for what they reply. A provider
//! hears of it from an entry at its port, fetches the message and completes it; before that it
//! is not told of the next one.
//!
//! Not checked: who may register or ask, which the registry key `PCW\Security` says.
//!
//! Lock order: the object tables, then a provider, then a message.
use super::{deadline, pcw::text_at, put};
use crate::{
    kernel::{Thread, kernel, me, thread},
    lock::Mutex,
    ob::{self, ObjId, Object, Tables, tables},
    status::*,
    vm,
};
use std::{collections::VecDeque, sync::Arc, time::Instant};

/// What providers are told when a notifier is gone.
const NOTIFIER_GONE: u32 = u32::MAX;
/// The driver copies messages in parts. Ours are kept whole, so they need a limit.
const LONGEST: u32 = 16 << 20;
/// In front of all replies: how many there are, and the size of everything.
const HEAD: usize = 8;

struct Message {
    /// The id of the notifier that it is from, or 0.
    from: u64,
    what: u32,
    text: Vec<u8>,
    /// Who waits for the replies.
    asker: Option<Arc<Thread>>,
    replies: Mutex<Replies>,
}
struct Replies {
    left: usize,
    given_up: bool,
    count: u32,
    /// Counts on when there is no more room, so that the asker learns how much it needs.
    size: usize,
    room: usize,
    data: Vec<u8>,
}

impl Message {
    fn new(from: u64, what: u32, text: Vec<u8>, asker: Option<Arc<Thread>>, room: usize) -> Arc<Message> {
        let replies = Replies { left: 0, given_up: false, count: 0, size: HEAD, room, data: vec![] };
        Arc::new(Message { from, what, text, asker, replies: Mutex::new(replies) })
    }
    /// One provider is done with it, and may have a status and data to give, from process `pid`.
    fn done(&self, reply: Option<(u32, u32, &[u8])>) {
        let mut r = self.replies.lock();
        if r.given_up {
            return;
        }
        if let Some((pid, status, data)) = reply {
            let all = 16 + data.len().next_multiple_of(8);
            r.count += 1;
            r.size += all;
            if r.size <= r.room {
                let end = r.data.len() + all;
                r.data.extend([all as u32, data.len() as u32, pid, status].map(u32::to_le_bytes).as_flattened());
                r.data.extend(data);
                r.data.resize(end, 0);
            }
        }
        r.left -= 1;
        if let (0, Some(t)) = (r.left, &self.asker) {
            t.bell.ring();
        }
    }
}

/// A registration.
pub struct Provider {
    set: String,
    /// Has a reference to the port.
    port: ObjId,
    key: u64,
    turn: Mutex<Turn>,
}
#[derive(Default)]
struct Turn {
    /// It was told of a message that it has not completed.
    busy: bool,
    gone: bool,
    now: Option<Arc<Message>>,
    next: VecDeque<Arc<Message>>,
}

impl Turn {
    /// Takes a message. True if the provider is to be told of it at once.
    fn take(&mut self, m: &Arc<Message>) -> bool {
        if self.gone {
            return false;
        }
        m.replies.lock().left += 1;
        if self.busy {
            self.next.push_back(m.clone());
            return false;
        }
        (self.busy, self.now) = (true, Some(m.clone()));
        true
    }
    /// The message is completed: the next one that somebody still waits for.
    fn complete(&mut self) -> Option<Arc<Message>> {
        self.busy = false;
        self.now = None;
        while let Some(m) = self.next.pop_front() {
            if !m.replies.lock().given_up {
                (self.busy, self.now) = (true, Some(m.clone()));
                return Some(m);
            }
        }
        None
    }
    /// No more messages. Returns whether there is one to complete yet.
    fn end(&mut self) -> bool {
        self.gone = true;
        self.next.drain(..).for_each(|m| m.done(None));
        self.busy
    }
}

impl Provider {
    fn tell(&self, t: &mut Tables, m: &Message) {
        let high = (m.from >> 32) as i32;
        t.post(self.port, [self.key, high as u64, m.from & 0xFFFF_FFFF, m.what.into()]);
    }
}

/// Gives a message to all who offer the set.
fn send(t: &mut Tables, set: &str, m: &Arc<Message>) {
    for p in kernel().providers.lock().iter().filter(|p| p.set.eq_ignore_ascii_case(set)) {
        if p.turn.lock().take(m) {
            p.tell(t, m);
        }
    }
}

/// The last reference to a registration is gone, perhaps with its process.
pub fn closed(t: &mut Tables, p: &Arc<Provider>) {
    kernel().providers.lock().retain(|o| !Arc::ptr_eq(o, p));
    let mut turn = p.turn.lock();
    turn.end();
    if let Some(m) = turn.now.take() {
        m.done(None);
    }
    drop(turn);
    t.unref(p.port);
}

/// Somebody who asks the providers of a set and is known to them, so that they can keep what
/// it asks for.
pub struct Notifier {
    set: String,
    id: u64,
}
pub fn forget(t: &mut Tables, n: &Notifier) {
    send(t, &n.set, &Message::new(n.id, NOTIFIER_GONE, vec![], None, 0));
}

fn provider(handle: u64) -> Result<Arc<Provider>> {
    let Object::Provider(p) = ob::get(handle)? else { return Err(OBJECT_TYPE_MISMATCH) };
    Ok(p)
}

/// Input: length of the name, the name, a file with a completion port.
pub fn register(input: u64, out: u64) -> Result<(Status, u64)> {
    let (set, file) = (text_at(input, 0, 8), unsafe { vm::read::<u64>(input + 16) });
    if set.is_empty() {
        return Err(INVALID_BUFFER_SIZE);
    }
    let (port, key) = {
        let mut t = tables();
        let id = t.find(file, 0)?;
        let bound = t.object(id).io().ok_or(OBJECT_TYPE_MISMATCH)?.port.lock().ok_or(INVALID_HANDLE)?;
        t.hold(bound.0);
        bound
    };
    note!("counter set {set}");
    let p = Arc::new(Provider { set, port, key, turn: Mutex::default() });
    // The handle first: whoever is killed in between leaves nobody who never answers.
    let handle = ob::create_as(Object::Provider(p.clone()), None, 3, 0)?;
    kernel().providers.lock().push(p);
    put(out, handle.0);
    Ok((SUCCESS, 8))
}

/// The message that the provider was told of.
pub fn fetch(input: u64, out: u64, room: usize) -> Result<(Status, u64)> {
    let p = provider(unsafe { vm::read(input) })?;
    let m = p.turn.lock().now.clone().ok_or(INVALID_DEVICE_STATE)?;
    if m.replies.lock().given_up {
        return Err(CANCELLED);
    }
    let n = m.text.len() as u64;
    if m.text.len() > room {
        return Ok((BUFFER_OVERFLOW, n));
    }
    unsafe { vm::store(out, &m.text) };
    Ok((SUCCESS, n))
}

/// Input: the registration, data and their size, and a status. The provider learns whether it
/// has ended the registration meanwhile.
pub fn complete(input: u64, out: u64) -> Result<(Status, u64)> {
    let [handle, data, rest] = unsafe { vm::read::<[u64; 3]>(input) };
    let p = provider(handle)?;
    let (n, status) = (rest as u32, (rest >> 32) as u32);
    if n > LONGEST {
        return Err(INSUFFICIENT_RESOURCES);
    }
    let data = unsafe { vm::bytes(data, n as usize) };
    let gone = {
        let mut t = tables();
        let mut turn = p.turn.lock();
        if !turn.busy {
            return Err(INVALID_DEVICE_STATE);
        }
        if let Some(m) = turn.now.take() {
            m.done(Some((me().pid, status, &data)));
        }
        if let Some(m) = turn.complete() {
            p.tell(&mut t, &m);
        }
        turn.gone
    };
    put(out, u8::from(gone));
    Ok((SUCCESS, 1))
}

/// Ends a registration. The provider learns whether it still has a message to complete.
pub fn unregister(input: u64, out: u64) -> Result<(Status, u64)> {
    let p = provider(unsafe { vm::read(input) })?;
    let busy = {
        let _t = tables();
        p.turn.lock().end()
    };
    put(out, u8::from(busy));
    Ok((SUCCESS, 1))
}

pub fn notifier(input: u64, out: u64) -> Result<(Status, u64)> {
    let n = Notifier { set: text_at(input, 0, 8), id: super::token::new_luid() };
    put(out, ob::create_as(Object::Notifier(n.into()), None, 2, 0)?.0);
    Ok((SUCCESS, 8))
}

/// Input: a timeout, the notifier, the message, its size, what it is, and whether the timeout
/// counts.
pub fn notify(input: u64, out: u64, room: usize) -> Result<(Status, u64)> {
    let [handle, text, rest] = unsafe { vm::read::<[u64; 3]>(input + 8) };
    let Object::Notifier(n) = ob::get(handle)? else { return Err(OBJECT_TYPE_MISMATCH) };
    ask(&n.set, n.id, (text, rest), timeout(input, 0x20), (out, room))
}

/// The same by the name of the set. Input: a timeout, the message, its size, what it is,
/// whether the timeout counts, and length and address of the name.
pub fn notify_by_name(input: u64, out: u64, room: usize) -> Result<(Status, u64)> {
    let [text, rest] = unsafe { vm::read::<[u64; 2]>(input + 8) };
    ask(&text_at(input, 0x1A, 0x20), 0, (text, rest), timeout(input, 0x18), (out, room))
}

fn timeout(input: u64, counts: u64) -> Option<Instant> {
    deadline(if unsafe { vm::read::<u8>(input + counts) } != 0 { input } else { 0 })
}

fn ask(
    set: &str,
    from: u64,
    (text, rest): (u64, u64),
    until: Option<Instant>,
    (out, room): (u64, usize),
) -> Result<(Status, u64)> {
    let (n, what, t) = (rest as u32, (rest >> 32) as u32, thread());
    if n > LONGEST {
        return Err(INSUFFICIENT_RESOURCES);
    }
    note!("asks for {what:#x} of counter set {set}");
    let m = Message::new(from, what, unsafe { vm::bytes(text, n as usize) }, Some(t.clone()), room);
    send(&mut tables(), set, &m);
    loop {
        let count = t.bell.count();
        let mut r = m.replies.lock();
        if r.left == 0 {
            break;
        }
        let stop = match () {
            _ if t.dying() => Err(REQUEST_CANCELED),
            _ if until.is_some_and(|u| u <= Instant::now()) => Ok((TIMEOUT, 0)),
            _ => {
                drop(r);
                t.sleep(count, until);
                continue;
            }
        };
        r.given_up = true;
        return stop;
    }
    let r = m.replies.lock();
    let size = r.size as u64;
    if r.size > room {
        return Ok((BUFFER_OVERFLOW, size));
    }
    put(out, [r.count, r.size as u32]);
    unsafe { vm::store(out + HEAD as u64, &r.data) };
    Ok((SUCCESS, size))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(room: usize) -> Arc<Message> {
        Message::new(7, 3, vec![], None, room)
    }
    fn state(m: &Message) -> (usize, u32, usize, usize) {
        let r = m.replies.lock();
        (r.left, r.count, r.size, r.data.len())
    }

    #[test]
    fn a_provider_gets_one_message_at_a_time() {
        let (a, b, c) = (message(0), message(0), message(0));
        let mut t = Turn::default();
        assert_eq!((t.take(&a), t.take(&b), t.take(&c)), (true, false, false));
        b.replies.lock().given_up = true;
        assert!(t.complete().is_some_and(|m| Arc::ptr_eq(&m, &c)));
        assert!(t.complete().is_none() && !t.busy);
        assert!(t.take(&a));
    }
    #[test]
    fn the_end_of_a_provider_releases_who_waits() {
        let (a, b) = (message(0), message(0));
        let mut t = Turn::default();
        (t.take(&a), t.take(&b));
        assert!(t.end());
        // What it was told of it may still complete.
        assert_eq!((state(&a).0, state(&b).0), (1, 0));
        assert!(!t.take(&b) && state(&b).0 == 0);
    }
    #[test]
    fn replies_say_how_much_room_they_need() {
        let m = message(40);
        m.replies.lock().left = 2;
        m.done(Some((4, 0, &[1; 9])));
        assert_eq!(state(&m), (1, 1, 40, 32));
        assert_eq!(m.replies.lock().data[..17], [32, 0, 0, 0, 9, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1]);
        m.done(Some((8, 5, &[])));
        assert_eq!(state(&m), (0, 2, 56, 32));
    }
}

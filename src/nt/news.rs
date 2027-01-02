//! Who wants to hear of changes in the network store. Programs do not ask here themselves: they
//! ask the service nsi, and that registers with the kernel for each of them.
//!
//! What has changed is told to the service, and it tells the programs. A thread of the system
//! process calls it, so that nobody else ever waits for it: whoever changes something leaves a note
//! here and goes on. Without wishes there are neither notes nor the thread.
use super::{
    alpc,
    echo,
    io::{self, Device, Request},
    nsi,
    rpc::{Binding, Interface, Parameters},
    token::sid,
};
use crate::{
    kernel::{kernel, me, thread},
    lock::{Bell, Mutex},
    status::*,
};
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::*},
    },
    time::{Duration, Instant},
};

/// What the service offers, and the procedure that only the kernel may call.
const SERVICE: Interface =
    Interface([0xCF, 0x0B, 0xA7, 0x7E, 0xAF, 0x48, 0x6A, 0x4F, 0x89, 0x68, 0x6A, 0x44, 0x07, 0x54, 0xD5, 0xFA], [1, 0]);
const TELL: u32 = 8;
/// How long the service may take for one call. It is long, as too short would be worse: only the
/// thread here waits.
const PATIENCE: Duration = Duration::from_secs(30);

/// The longest list that a service gets. Each program that waits has a few.
const MOST: usize = 0x1_0000;

/// Whether it was said that a wish is not understood.
static STRANGE: AtomicBool = AtomicBool::new(false);

/// How many results may wait to be told.
const MOST_SAID: usize = 256;

/// One table that one program wants to hear of.
#[derive(Clone, PartialEq, Debug)]
pub struct Wish {
    pub module: u32,
    pub table: u32,
    /// The program.
    pub client: u32,
    /// Whose network it is about: 0 the program's own compartment, -1 all. There is one.
    pub scope: u32,
    /// What kinds of changes, as bits. 1 is seen for the rows of a table.
    pub kinds: u32,
}
impl Wish {
    /// Reads what comes after the module and the table in a request to register. Also gives where
    /// the handle is to be written.
    pub fn read(module: u32, table: u32, b: &[u8]) -> Result<(Wish, u64)> {
        let b: &[u8; 0x48] = b.try_into().map_err(|_| INVALID_PARAMETER)?;
        let word = |at: usize| u32::from_le_bytes(*b[at..].first_chunk().unwrap());
        let long = |at: usize| u64::from_le_bytes(*b[at..].first_chunk().unwrap());
        // nsi.dll itself refuses a routine to call, which only drivers can have.
        if long(0x18) != 0 || long(0x40) == 0 {
            return Err(INVALID_PARAMETER);
        }
        // What was never seen is not understood.
        if long(0x20) != 0 || long(0x28) != 0 {
            gap!("network store: a wish for news of module {module:x} table {table} with {:x?}", &b[0x20..0x38]);
            return Err(NOT_SUPPORTED);
        }
        let w = Wish { module, table, client: word(0x38), scope: word(0x30), kinds: word(0x34) };
        // Such ones are kept like the others, but it is not known what they are for, and nothing is
        // ever told of them.
        if w.kinds != 1 && !STRANGE.swap(true, Relaxed) {
            gap!("network store: nothing is known to tell to {w:x?}");
        }
        Ok((w, long(0x40)))
    }
}

/// What has happened to a row, as in MIB_NOTIFICATION_TYPE.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Changed = 0,
    Added = 1,
    Deleted = 2,
}

/// Something to tell. What the row says now is looked up when it is told.
#[derive(Clone, PartialEq, Debug)]
struct Note {
    module: u32,
    table: u32,
    key: Vec<u8>,
    kind: Kind,
    /// What is said instead of a row that is kept. It is only said once.
    says: Option<Vec<u8>>,
}

impl Note {
    /// Whether they are about the same row.
    fn like(&self, o: &Note) -> bool {
        (self.module, self.table, &self.key) == (o.module, o.table, &o.key) && self.says.is_none() && o.says.is_none()
    }
}

/// What is known of the service that registers.
#[derive(Default)]
struct State {
    /// Its process, 0 if there is none.
    service: u32,
    last: u64,
    wishes: Vec<(u64, Wish)>,
    notes: VecDeque<Note>,
}
impl State {
    fn wants(&self, n: &Note) -> bool {
        self.wishes.iter().any(|(_, w)| (w.module, w.table) == (n.module, n.table) && w.kinds & 1 != 0)
    }
    fn clear(&mut self, service: u32) {
        self.service = service;
        self.wishes.clear();
        self.notes.clear();
    }
    /// Keeps a note, and as few of a row as say the same: the last one is always how it is now.
    fn note(&mut self, n: Note) {
        let alike = |o: &Note| o.like(&n);
        match n.kind {
            // Who is told that it is there looks at it then.
            Kind::Changed if self.notes.iter().any(|o| alike(o) && o.kind != Kind::Deleted) => return,
            Kind::Changed => {}
            Kind::Added => self.notes.retain(|o| !alike(o) || o.kind == Kind::Deleted),
            Kind::Deleted => self.notes.retain(|o| !alike(o)),
        }
        self.notes.push_back(n);
    }
}

#[derive(Default)]
pub struct News {
    state: Mutex<State>,
    /// Programs that wait for the next change of a table themselves.
    waits: Mutex<Vec<(u32, u32, Arc<Request>)>>,
    /// How many wishes there are, for those who have something to tell.
    count: AtomicU64,
    bell: Bell,
    /// Whether there is a thread that tells.
    served: AtomicBool,
}

impl News {
    /// Keeps a wish and gives the handle that stands for it.
    pub fn add(&self, service: u32, w: Wish) -> Result<u64> {
        let mut s = self.state.lock();
        if s.service != service {
            // One that came after another has none of its wishes.
            s.clear(service);
        }
        if s.wishes.len() >= MOST {
            return Err(INSUFFICIENT_RESOURCES);
        }
        s.last += 1;
        let handle = s.last;
        s.wishes.push((handle, w));
        self.count.store(s.wishes.len() as u64, Release);
        Ok(handle)
    }
    pub fn remove(&self, service: u32, module: u32, table: u32, handle: u64) -> Result<()> {
        let mut s = self.state.lock();
        let own = s.service == service;
        let like = |w: &(u64, Wish)| own && w.0 == handle && (w.1.module, w.1.table) == (module, table);
        let i = s.wishes.iter().position(like).ok_or(NOT_FOUND)?;
        s.wishes.swap_remove(i);
        self.count.store(s.wishes.len() as u64, Release);
        Ok(())
    }
    /// Notes that a row has changed, for who wants to hear of it. Not to be called with a lock that
    /// reading the row takes.
    pub fn changed(&self, module: u32, table: u32, key: &[u8], kind: Kind) {
        let waited = self.waits.lock().extract_if(.., |w| (w.0, w.1) == (module, table)).map(|w| w.2).collect::<Vec<_>>();
        waited.iter().for_each(|r| _ = r.settle(SUCCESS, 0, &[]));
        io::finish(waited);
        if self.count.load(Acquire) == 0 {
            return;
        }
        let n = Note { module, table, key: key.into(), kind, says: None };
        let mut s = self.state.lock();
        if !s.wants(&n) {
            return;
        }
        s.note(n);
        drop(s);
        self.bell.ring();
    }
    /// Notes something for which no row is kept. It is never told twice, and what is too much is lost.
    pub fn say(&self, module: u32, table: u32, key: &[u8], what: Vec<u8>) {
        let n = Note { module, table, key: key.into(), kind: Kind::Changed, says: Some(what) };
        let mut s = self.state.lock();
        if !s.wants(&n) {
            return;
        }
        if s.notes.iter().filter(|n| n.says.is_some()).count() >= MOST_SAID
            && let Some(i) = s.notes.iter().position(|n| n.says.is_some())
        {
            s.notes.remove(i);
            gap!("the service nsi does not listen, so what it was to be told is lost");
        }
        s.notes.push_back(n);
        drop(s);
        self.bell.ring();
    }
    pub fn is_wanted(&self, module: u32, table: u32) -> bool {
        let n = Note { module, table, key: vec![], kind: Kind::Changed, says: None };
        self.state.lock().wants(&n)
    }
    /// The next note, and the process to tell it to.
    fn next(&self) -> Option<(u32, Note)> {
        let mut s = self.state.lock();
        loop {
            let n = s.notes.pop_front()?;
            if s.wants(&n) {
                return Some((s.service, n));
            }
        }
    }
    /// Takes back a note that may not have arrived, unless the service is another one by now.
    fn again(&self, service: u32, n: Note) {
        let mut s = self.state.lock();
        let over = |o: &Note| o.like(&n) && (o.kind == n.kind || o.kind == Kind::Deleted);
        if s.service == service && !s.notes.iter().any(over) {
            s.notes.push_front(n);
        }
    }

    /// Keeps a call until a row of the table changes in any way.
    pub fn wait(&self, module: u32, table: u32, r: Arc<Request>) {
        self.waits.lock().push((module, table, r));
    }

    /// A process has ended. Whether it was the service.
    pub fn forget(&self, pid: u32) -> bool {
        if self.count.load(Acquire) == 0 {
            return false;
        }
        let mut s = self.state.lock();
        if s.service == pid {
            note!("the service nsi is gone, and with it {} wishes for news", s.wishes.len());
            s.clear(0);
            self.count.store(0, Release);
            return true;
        }
        false
    }
}

/// Keeps the calls that wait for the next change.
pub struct Waits;
impl Device for Waits {
    fn withdraw(&self, r: &Arc<Request>, status: Status) -> Vec<Arc<Request>> {
        let mut all = kernel().news.waits.lock();
        let found: Vec<_> = all.extract_if(.., |w| Arc::ptr_eq(&w.2, r)).map(|w| w.2).collect();
        found.iter().for_each(|r| _ = r.settle(status, 0, &[]));
        found
    }
}
/// Ends the calls of this process that were to put their result at `block`. Whether there was one.
pub fn give_up(block: u64) -> bool {
    let mut all = kernel().news.waits.lock();
    let found: Vec<_> = all.extract_if(.., |w| w.2.mine() && w.2.block() == block).map(|w| w.2).collect();
    found.iter().for_each(|r| _ = r.settle(CANCELLED, 0, &[]));
    drop(all);
    let any = !found.is_empty();
    io::finish(found);
    any
}

/// Sees to it that there is a thread that tells.
pub fn start() {
    let n = &kernel().news;
    if n.served.load(Acquire) {
        return;
    }
    // Without drivers there is no such process.
    let Some(system) = kernel().km.work.system.get() else { return };
    if !n.served.swap(true, AcqRel) {
        system.later(|| {
            if super::thread::spawn_kernel(false, serve).is_err() {
                gap!("no thread to tell of changes in the network");
                kernel().news.served.store(false, Release);
            }
        });
    }
}

fn serve() {
    let news = &kernel().news;
    let mut binding: Option<(u32, Binding)> = None;
    let mut pause = Duration::ZERO;
    while !thread().dying() {
        let count = news.bell.count();
        // This may have something to say.
        let due = echo::expire(Instant::now());
        let Some((service, n)) = news.next() else {
            news.bell.sleep(count, due);
            continue;
        };
        let r = tell(&mut binding, service, &n);
        note!("the service nsi is told of {n:x?}: {r:x?}");
        let Err(e) = r else {
            pause = Duration::ZERO;
            continue;
        };
        let asked = binding.is_some();
        binding = None;
        if pause.is_zero() {
            gap!("the service nsi cannot be told of a change in the network: {e:#x}");
        }
        // After a call that failed nobody knows whether it arrived. To look again does no harm.
        if n.says.is_none() || !asked {
            news.again(service, n);
        } else {
            gap!("an answer to a program was lost on the way to the service nsi");
        }
        pause = (pause * 2).clamp(Duration::from_secs(1), PATIENCE);
        let until = Instant::now() + pause;
        // New notes do not make it better.
        while !thread().dying() && news.bell.sleep(news.bell.count(), Some(until)) {}
    }
    news.served.store(false, Release);
}

/// The thread is to see when the next echo is due.
pub fn look() {
    kernel().news.bell.ring();
}

/// Calls the service.
fn tell(binding: &mut Option<(u32, Binding)>, service: u32, n: &Note) -> Result<()> {
    let until = Instant::now() + PATIENCE;
    if binding.as_ref().is_none_or(|b| b.0 != service) {
        *binding = None;
        // Where it listens has a name by chance. That the process is the one which was seen to be
        // the service is more than a name would say.
        let mut last = Err(OBJECT_NAME_NOT_FOUND);
        for p in alpc::endpoints(service) {
            last = Binding::new(&p, &SERVICE, until);
            if last.is_ok() {
                break;
            }
        }
        *binding = Some((service, last?));
    }
    let (_, b) = binding.as_mut().unwrap();
    let row = n.says.clone().or_else(|| nsi::changeable(n.module, n.table, &n.key));
    let answer = b.call(TELL, &parameters(n, row.as_deref()), until)?;
    match answer.first_chunk().map(|a| u32::from_le_bytes(*a)) {
        Some(0) => Ok(()),
        r => {
            // It was understood and refused. Saying it again would not help.
            gap!("the service nsi does not want to hear of a change in the network: {r:x?}");
            Ok(())
        }
    }
}

/// The part of a row's identifier that names the module, all but the first word of which is the
/// same for those of the system.
fn module(id: u32) -> [u8; 16] {
    let mut g = [0, 0, 0, 0, 0x1A, 0x9B, 0xD4, 0x11, 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xBC];
    g[..4].copy_from_slice(&id.to_le_bytes());
    g
}
fn parameters(n: &Note, row: Option<&[u8]>) -> Vec<u8> {
    const GUID: u16 = 1;
    let mut p = Parameters::default();
    // The module and the table. The first number is not known, and always 0.
    p.long(0).pointer(true).long(n.table);
    p.short(0x18).short(GUID).short(GUID).guid(&module(n.module));
    p.pointer(true).long(n.key.len() as u32).bytes(&n.key);
    // Which part has changed, its content and the place of that: all that can be changed.
    let row = row.unwrap_or_default();
    p.short(0).pointer(!row.is_empty()).long(row.len() as u32).long(0);
    if !row.is_empty() {
        p.bytes(row);
    }
    // In whose compartment: for everybody, as there is one.
    p.long(0).short(n.kind as u16);
    p.data
}

/// Only the service may register: it is told what others do with the network, for all of them. It
/// does so in the name of the program that asks, so its thread does not show who it is.
pub fn may_register() -> Result<()> {
    const ENABLED: u32 = 4;
    let nsi = sid(5, &[80, 2310782386, 4237065203, 3688974353, 390202159, 3511571085]);
    let is = me().token.lock().state.lock().groups.iter().any(|(s, a)| a & ENABLED != 0 && *s == nsi);
    if is { Ok(()) } else { Err(ACCESS_DENIED) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wish(table: u32, client: u32) -> Wish {
        Wish { module: 0xEB00_4A00, table, client, scope: 0, kinds: 1 }
    }

    #[test]
    fn wishes_are_kept_until_they_are_taken_back() {
        let n = News::default();
        assert_eq!(n.remove(8, 0xEB00_4A00, 7, 0), Err(NOT_FOUND));
        let (a, b) = (n.add(8, wish(7, 100)).unwrap(), n.add(8, wish(7, 100)).unwrap());
        assert!(a != 0 && a != b);
        // Neither another process nor for another table.
        assert_eq!(n.remove(12, 0xEB00_4A00, 7, a), Err(NOT_FOUND));
        assert_eq!(n.remove(8, 0xEB00_4A00, 10, a), Err(NOT_FOUND));
        assert_eq!(n.remove(8, 0xEB00_4A00, 7, a), Ok(()));
        assert_eq!(n.remove(8, 0xEB00_4A00, 7, a), Err(NOT_FOUND));
        assert_eq!(n.count.load(Relaxed), 1);
    }
    #[test]
    fn a_service_that_starts_again_has_none() {
        let n = News::default();
        let old = n.add(8, wish(7, 100)).unwrap();
        n.forget(12);
        assert_eq!(n.count.load(Relaxed), 1);
        n.forget(8);
        assert_eq!(n.count.load(Relaxed), 0);
        let new = n.add(16, wish(7, 100)).unwrap();
        assert_ne!(old, new);
        assert_eq!(n.remove(16, 0xEB00_4A00, 7, old), Err(NOT_FOUND));
        // The end of the old one may be noticed after the new one has begun.
        n.add(20, wish(1, 100)).unwrap();
        n.forget(16);
        assert_eq!(n.count.load(Relaxed), 1);
    }
    #[test]
    fn notes() {
        let n = News::default();
        let changed = |n: &News, table, key: &[u8]| n.changed(0xEB00_4A00, table, key, Kind::Changed);
        // Nobody wants to know, or only of another table.
        changed(&n, 7, &[1]);
        let w = n.add(8, wish(7, 100)).unwrap();
        changed(&n, 10, &[1]);
        assert_eq!(n.next(), None);
        // Two changes of a row are told once, those of another one on their own.
        changed(&n, 7, &[1]);
        changed(&n, 7, &[2]);
        changed(&n, 7, &[1]);
        let (service, first) = n.next().unwrap();
        assert_eq!((service, &first.key[..]), (8, &[1][..]));
        // It changes again while the service is told.
        changed(&n, 7, &[1]);
        n.again(8, first);
        assert_eq!(n.state.lock().notes.len(), 2);
        // What is for a service that is gone is not for the next one.
        let (_, other) = n.next().unwrap();
        n.forget(8);
        n.add(16, wish(7, 100)).unwrap();
        n.again(8, other);
        assert_eq!(n.next(), None);
        // Nobody wants it any more.
        n.add(8, wish(7, 100)).unwrap();
        changed(&n, 7, &[1]);
        assert_eq!(n.remove(8, 0xEB00_4A00, 7, w), Err(NOT_FOUND));
        let last = n.state.lock().wishes[0].0;
        n.remove(8, 0xEB00_4A00, 7, last).unwrap();
        assert_eq!(n.next(), None);
    }
    #[test]
    fn rows_that_come_and_go() {
        use Kind::*;
        let n = News::default();
        n.add(8, wish(7, 100)).unwrap();
        let after = |kinds: &[Kind]| {
            kinds.iter().for_each(|k| n.changed(0xEB00_4A00, 7, &[1], *k));
            std::iter::from_fn(|| n.next()).map(|n| n.1.kind).collect::<Vec<_>>()
        };
        assert_eq!(after(&[Added, Changed]), [Added]);
        assert_eq!(after(&[Changed, Deleted]), [Deleted]);
        assert_eq!(after(&[Deleted, Added, Changed]), [Deleted, Added]);
        assert_eq!(after(&[Deleted, Added, Deleted]), [Deleted]);
        assert_eq!(after(&[Changed, Deleted, Added, Deleted, Added]), [Deleted, Added]);
        // It is gone before it could be said that it is there.
        n.changed(0xEB00_4A00, 7, &[1], Added);
        let (_, first) = n.next().unwrap();
        n.changed(0xEB00_4A00, 7, &[1], Deleted);
        n.again(8, first);
        assert_eq!(after(&[]), [Deleted]);
    }
    #[test]
    fn what_the_service_is_sent() {
        let n = Note { module: 0xEB00_4A11, table: 1, key: vec![1, 2, 3, 4, 5, 6, 7, 8], kind: Kind::Changed, says: None };
        let p = parameters(&n, None);
        let words: Vec<u32> = p.as_chunks().0.iter().map(|w| u32::from_le_bytes(*w)).collect();
        // The beginning is as in the messages of programs that register for a table.
        let start = [0, 0x2_0000, 1, 0x1_0018, 1, 0xEB00_4A11, 0x11D4_9B1A, 0x5000_2391, 0xBC59_7704];
        assert_eq!(words[..9], start);
        assert_eq!(words[9..14], [0x2_0004, 8, 8, 0x0403_0201, 0x0807_0605]);
        assert_eq!((&words[14..], p.len()), (&[0, 0, 0, 0, 0][..], 78));
        let p = parameters(&n, Some(&[9, 9, 9, 9]));
        let words: Vec<u32> = p.as_chunks().0.iter().map(|w| u32::from_le_bytes(*w)).collect();
        assert_eq!(words[14..], [0, 0x2_0008, 4, 0, 4, 0x0909_0909, 0]);
    }
    #[test]
    fn requests() {
        let mut b = [0u8; 0x48];
        b[0x34] = 1;
        b[0x38..0x3A].copy_from_slice(&[0xD4, 3]);
        assert_eq!(Wish::read(1, 7, &b), Err(INVALID_PARAMETER));
        b[0x40] = 0x10;
        assert_eq!(Wish::read(1, 7, &b), Ok((Wish { module: 1, table: 7, client: 0x3D4, scope: 0, kinds: 1 }, 0x10)));
        assert_eq!(Wish::read(1, 7, &b[..0x40]), Err(INVALID_PARAMETER));
        b[0x18] = 1;
        assert_eq!(Wish::read(1, 7, &b), Err(INVALID_PARAMETER));
        b[0x18] = 0;
        b[0x20] = 1;
        assert_eq!(Wish::read(1, 7, &b), Err(NOT_SUPPORTED));
    }
}

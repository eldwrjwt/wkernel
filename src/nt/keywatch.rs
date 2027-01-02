//! Programs that want to know when registry keys change, and registry transactions.
//!
//! The registry counts the changes of each key; a watch compares the count with the one it
//! has seen. The guard of the registry looks for watches that are due when it is released.
//!
//! Lock order: the registry or the object tables, then the list of watches.
use super::{
    Attributes, Blob, Cx, Handler,
    io::Block,
    registry::{key, registry},
    sync,
};
use crate::{
    guard::guarded,
    kernel::{Process, Thread, kernel, me, thread},
    lock::Mutex,
    ob::{self, How, ObjId, Object, Tables, tables},
    status::*,
    vm,
};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering::*},
};
use wk_registry::{CreateOptions, Error, KeyId, Registry};

/// What one handle's object watches. The first call fixes what it is about.
pub struct Watch {
    /// The open key.
    id: ObjId,
    /// The keys, and how many changes of each have been told of.
    keys: Vec<(KeyId, u64)>,
    filter: u32,
    tree: bool,
    waiting: Vec<Waiter>,
}

struct Waiter {
    /// It has a reference.
    event: Option<ObjId>,
    routine: u64,
    context: u64,
    iosb: Block,
    thread: Arc<Thread>,
    process: Arc<Process>,
    /// It ends with its thread.
    bound: bool,
    status: Arc<AtomicU32>,
}

/// REG_NOTIFY_THREAD_AGNOSTIC
const AGNOSTIC: u32 = 0x1000_0000;
const KINDS: u32 = 0xF;

impl Watch {
    /// Whether something has changed, which then counts as seen.
    fn due(&mut self, r: &Registry) -> Option<Status> {
        let mut due = None;
        for (k, seen) in &mut self.keys {
            match r.change_count(*k, self.filter, self.tree) {
                Ok(n) if n == *seen => {}
                Ok(n) => {
                    *seen = n;
                    due = due.or(Some(NOTIFY_ENUM_DIR));
                }
                Err(_) => due = Some(NOTIFY_CLEANUP),
            }
        }
        due
    }
}

/// Ends of waits that are to be made known once the registry is free.
#[derive(Default)]
pub struct Due(Vec<(Waiter, Status)>);

/// Looks for watches that are due after a change.
pub fn look(r: &Registry) -> Due {
    let mut all = kernel().key_watches.lock();
    let mut due = vec![];
    for w in all.iter_mut().filter(|w| !w.waiting.is_empty()) {
        if let Some(s) = w.due(r) {
            due.extend(w.waiting.drain(..).map(|w| (w, s)));
        }
    }
    Due(due)
}

impl Due {
    pub fn tell(self) {
        if !self.0.is_empty() {
            self.tell_in(&mut tables());
        }
    }
    fn tell_in(self, t: &mut Tables) {
        for (w, status) in self.0 {
            w.status.store(status, Release);
            let result = [u64::from(status), 0];
            if w.process.is_me() {
                // The program may have freed it by now.
                let _ = guarded(|| w.iosb.put(status, 0));
            } else if w.iosb.at != 0 {
                let [from, to] = w.iosb.parts(&result);
                w.process.write(&from, &to);
            }
            if let Some(e) = w.event {
                if let Object::Event { signaled, .. } = t.object(e) {
                    *signaled = true;
                }
                t.changed(e);
                t.unref(e);
            }
            if w.routine != 0 {
                w.thread.apcs.lock().push_back([w.routine, w.context, w.iosb.at, 0].into());
                w.thread.bell.ring();
            }
        }
    }
}

/// Called with the last handle of an open key.
pub fn closed(t: &mut Tables, id: ObjId) {
    super::unload::closed();
    let gone: Vec<Watch> = kernel().key_watches.lock().extract_if(.., |w| w.id == id).collect();
    Due(gone.into_iter().flat_map(|w| w.waiting).map(|w| (w, NOTIFY_CLEANUP)).collect()).tell_in(t);
}

pub fn thread_gone(t: &mut Tables, tid: u32) {
    let mut due = vec![];
    for w in kernel().key_watches.lock().iter_mut() {
        due.extend(w.waiting.extract_if(.., |w| w.bound && w.thread.tid == tid).map(|w| (w, NOTIFY_CLEANUP)));
    }
    Due(due).tell_in(t);
}

/// `at`: where the event is among the arguments; the rest follow as in NtNotifyChangeKey.
fn notify(cx: &mut Cx, others: Vec<KeyId>, at: usize) -> Result<Status> {
    let (event, routine, context, iosb) = (cx.a(at), cx.a(at + 1), cx.a(at + 2), cx.a(at + 3));
    let (filter, tree, later) = (cx.d(at + 4), cx.d(at + 5) & 0xFF != 0, cx.d(at + 8) & 0xFF != 0);
    let own = key(cx.a(0), super::rights::key::NOTIFY)?;
    super::registry::look().change_count(own, filter & KINDS, tree).map_err(|e| match e {
        Error::HiveUnloaded => Error::KeyDeleted.ntstatus(),
        e => e.ntstatus(),
    })?;
    let id = ob::id(cx.a(0))?;
    let event = {
        let mut t = tables();
        let e = if event != 0 {
            let e = t.handle(ob::holder(), event)?.id;
            let Object::Event { signaled, .. } = t.object(e) else { return Err(OBJECT_TYPE_MISMATCH) };
            *signaled = false;
            t.hold(e);
            Some(e)
        } else if later {
            None
        } else {
            Some(t.add(Object::Event { manual: true, signaled: false }, None))
        };
        // For the wait below, which uses it after it was told.
        if !later && let Some(e) = e {
            t.hold(e);
        }
        e
    };
    let status = Arc::new(AtomicU32::new(PENDING));
    let w = Waiter {
        event,
        routine: if later { routine } else { 0 },
        context,
        iosb: Block::passed_on(iosb),
        thread: thread().clone(),
        process: me().clone(),
        bound: filter & AGNOSTIC == 0,
        status: status.clone(),
    };
    let now = {
        let r = registry();
        let mut all = kernel().key_watches.lock();
        let i = match all.iter().position(|w| w.id == id) {
            Some(i) => i,
            None => {
                let filter = filter & KINDS;
                let keys = [own].into_iter().chain(others);
                let keys = keys.map(|k| (k, r.change_count(k, filter, tree).unwrap_or(0))).collect();
                all.push(Watch { id, keys, filter, tree, waiting: vec![] });
                all.len() - 1
            }
        };
        match all[i].due(&r) {
            Some(s) => Due(vec![(w, s)]),
            None => {
                all[i].waiting.push(w);
                Due::default()
            }
        }
    };
    now.tell();
    if later {
        return Ok(PENDING);
    }
    let Some(e) = event else { return Err(UNSUCCESSFUL) };
    let end = ob::wait_for(tables(), &[e], None, How { all: false, alertable: false, must: false });
    let mut t = tables();
    if end.is_err() {
        let mut left = vec![];
        for w in kernel().key_watches.lock().iter_mut() {
            left.extend(w.waiting.extract_if(.., |w| Arc::ptr_eq(&w.status, &status)).map(|w| (w, NOTIFY_CLEANUP)));
        }
        Due(left).tell_in(&mut t);
    }
    t.unref(e);
    end.map(|_| status.load(Acquire))
}

// ---- transactions -----------------------------------------------------

/// Changes of a transaction are made at once and undone if it is given up. Others can see them
/// before it is committed, which on NT they cannot. Those of the kernel transaction manager are
/// the same with a name of their own; only the registry takes part in them, no files.
#[derive(Default)]
pub struct Transaction {
    state: Mutex<(Outcome, Vec<Undo>)>,
    managed: Option<Managed>,
}
#[derive(Clone, Copy, Default, PartialEq)]
enum Outcome {
    #[default]
    Open = 1,
    Committed,
    Aborted,
}
/// What the transaction manager knows of one: its GUID and what the maker says.
struct Managed {
    id: [u8; 16],
    description: String,
}

pub enum Undo {
    /// What the value was, if it was there.
    Value(KeyId, Vec<u16>, Option<(u32, Vec<u8>)>),
    Created(KeyId),
    Deleted(Box<Lost>),
}
pub struct Lost {
    path: Vec<u16>,
    class: Vec<u16>,
    volatile: bool,
    security: Vec<u8>,
    values: Vec<(Vec<u16>, u32, Vec<u8>)>,
}

const NOT_ACTIVE: Status = 0xC019_0003;

impl Undo {
    pub fn value(r: &Registry, k: KeyId, name: &[u16]) -> Undo {
        Undo::Value(k, name.to_vec(), r.value(k, name).ok().map(|v| (v.ty, v.data.to_vec())))
    }
    pub fn deletion(r: &Registry, k: KeyId) -> std::result::Result<Undo, wk_registry::Error> {
        let i = r.key_info(k)?;
        let values = (0..i.values).map(|n| r.enum_value(k, n).map(|v| (v.name.clone(), v.ty, v.data.to_vec())));
        Ok(Undo::Deleted(Box::new(Lost {
            path: r.key_path(k)?,
            class: i.class,
            volatile: i.volatile,
            security: r.security(k)?.to_vec(),
            values: values.collect::<std::result::Result<_, _>>()?,
        })))
    }
    fn apply(self, r: &mut Registry) -> std::result::Result<(), wk_registry::Error> {
        match self {
            Undo::Value(k, name, Some((ty, data))) => r.set_value(k, &name, ty, &data),
            Undo::Value(k, name, None) => r.delete_value(k, &name),
            Undo::Created(k) => r.delete_key(k),
            Undo::Deleted(l) => {
                let o = CreateOptions {
                    volatile: l.volatile,
                    class: (!l.class.is_empty()).then_some(&l.class[..]),
                    security: Some(&l.security),
                    ..Default::default()
                };
                let k = r.create_key(None, &l.path, &o)?.0;
                l.values.iter().try_for_each(|(n, ty, data)| r.set_value(k, n, *ty, data))
            }
        }
    }
}

impl Transaction {
    pub fn kind(&self) -> &'static str {
        if self.managed.is_some() { MANAGED } else { OF_REGISTRY }
    }
    pub fn check(&self) -> Result<()> {
        if self.state.lock().0 == Outcome::Open { Ok(()) } else { Err(NOT_ACTIVE) }
    }
    pub fn did(&self, u: Undo) {
        self.state.lock().1.push(u);
    }
    /// Ends it; what there is to undo.
    fn end(&self, how: Outcome) -> Result<Vec<Undo>> {
        let mut s = self.state.lock();
        if s.0 != Outcome::Open {
            return Err(NOT_ACTIVE);
        }
        s.0 = how;
        Ok(std::mem::take(&mut s.1))
    }
    fn commit(&self) -> Result<Status> {
        self.end(Outcome::Committed).map(|_| SUCCESS)
    }
    fn roll_back(&self) -> Result<Status> {
        let all = self.end(Outcome::Aborted)?;
        undo(&mut registry(), all);
        Ok(SUCCESS)
    }
}

fn undo(r: &mut Registry, all: Vec<Undo>) {
    for u in all.into_iter().rev() {
        // Others may have gone on with what was changed.
        if let Err(e) = u.apply(r) {
            note!("a registry change cannot be undone: {e:?}");
        }
    }
}

/// The last handle is gone: what was not committed is undone, without the tables' lock.
pub fn abandoned(t: &Arc<Transaction>) {
    let t = t.clone();
    if t.check().is_ok() {
        kernel().later(move || _ = t.roll_back());
    }
}

pub fn transaction(h: u64) -> Result<Arc<Transaction>> {
    match ob::get(h)? {
        Object::Transaction(t) => t.check().map(|()| t),
        _ => Err(OBJECT_TYPE_MISMATCH),
    }
}

/// The same only if it is of the kind that the call is for.
fn of_kind(cx: &Cx, kind: &str) -> Result<Arc<Transaction>> {
    match ob::get(cx.a(0))? {
        Object::Transaction(t) if t.kind() == kind => Ok(t),
        _ => Err(OBJECT_TYPE_MISMATCH),
    }
}

/// NtCreateTransaction: after the attributes a GUID for it, a transaction manager, options, how
/// isolated it is, when it is given up, and a description.
fn create_managed(cx: &mut Cx) -> Result<Status> {
    let (id, manager, timeout) = (cx.a(3), cx.a(4), cx.a(8));
    if manager != 0 {
        gap!("a transaction of a given transaction manager");
        return Err(NOT_SUPPORTED);
    }
    if timeout != 0 && unsafe { vm::read::<i64>(timeout) } != 0 {
        gap!("a transaction is not given up after a time");
    }
    let id = if id != 0 { unsafe { vm::read(id) } } else { super::sysinfo::random_guid() };
    let description = super::ustr(cx.a(9));
    note!("transaction {id:02x?} {description}");
    sync::create(cx, Object::Transaction(Arc::new(Transaction { managed: Some(Managed { id, description }), ..Default::default() })))
}

fn about(cx: &mut Cx) -> Result<Status> {
    let t = of_kind(cx, MANAGED)?;
    let m = t.managed.as_ref().ok_or(OBJECT_TYPE_MISMATCH)?;
    let outcome = t.state.lock().0;
    let b = match cx.d(1) {
        // TRANSACTION_BASIC_INFORMATION: the GUID, a state, which is normal, and the outcome.
        0 => {
            let mut b = Blob::default();
            b.0.extend(m.id);
            b.d(1).d(outcome as u32).0
        }
        // TRANSACTION_PROPERTIES_INFORMATION: isolation, a timeout, the outcome, the description.
        1 => {
            let n = 2 * m.description.encode_utf16().count() as u32;
            Blob::default().d(0).d(0).q(0).d(outcome as u32).d(n).wide(&m.description).0
        }
        c => {
            gap!("NtQueryInformationTransaction class {c}");
            return Err(INVALID_INFO_CLASS);
        }
    };
    if cx.a(4) != 0 {
        cx.put(4, b.len() as u32);
    }
    if (cx.d(3) as usize) < b.len() {
        return Err(BUFFER_TOO_SMALL);
    }
    unsafe { vm::store(cx.a(2), &b) };
    Ok(SUCCESS)
}

const MANAGED: &str = "TmTx";
const OF_REGISTRY: &str = "RegistryTransaction";

pub const TABLE: &[(&str, Handler)] = &[
    ("NtNotifyChangeKey", |cx| notify(cx, vec![], 1)),
    ("NtNotifyChangeMultipleKeys", |cx| {
        let others = match cx.d(1) {
            0 => vec![],
            1 => {
                let a = Attributes::read(cx.a(2));
                let base = if a.root == 0 { None } else { Some(key(a.root, super::rights::NONE)?) };
                vec![registry().open_key(base, &wk_registry::utf16(&a.name), false).map_err(|e| e.ntstatus())?]
            }
            _ => return Err(INVALID_PARAMETER),
        };
        notify(cx, others, 3)
    }),
    ("NtCreateRegistryTransaction", |cx| sync::create(cx, Object::Transaction(Arc::default()))),
    ("NtOpenRegistryTransaction", |cx| sync::open(cx, OF_REGISTRY)),
    ("NtCommitRegistryTransaction", |cx| of_kind(cx, OF_REGISTRY)?.commit()),
    ("NtRollbackRegistryTransaction", |cx| of_kind(cx, OF_REGISTRY)?.roll_back()),
    ("NtCreateTransaction", create_managed),
    ("NtOpenTransaction", |cx| {
        if cx.a(3) != 0 {
            gap!("a transaction is opened by its GUID");
            return Err(NOT_SUPPORTED);
        }
        sync::open(cx, MANAGED)
    }),
    ("NtCommitTransaction", |cx| of_kind(cx, MANAGED)?.commit()),
    ("NtRollbackTransaction", |cx| of_kind(cx, MANAGED)?.roll_back()),
    ("NtQueryInformationTransaction", about),
];

#[cfg(test)]
mod tests {
    use super::*;
    use wk_registry::utf16;

    fn with(names: &[&str]) -> (Registry, Vec<KeyId>) {
        let mut r = Registry::new();
        r.load_hive(&utf16(r"\REGISTRY\MACHINE\T"), None, None).unwrap();
        let make = |n: &&str| {
            let path = utf16(&format!(r"\REGISTRY\MACHINE\T\{n}"));
            r.create_key(None, &path, &CreateOptions::default()).unwrap().0
        };
        let keys = names.iter().map(make).collect();
        (r, keys)
    }

    #[test]
    fn a_watch_is_due_once_for_a_change() {
        let (mut r, k) = with(&["a", r"a\b"]);
        let seen = |r: &Registry, k| r.change_count(k, 4, true).unwrap();
        let mut w =
            Watch { id: ObjId(0), keys: vec![(k[0], seen(&r, k[0]))], filter: 4, tree: true, waiting: vec![] };
        assert_eq!(w.due(&r), None);
        r.set_value(k[1], &utf16("v"), 4, &[1, 0, 0, 0]).unwrap();
        assert_eq!(w.due(&r), Some(NOTIFY_ENUM_DIR));
        assert_eq!(w.due(&r), None);
        r.delete_key(k[1]).unwrap();
        assert_eq!(w.due(&r), None, "not asked for");
        r.delete_key(k[0]).unwrap();
        assert_eq!(w.due(&r), Some(NOTIFY_CLEANUP));
    }

    #[test]
    fn a_transaction_is_undone_backwards() {
        let (mut r, k) = with(&["a", r"a\b"]);
        let (v, n) = (utf16("v"), utf16("new"));
        r.set_value(k[0], &v, 1, b"old!").unwrap();
        r.set_value(k[1], &v, 4, b"four").unwrap();
        let mut all = vec![Undo::value(&r, k[0], &v)];
        r.set_value(k[0], &v, 1, b"1234").unwrap();
        all.push(Undo::value(&r, k[0], &n));
        r.set_value(k[0], &n, 1, b"5678").unwrap();
        all.push(Undo::deletion(&r, k[1]).unwrap());
        r.delete_key(k[1]).unwrap();
        let (c, _) = r.create_key(Some(k[0]), &utf16("c"), &CreateOptions::default()).unwrap();
        all.push(Undo::Created(c));
        undo(&mut r, all);
        assert_eq!(&*r.value(k[0], &v).unwrap().data, b"old!");
        assert!(r.value(k[0], &n).is_err() && r.open_key(Some(k[0]), &utf16("c"), false).is_err());
        let b = r.open_key(Some(k[0]), &utf16("b"), false).unwrap();
        assert_eq!(&*r.value(b, &v).unwrap().data, b"four");
    }
}

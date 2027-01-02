//! What drivers want done later or elsewhere: work items, deferred procedures, timers with
//! routines. Threads of the system process do it, which also carries drivers' own threads.
use super::{ex, exports, state};
use crate::{
    kernel::{self, Plan, Process},
    lock::{Bell, Mutex},
    nt::{deadline, token::Token},
    ob::{ObjId, Object, tables},
    status::*,
    vm,
};
use std::{
    cell::Cell,
    collections::{HashMap, VecDeque},
    sync::{Arc, OnceLock},
};

/// A function of a driver and its arguments.
pub type Item = (u64, [u64; 4]);

#[derive(Default)]
pub struct Work {
    queue: Mutex<VecDeque<Item>>,
    bell: Bell,
    /// What to do when a timer fires: the KDPC of kernel timers, or a routine to call.
    timers: Mutex<HashMap<ObjId, Fire>>,
    pub system: OnceLock<Arc<Process>>,
}
#[derive(Clone, Copy)]
pub enum Fire {
    Dpc(u64),
    /// Callback, timer, context.
    Call(u64, u64, u64),
}

pub fn push(i: Item) {
    let w = &state().work;
    w.queue.lock().push_back(i);
    w.bell.ring();
}

/// Queues what is to be done for a timer that has fired.
pub fn fired(id: ObjId) {
    let f = state().work.timers.lock().get(&id).copied();
    match f {
        Some(Fire::Dpc(d)) => push(dpc(d, 0, 0)),
        Some(Fire::Call(f, timer, context)) => push((f, [timer, context, 0, 0])),
        None => {}
    }
}
pub fn on_timer(id: ObjId, f: Option<Fire>) {
    let mut t = state().work.timers.lock();
    match f {
        Some(f) => drop(t.insert(id, f)),
        None => drop(t.remove(&id)),
    }
}
/// The call that a KDPC stands for.
fn dpc(d: u64, a: u64, b: u64) -> Item {
    let [f, context]: [u64; 2] = unsafe { vm::read(d + 0x18) };
    (f, [d, context, a, b])
}

const THREADS: usize = 4;

thread_local! {
    static WORKER: Cell<bool> = const { Cell::new(false) };
}
/// Called by a thread that has to end before its time: if it is a worker, there will be another.
pub fn replace() {
    if WORKER.get() {
        let r = crate::nt::thread::spawn_kernel(false, serve);
        say!("wkernel: a thread for the work of drivers ends; another one takes over: {}", r.is_ok());
    }
}

/// The threads that do the work.
fn serve() {
    WORKER.set(true);
    loop {
        let w = &state().work;
        let n = w.bell.count();
        let next = w.queue.lock().pop_front();
        match next {
            Some((f, a)) => {
                note!("work: {}({a:x?})", crate::boot::symbol(f));
                super::enter(f, a);
                super::tidy(true);
            }
            None => drop(w.bell.sleep(n, None)),
        }
        if kernel::thread().dying() {
            return;
        }
    }
}

/// Makes the system process.
pub fn start_system() -> Result<()> {
    let plan = Plan {
        host: Default::default(),
        path: "System".into(),
        exe: Arc::new(super::image::drivers()[0].pe.clone()),
        file: None,
        parent: None,
        inherit: false,
        bare: true,
        system: true,
        suspended: false,
        session: 0,
        protection: 0x72,
        token: Arc::new(Token::system()),
        policies: Default::default(),
        params: Box::new(|| Ok(0)),
    };
    // The reference stays: drivers may ask for it at any time.
    let (p, _) = kernel::spawn(plan)?;
    let _ = state().work.system.set(p);
    Ok(())
}
/// What the first thread of the system process does.
pub fn main() {
    for _ in 1..THREADS {
        let _ = crate::nt::thread::spawn_kernel(false, serve);
    }
    serve()
}

struct Later {
    object: ObjId,
}

fn set_ex(t: u64, due: i64, period: i64) -> u8 {
    let later: &Later = unsafe { &*vm::part::<Later>(t) };
    let when = deadline(&raw const due as u64)
        .map(|d| kernel::uptime() + d.saturating_duration_since(std::time::Instant::now()).as_nanos() as u64 / 100);
    let mut t = tables();
    let ran = t.timer_runs(later.object);
    t.set_timer(later.object, when, (period / 10_000) as u32);
    ran.into()
}

exports! { TABLE:
    KeInitializeDpc(d: u64, f: u64, context: u64) {
        unsafe {
            vm::fill(d, 0x40);
            vm::write(d, 0x13u8);
            vm::write(d + 0x18, [f, context]);
        }
    }
    KeInitializeThreadedDpc(d: u64, f: u64, context: u64) { KeInitializeDpc(d, f, context) }
    KeInsertQueueDpc(d: u64, a: u64, b: u64) -> u8 { push(dpc(d, a, b)); 1 }
    KeRemoveQueueDpc(d: u64) -> u8 {
        let mut q = state().work.queue.lock();
        let n = q.len();
        q.retain(|i| i.1[0] != d);
        (q.len() != n).into()
    }
    KeSetImportanceDpc(_d: u64, _i: u32) {}
    KeSetTargetProcessorDpc(_d: u64, _p: u8) {}
    KeSetTargetProcessorDpcEx(_d: u64, _p: u64) -> Status { SUCCESS }
    KeFlushQueuedDpcs() {}

    // WORK_QUEUE_ITEM: list, routine, argument.
    ExQueueWorkItem(i: u64, _queue: u32) {
        let [f, a]: [u64; 2] = unsafe { vm::read(i + 0x10) };
        push((f, [a, 0, 0, 0]));
    }
    ExTryQueueWorkItem(i: u64, _queue: u32) -> u8 { ExQueueWorkItem(i, 0); 1 }
    IoAllocateWorkItem(d: u64) -> u64 {
        let i = ex::zeroed(0x60);
        unsafe { vm::write(i, d) };
        i
    }
    IoInitializeWorkItem(d: u64, i: u64) {
        unsafe {
            std::ptr::write_bytes(i as *mut u8, 0, 0x60);
            vm::write(i, d);
        }
    }
    IoFreeWorkItem(p: u64) { ex::free(p) }
    IoQueueWorkItem(i: u64, f: u64, _queue: u32, context: u64) { push((f, [unsafe { vm::read(i) }, context, 0, 0])) }
    IoQueueWorkItemEx(i: u64, f: u64, _queue: u32, context: u64) { push((f, [unsafe { vm::read(i) }, context, i, 0])) }

    ExAllocateTimer(f: u64, context: u64, attributes: u32) -> u64 {
        // EX_TIMER_NOTIFICATION; others wake one waiter.
        let manual = attributes & 0x8000_0000 != 0;
        let object = tables().add(Object::Timer { manual, signaled: false, due: None, period: 0 }, None);
        let t = Box::into_raw(Box::new(Later { object })) as u64;
        // Drivers wait for it like for a timer in their own memory.
        super::ke::name(t, object);
        if f != 0 { on_timer(object, Some(Fire::Call(f, t, context))) }
        t
    }
    ExSetTimer(t: u64, due: i64, period: i64, _more: u64) -> u8 { set_ex(t, due, period) }
    ExCancelTimer(t: u64, _more: u64) -> u8 { set_ex(t, i64::MIN, 0) }
    ExDeleteTimer(t: u64, _cancel: u8, _wait: u8, _more: u64) -> u8 {
        set_ex(t, i64::MIN, 0);
        let later = unsafe { Box::from_raw(t as *mut Later) };
        on_timer(later.object, None);
        super::ke::forget(t, size_of::<Later>() as u64);
        1
    }
}

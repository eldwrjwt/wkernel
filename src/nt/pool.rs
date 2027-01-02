//! Completion ports, wait completion packets, timers and worker factories: the kernel half
//! of ntdll's thread pool.
use super::{
    Cx, Handler, put,
    rights::{self, NONE, state as right},
    sync::{create, deadline, open},
};
use crate::{
    kernel::{thread, uptime},
    ob::{self, Completion, Entry, Factory, FactoryState, ObjId, Object, Tables, tables},
    status::*,
    vm,
};
use std::{
    sync::{Arc, atomic::Ordering::Acquire},
    time::Instant,
};

fn port(h: u64) -> Result<Arc<Completion>> {
    match ob::get_for(h, right::MODIFY)? {
        Object::Completion(c) => Ok(c),
        _ => Err(OBJECT_TYPE_MISMATCH),
    }
}
/// The object of a handle, if it is a port.
fn port_id(t: &mut Tables, h: u64) -> Result<ObjId> {
    let id = t.find(h, right::MODIFY)?;
    if matches!(t.object(id), Object::Completion(_)) { Ok(id) } else { Err(OBJECT_TYPE_MISMATCH) }
}
fn factory(t: &mut Tables, h: u64) -> Result<Arc<Factory>> {
    let id = t.find(h, NONE)?;
    match t.object(id) {
        Object::Factory(f) => Ok(f.clone()),
        _ => Err(OBJECT_TYPE_MISMATCH),
    }
}
/// A factory with its port, which it keeps no longer than its own object lasts.
fn with_port(h: u64) -> Result<(Arc<Factory>, Arc<Completion>)> {
    let mut t = tables();
    let f = factory(&mut t, h)?;
    match t.object(f.port) {
        Object::Completion(c) => Ok((f, c.clone())),
        _ => Err(OBJECT_TYPE_MISMATCH),
    }
}

/// Starts a worker if the port has more entries than threads that will come for them.
pub fn staff(c: &Completion) {
    let (f, short) = {
        let s = c.state.lock();
        let Some(f) = s.factory.clone() else { return };
        (f, s.queue.len() > s.threads.len())
    };
    let mut s = f.state.lock();
    let want = (short && s.starting == 0) || s.total < s.min;
    if !want || s.shutdown || s.total >= s.max {
        return;
    }
    s.total += 1;
    s.starting += 1;
    drop(s);
    let (p, g) = (f.process.clone(), f.clone());
    p.later(move || {
        let made = super::thread::spawn(g.start, g.arg, g.stack, false, true);
        if let Err(e) = made {
            if e != PROCESS_IS_TERMINATING {
                gap!("cannot make a pool worker: {e:#x}");
            }
            let mut s = g.state.lock();
            s.total -= 1;
            // A worker that came back since then has been taken for this one.
            s.starting = s.starting.saturating_sub(1);
        }
    });
}

/// Takes up to `n` entries, waiting for the first.
fn remove(c: &Completion, n: usize, until: Option<Instant>, alertable: bool) -> Result<Vec<Entry>> {
    let t = thread();
    let mut waiting = false;
    loop {
        let count = t.bell.count();
        {
            let mut s = c.state.lock();
            if !s.queue.is_empty() {
                if waiting {
                    s.threads.retain(|x| x.tid != t.tid);
                }
                let k = n.min(s.queue.len());
                return Ok(s.queue.drain(..k).map(|e| e.0).collect());
            }
            if !waiting {
                s.threads.push(t.clone());
                waiting = true;
            }
        }
        let end = |s| {
            let mut g = c.state.lock();
            g.threads.retain(|x| x.tid != t.tid);
            Err(s)
        };
        if t.called.load(Acquire) != 0 && crate::km::open_to_calls() {
            crate::km::run_calls();
            continue;
        }
        if t.dying() {
            return end(THREAD_IS_TERMINATING);
        }
        if alertable && t.alerted_by_apc() {
            return end(USER_APC);
        }
        if !t.sleep(count, until) && c.state.lock().queue.is_empty() {
            return end(TIMEOUT);
        }
    }
}

fn store(at: u64, entries: &[Entry]) {
    for (i, e) in entries.iter().enumerate() {
        put(at + 32 * i as u64, *e);
    }
}

fn set_timer(h: u64, due: i64, period: u32) -> Result<bool> {
    let when = if due <= 0 {
        uptime() + due.unsigned_abs()
    } else {
        let now = crate::fs::nt_time(std::time::SystemTime::now());
        uptime() + (due as u64).saturating_sub(now)
    };
    let mut t = tables();
    let id = t.find(h, right::MODIFY)?;
    if t.object(id).kind() != "Timer" {
        return Err(OBJECT_TYPE_MISMATCH);
    }
    let was = t.set_timer(id, Some(when), period);
    if when <= uptime() {
        t.run_timers();
    }
    Ok(was)
}

fn cancel_timer(cx: &mut Cx) -> Result<Status> {
    let was = {
        let mut t = tables();
        let id = t.find(cx.a(0), right::MODIFY)?;
        let Object::Timer { signaled, .. } = *t.object(id) else { return Err(OBJECT_TYPE_MISMATCH) };
        t.set_timer(id, None, 0);
        // Cancelling leaves the state as it was.
        if let Object::Timer { signaled: s, .. } = t.object(id) {
            *s = signaled;
        }
        signaled
    };
    if cx.name == "NtCancelTimer" {
        cx.put(1, u8::from(was));
    }
    Ok(SUCCESS)
}

pub const TABLE: &[(&str, Handler)] = &[
    ("NtCreateIoCompletion", |cx| create(cx, Object::Completion(Arc::default()))),
    ("NtOpenIoCompletion", |cx| open(cx, "IoCompletion")),
    ("NtSetIoCompletion", |cx| {
        let mut t = tables();
        let id = port_id(&mut t, cx.a(0))?;
        t.post(id, [cx.a(1), cx.a(2), cx.a(3) & 0xFFFF_FFFF, cx.a(4)]);
        Ok(SUCCESS)
    }),
    ("NtSetIoCompletionEx", |cx| {
        let mut t = tables();
        let id = port_id(&mut t, cx.a(0))?;
        t.post(id, [cx.a(2), cx.a(3), cx.a(4) & 0xFFFF_FFFF, cx.a(5)]);
        Ok(SUCCESS)
    }),
    ("NtRemoveIoCompletion", |cx| {
        let c = port(cx.a(0))?;
        let e = match remove(&c, 1, deadline(cx.a(4)), false) {
            Err(TIMEOUT) => return Ok(TIMEOUT),
            e => e?[0],
        };
        cx.put(1, e[0]);
        cx.put(2, e[1]);
        cx.put(3, [e[2], e[3]]);
        Ok(SUCCESS)
    }),
    ("NtRemoveIoCompletionEx", |cx| {
        let c = port(cx.a(0))?;
        match remove(&c, cx.d(2).max(1) as usize, deadline(cx.a(4)), cx.d(5) & 0xFF != 0) {
            Ok(e) => {
                store(cx.a(1), &e);
                cx.put(3, e.len() as u32);
                Ok(SUCCESS)
            }
            Err(s @ (TIMEOUT | USER_APC)) => {
                cx.put(3, 0u32);
                Ok(s)
            }
            Err(e) => Err(e),
        }
    }),
    // Room set aside for an APC or an entry of a port, which then cannot fail; here it never does.
    ("NtAllocateReserveObject", |cx| {
        let kind = match cx.d(2) {
            0 => "UserApcReserve",
            1 => "IoCompletionReserve",
            _ => return Err(INVALID_PARAMETER),
        };
        let flags = super::Attributes::read(cx.a(1)).handle();
        cx.put(0, ob::create_as(Object::Opaque(kind), None, 0xF_0003, flags)?.0);
        Ok(SUCCESS)
    }),
    ("NtCreateWaitCompletionPacket", |cx| create(cx, Object::Packet(ob::Packet::default()))),
    ("NtAssociateWaitCompletionPacket", |cx| {
        let e = [cx.a(3), cx.a(4), cx.a(5) & 0xFFFF_FFFF, cx.a(6)];
        let now = {
            let mut t = tables();
            let (packet, target, port) = (t.find(cx.a(0), right::QUERY)?, super::security::object_of(&mut t, cx.a(2), rights::SYNCHRONIZE)?, port_id(&mut t, cx.a(1))?);
            t.arm(packet, port, target, e)?
        };
        cx.put(7, u8::from(now));
        Ok(SUCCESS)
    }),
    ("NtCancelWaitCompletionPacket", |cx| {
        let mut t = tables();
        let id = t.find(cx.a(0), right::QUERY)?;
        t.cancel(id, cx.d(1) & 0xFF != 0)
    }),
    ("NtCreateTimer", |cx| {
        let manual = cx.d(3) == 0;
        create(cx, Object::Timer { manual, signaled: false, due: None, period: 0 })
    }),
    ("NtOpenTimer", |cx| open(cx, "Timer")),
    ("NtCreateTimer2", |cx| {
        // handle, two reserved, attributes (bit 0: notification timer), access
        let manual = cx.d(3) & 1 != 0;
        let o = Object::Timer { manual, signaled: false, due: None, period: 0 };
        cx.put(0, ob::create(o, None, cx.d(4)).0);
        Ok(SUCCESS)
    }),
    ("NtSetTimer", |cx| {
        if cx.a(2) != 0 {
            gap!("NtSetTimer with an APC");
        }
        let was = set_timer(cx.a(0), cx.at(1)?, cx.d(5))?;
        cx.put(6, u8::from(was));
        Ok(SUCCESS)
    }),
    ("NtSetTimer2", |cx| {
        let period: i64 = if cx.a(2) == 0 { 0 } else { cx.at(2)? };
        set_timer(cx.a(0), cx.at(1)?, (period / 10_000) as u32)?;
        Ok(SUCCESS)
    }),
    // Timers that fire even while the machine idles deeply, which the host's always do.
    ("NtCreateIRTimer", |cx| {
        let o = Object::Timer { manual: false, signaled: false, due: None, period: 0 };
        cx.put(0, ob::create(o, None, cx.d(2)).0);
        Ok(SUCCESS)
    }),
    ("NtSetIRTimer", |cx| match cx.a(1) {
        0 => cancel_timer(cx),
        _ => set_timer(cx.a(0), cx.at(1)?, 0).map(|_| SUCCESS),
    }),
    ("NtSetTimerEx", |cx| {
        if cx.d(1) != 0 {
            return Err(INVALID_INFO_CLASS);
        }
        // TimerSetCoalescableTimer
        let p = cx.a(2);
        let (due, period, prev): (i64, u32, u64) =
            unsafe { (vm::read(p), vm::read(p + 32), vm::read(p + 40)) };
        let was = set_timer(cx.a(0), due, period)?;
        put(prev, u8::from(was));
        Ok(SUCCESS)
    }),
    ("NtCancelTimer", cancel_timer),
    ("NtCancelTimer2", cancel_timer),
    ("NtCreateWorkerFactory", |cx| {
        const IN_PROCESS: u32 = rights::process::CREATE_THREAD | rights::process::VM_OPERATION | rights::process::VM_WRITE;
        let process = super::process::target(cx.a(4), IN_PROCESS)?;
        // The factory keeps the port.
        let (id, c) = {
            let mut t = tables();
            let id = t.find(cx.a(3), right::MODIFY)?;
            let Object::Completion(c) = t.object(id).clone() else { return Err(OBJECT_TYPE_MISMATCH) };
            t.hold(id);
            (id, c)
        };
        let f = Arc::new(Factory {
            port: id,
            process,
            start: cx.a(5),
            arg: cx.a(6),
            stack: (cx.a(8), cx.a(9)),
            state: crate::lock::Mutex::new(FactoryState {
                max: if cx.d(7) == 0 { 512 } else { cx.d(7) },
                ..Default::default()
            }),
        });
        c.state.lock().factory = Some(f.clone());
        create(cx, Object::Factory(f))
    }),
    ("NtSetInformationWorkerFactory", |cx| {
        let (f, c) = with_port(cx.a(0))?;
        let v: u32 = cx.at(2)?;
        match cx.d(1) {
            4 => f.state.lock().min = v,
            5 => f.state.lock().max = v,
            c => note!("worker factory class {c}"),
        }
        staff(&c);
        Ok(SUCCESS)
    }),
    ("NtReleaseWorkerFactoryWorker", |cx| {
        // One empty entry sends a worker to look at the pool's own queues.
        let mut t = tables();
        let f = factory(&mut t, cx.a(0))?;
        if !std::mem::replace(&mut f.state.lock().released, true) {
            t.post(f.port, RELEASE);
        }
        Ok(SUCCESS)
    }),
    ("NtWorkerFactoryWorkerReady", |_| Ok(SUCCESS)),
    ("NtWaitForWorkViaWorkerFactory", |cx| {
        let (f, c) = with_port(cx.a(0))?;
        // The last callback may have left a message to be sent: {message, port, flags, valid}.
        let later = cx.a(4);
        if later != 0 {
            let (m, port, flags, valid): (u64, u64, u32, u32) = unsafe {
                (vm::read(later), vm::read(later + 8), vm::read(later + 0x10), vm::read(later + 0x14))
            };
            if valid & 1 != 0
                && let Err(e) = super::alpc::send_deferred(port, flags, m)
            {
                note!("deferred send: {e:?}");
            }
        }
        {
            let mut s = f.state.lock();
            s.starting = s.starting.saturating_sub(1);
            if s.shutdown {
                return Err(ABANDONED_WAIT_0);
            }
        }
        let e = remove(&c, cx.d(2).max(1) as usize, None, false)?;
        if e.contains(&RELEASE) {
            f.state.lock().released = false;
        }
        staff(&c);
        store(cx.a(1), &e);
        cx.put(3, e.len() as u32);
        Ok(SUCCESS)
    }),
    ("NtShutdownWorkerFactory", |cx| {
        let f = factory(&mut tables(), cx.a(0))?;
        f.state.lock().shutdown = true;
        cx.put(1, 0u32);
        Ok(SUCCESS)
    }),
];

const RELEASE: Entry = [0; 4];


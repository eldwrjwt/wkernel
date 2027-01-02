use super::{
    Attributes, Blob, Cx, Handler, put, reply,
    rights::{NONE, state as right},
};
use crate::{
    kernel::{thread, tid},
    ob::{self, Object, tables},
    status::*,
    vm,
};
use std::{
    sync::atomic::Ordering::*,
    time::{Duration, Instant},
};

/// The end of a wait whose LARGE_INTEGER timeout is at `p`; no pointer waits for ever.
pub fn deadline(p: u64) -> Option<Instant> {
    if p == 0 {
        return None;
    }
    let t: i64 = unsafe { vm::read(p) };
    if t == i64::MIN {
        return None;
    }
    let left = if t < 0 {
        t.unsigned_abs()
    } else {
        (t as u64).saturating_sub(crate::fs::nt_time(std::time::SystemTime::now()))
    };
    Instant::now().checked_add(Duration::from_nanos(left.saturating_mul(100)))
}

/// Creates a named or unnamed object the way all NtCreateXxx calls do.
pub fn create(cx: &Cx, object: Object) -> Result<Status> {
    let a = Attributes::read(cx.a(2));
    let name = a.full()?;
    if let Some(n) = &name {
        note!("name {n}");
    }
    let new = if a.flags & Attributes::OPENIF == 0 { ob::NEW } else { 0 };
    let (h, existed) = ob::create_with(object, name, cx.d(1), a.handle() | a.flags & 0x10 | new, a.descriptor())?;
    cx.put(0, h);
    Ok(if existed { OBJECT_NAME_EXISTS } else { SUCCESS })
}

pub fn open(cx: &mut Cx, kind: &str) -> Result<Status> {
    let a = Attributes::read(cx.a(2));
    let name = a.full()?.ok_or(OBJECT_NAME_INVALID)?;
    note!("name {name}");
    cx.put(0, ob::open_from(a.base(&name), &name, cx.d(1), a.handle(), Some(kind))?);
    Ok(SUCCESS)
}

fn event(cx: &mut Cx, to: bool) -> Result<Status> {
    let old = ob::update(cx.a(0), right::MODIFY, |o| match o {
        Object::Event { signaled, .. } => Ok(std::mem::replace(signaled, to)),
        _ => Err(OBJECT_TYPE_MISMATCH),
    })??;
    if cx.name != "NtClearEvent" && cx.name != "NtSetEventEx" {
        cx.put(1, u32::from(old));
    }
    Ok(SUCCESS)
}

fn alert(cx: &mut Cx) -> Result<Status> {
    let t = tables().threads.get(&cx.d(0)).cloned().ok_or(NO_SUCH_PROCESS)?;
    if t.alerted.swap(1, AcqRel) == 0 {
        t.bell.ring();
    }
    Ok(SUCCESS)
}

/// Runs a wait and starts the user APC that ended it, if one did.
fn waited(cx: &mut Cx, wait: impl FnOnce(bool) -> Result<Status>, alertable: u32) -> Result<Status> {
    let status = wait(alertable & 0xFF != 0)?;
    if status == USER_APC {
        cx.frame.set_ret(status.into());
        cx.replaced = super::thread::deliver_apc(cx.frame);
    }
    Ok(status)
}

fn wait_for(cx: &mut Cx, handle: impl Fn(u64, u64) -> u64) -> Result<Status> {
    let n = u64::from(cx.d(0));
    if n == 0 || n > 64 {
        return Err(INVALID_PARAMETER);
    }
    let hs: Vec<u64> = (0..n).map(|i| handle(cx.a(1), i)).collect();
    let (all, until, a) = (cx.d(2) == 0, deadline(cx.a(4)), cx.d(3));
    waited(cx, |alertable| ob::wait(&hs, all, until, alertable), a)
}

pub const TABLE: &[(&str, Handler)] = &[
    ("NtCreateEvent", |cx| {
        create(cx, Object::Event { manual: cx.d(3) == 0, signaled: cx.d(4) & 0xFF != 0 })
    }),
    ("NtQueryEvent", |cx| {
        let v = ob::update(cx.a(0), right::QUERY, |o| match o {
            Object::Event { manual, signaled } => Ok([u32::from(!*manual), u32::from(*signaled)]),
            _ => Err(OBJECT_TYPE_MISMATCH),
        })??;
        if cx.d(3) != 8 {
            return Err(INFO_LENGTH_MISMATCH);
        }
        cx.put(2, v);
        cx.put(4, 8u32);
        Ok(SUCCESS)
    }),
    ("NtOpenEvent", |cx| open(cx, "Event")),
    ("NtSetEvent", |cx| event(cx, true)),
    // Its second argument says what to do with a lock, for the scheduler; it is no place for the old state.
    ("NtSetEventEx", |cx| event(cx, true)),
    ("NtPulseEvent", |cx| {
        let mut t = tables();
        let id = t.find(cx.a(0), right::MODIFY)?;
        let was = t.pulse(id)?;
        drop(t);
        cx.put(1, u32::from(was));
        Ok(SUCCESS)
    }),
    ("NtResetEvent", |cx| event(cx, false)),
    ("NtClearEvent", |cx| event(cx, false)),
    ("NtCreateMutant", |cx| {
        let own = cx.d(3) & 0xFF != 0;
        create(cx, Object::Mutant { owner: if own { tid() } else { 0 }, count: own.into(), abandoned: false })
    }),
    ("NtOpenMutant", |cx| open(cx, "Mutant")),
    ("NtQueryMutant", |cx| {
        let (class, buf, len, ret) = (cx.d(1), cx.a(2), cx.d(3), cx.a(4));
        let (own, count, abandoned) = ob::update(cx.a(0), right::QUERY, |o| match o {
            Object::Mutant { owner, count, abandoned } => Ok((*owner, *count, *abandoned)),
            _ => Err(OBJECT_TYPE_MISMATCH),
        })??;
        let b = Blob::default();
        let b = match class {
            // How many more may take it: 1 if nobody has it, and one less each time its owner does.
            0 => b.d(1u32.wrapping_sub(count)).b((count > 0 && own == tid()).into()).b(abandoned.into()).w(0),
            // Its owner.
            1 if count > 0 => {
                let pid = tables().threads.get(&own).map_or(0, |t| t.pid);
                b.q(pid.into()).q(own.into())
            }
            1 => b.q(0).q(0),
            _ => return Err(INVALID_INFO_CLASS),
        };
        reply(buf, len, ret, &b.0)
    }),
    ("NtReleaseMutant", |cx| {
        let old = ob::update(cx.a(0), NONE, |o| match o {
            Object::Mutant { owner, count, .. } if *count > 0 && *owner == tid() => {
                *count -= 1;
                Ok(*count)
            }
            Object::Mutant { .. } => Err(MUTANT_NOT_OWNED),
            _ => Err(OBJECT_TYPE_MISMATCH),
        })??;
        cx.put(1, -(old as i32));
        Ok(SUCCESS)
    }),
    ("NtCreateSemaphore", |cx| {
        create(cx, Object::Semaphore { count: cx.d(3) as i32, max: cx.d(4) as i32 })
    }),
    ("NtOpenSemaphore", |cx| open(cx, "Semaphore")),
    ("NtQuerySemaphore", |cx| {
        let v = ob::update(cx.a(0), right::QUERY, |o| match o {
            Object::Semaphore { count, max } => Ok([*count, *max]),
            _ => Err(OBJECT_TYPE_MISMATCH),
        })??;
        if cx.d(1) != 0 {
            return Err(INVALID_INFO_CLASS);
        }
        let b = Blob::default().d(v[0] as u32).d(v[1] as u32);
        reply(cx.a(2), cx.d(3), cx.a(4), &b.0)
    }),
    ("NtReleaseSemaphore", |cx| {
        let n = cx.d(1) as i32;
        let old = ob::update(cx.a(0), right::MODIFY, |o| match o {
            Object::Semaphore { count, max } if n > 0 && n <= *max - *count => {
                *count += n;
                Ok(*count - n)
            }
            Object::Semaphore { .. } => Err(SEMAPHORE_LIMIT_EXCEEDED),
            _ => Err(OBJECT_TYPE_MISMATCH),
        })??;
        cx.put(2, old);
        Ok(SUCCESS)
    }),
    ("NtWaitForSingleObject", |cx| {
        let h = cx.a(0);
        // The current process and thread do not end while they wait.
        let one = [h];
        let hs = if h as i64 >= -2 && (h as i64) < 0 { &one[..0] } else { &one[..] };
        let (until, a) = (deadline(cx.a(2)), cx.d(1));
        waited(cx, |alertable| ob::wait(hs, false, until, alertable), a)
    }),
    ("NtSignalAndWaitForSingleObject", |cx| {
        let need = if matches!(ob::get(cx.a(0))?, Object::Mutant { .. }) { NONE } else { right::MODIFY };
        let done = ob::update(cx.a(0), need, |o| match o {
            Object::Event { signaled, .. } => {
                *signaled = true;
                Ok(())
            }
            Object::Semaphore { count, .. } => {
                *count += 1;
                Ok(())
            }
            Object::Mutant { count, .. } => {
                *count = count.saturating_sub(1);
                Ok(())
            }
            _ => Err(OBJECT_TYPE_MISMATCH),
        })?;
        done?;
        let (h, until, a) = (cx.a(1), deadline(cx.a(3)), cx.d(2));
        waited(cx, |alertable| ob::wait(&[h], false, until, alertable), a)
    }),
    ("NtWaitForMultipleObjects", |cx| wait_for(cx, |at, i| unsafe { vm::read(at + 8 * i) })),
    // From 32-bit programs.
    ("NtWaitForMultipleObjects32", |cx| wait_for(cx, |at, i| unsafe { vm::read::<i32>(at + 4 * i) } as u64)),
    ("NtDelayExecution", |cx| {
        let until = deadline(cx.a(1));
        if until.is_some_and(|u| u <= Instant::now()) {
            std::thread::yield_now();
        }
        let wait = |alertable| match ob::wait(&[], false, until, alertable) {
            Ok(TIMEOUT) => Ok(SUCCESS),
            r => r,
        };
        let a = cx.d(0);
        waited(cx, wait, a)
    }),
    ("NtAlertThreadByThreadId", alert),
    ("NtAlertThreadByThreadIdEx", alert),
    ("NtWaitForAlertByThreadId", |cx| {
        let (t, until) = (thread(), deadline(cx.a(1)));
        loop {
            let count = t.bell.count();
            if t.alerted.swap(0, AcqRel) != 0 {
                // STATUS_ALERTED
                return Ok(0x101);
            }
            if t.dying() {
                return Err(THREAD_IS_TERMINATING);
            }
            if !t.sleep(count, until) {
                return Ok(if t.alerted.swap(0, AcqRel) != 0 { 0x101 } else { TIMEOUT });
            }
        }
    }),
    ("NtQueryPerformanceCounter", |cx| {
        put(cx.a(0), crate::kernel::uptime());
        put(cx.a(1), 10_000_000u64);
        Ok(SUCCESS)
    }),
    ("NtQuerySystemTime", |cx| {
        cx.put(0, crate::boot::time_of_day());
        Ok(SUCCESS)
    }),
];

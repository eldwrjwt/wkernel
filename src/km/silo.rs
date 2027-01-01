//! What drivers keep for each silo, a container with system services of its own. Here is none
//! but the host, which drivers name with a null and which never ends.
use super::{Out as _, enter, ex, exports, state};
use crate::{status::*, vm};
use std::sync::atomic::{AtomicU64, Ordering::*};

/// The context of the host in each slot that a monitor has got; null before there is one.
pub type Slots = crate::lock::Mutex<Vec<u64>>;

/// SILO_MONITOR_REGISTRATION
mod registration {
    pub const HOST: u64 = 1;
    pub const CREATE: u64 = 0x10;
}
/// What we give for a monitor.
mod monitor {
    pub const SLOT: u64 = 0;
    pub const CREATE: u64 = 8;
    pub const LENGTH: u64 = 0x10;
}
/// In front of a context: what to call at its end, and how many use it.
const HEADER: u64 = 0x10;

fn users<'a>(context: u64) -> &'a AtomicU64 {
    unsafe { &*vm::part::<AtomicU64>(context - 8) }
}

exports! { TABLE:
    PsRegisterSiloMonitor(registration: u64, out: *mut u64) -> Status {
        let create: u64 = if unsafe { vm::read::<u8>(registration + registration::HOST) } != 0 {
            unsafe { vm::read(registration + registration::CREATE) }
        } else {
            0
        };
        let m = ex::zeroed(monitor::LENGTH);
        let mut slots = state().silo.lock();
        unsafe {
            vm::write(m + monitor::SLOT, slots.len() as u64);
            vm::write(m + monitor::CREATE, create);
            out.put(m);
        }
        slots.push(0);
        SUCCESS
    }
    // Tells of the silos that there are.
    PsStartSiloMonitor(m: u64) -> Status {
        match unsafe { vm::read(m + monitor::CREATE) } {
            0 => SUCCESS,
            f => enter(f, [0; 4]) as Status,
        }
    }
    PsUnregisterSiloMonitor(m: u64) {
        let slot: u64 = unsafe { vm::read(m + monitor::SLOT) };
        let context = std::mem::take(&mut state().silo.lock()[slot as usize]);
        if context != 0 { PsDereferenceSiloContext(context) }
        ex::free(m);
    }
    PsGetSiloMonitorContextSlot(m: u64) -> u32 { unsafe { vm::read(m + monitor::SLOT) } }

    PsCreateSiloContext(_silo: u64, size: u32, _pool: u32, end: u64, out: *mut u64) -> Status {
        let p = ex::zeroed(HEADER + u64::from(size));
        unsafe { vm::write(p, [end, 1]); out.put(p + HEADER) };
        SUCCESS
    }
    PsReferenceSiloContext(context: u64) { users(context).fetch_add(1, AcqRel); }
    PsDereferenceSiloContext(context: u64) {
        if users(context).fetch_sub(1, AcqRel) != 1 { return }
        let end: u64 = unsafe { vm::read(context - HEADER) };
        if end != 0 { enter(end, [context, 0, 0, 0]); }
        ex::free(context - HEADER);
    }
    PsInsertSiloContext(_silo: u64, slot: u32, context: u64) -> Status {
        match state().silo.lock().get_mut(slot as usize) {
            None => INVALID_PARAMETER,
            Some(s) if *s != 0 => OBJECT_NAME_COLLISION,
            Some(s) => { *s = context; PsReferenceSiloContext(context); SUCCESS }
        }
    }
    PsInsertPermanentSiloContext(silo: u64, slot: u32, context: u64) -> Status { PsInsertSiloContext(silo, slot, context) }
    PsGetSiloContext(silo: u64, slot: u32, out: *mut u64) -> Status {
        let r = PsGetPermanentSiloContext(silo, slot, out);
        if r == SUCCESS { PsReferenceSiloContext(unsafe { out.read() }) }
        r
    }
    // Without a further user: it is there as long as the silo.
    PsGetPermanentSiloContext(_silo: u64, slot: u32, out: *mut u64) -> Status {
        let found = state().silo.lock().get(slot as usize).copied().filter(|c| *c != 0);
        unsafe { out.put(found.unwrap_or(0)) };
        if found.is_some() { SUCCESS } else { NOT_FOUND }
    }
}

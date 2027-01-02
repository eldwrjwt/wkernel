//! Callback objects: functions of drivers that others have called by way of an object.
use super::{Out as _, ex, exports};
use crate::{
    lock::Mutex,
    nt::Attributes,
    ob::{Object, tables},
    status::*,
};

/// Registered functions: the object, the function and its context. Nothing is in an object, its
/// address is enough.
pub type All = Mutex<Vec<(u64, u64, u64, u64)>>;

/// Those that the kernel makes for drivers to open. None is ever called: processors, clock and
/// power are the host's.
pub const OURS: [&str; 3] = [r"\Callback\SetSystemTime", r"\Callback\PowerState", r"\Callback\ProcessorAdd"];
pub const KIND: &str = "Callback";

exports! { TABLE:
    ExCreateCallback(out: *mut u64, oa: u64, create: u8) -> Status {
        let name = match Attributes::read(oa).full() { Ok(n) => n, Err(e) => return e };
        let mut t = tables();
        // One that exists gets a reference, a new one has its first: both are the caller's.
        let id = match name.as_deref().and_then(|n| t.lookup(n)) {
            Some(id) if t.object(id).kind() != KIND => return OBJECT_TYPE_MISMATCH,
            Some(id) => { t.hold(id); id }
            None if create == 0 => return OBJECT_NAME_NOT_FOUND,
            None => match &name {
                Some(n) => t.found(Object::Opaque(KIND), n),
                None => t.add(Object::Opaque(KIND), None),
            },
        };
        let p = t.body(id);
        drop(t);
        unsafe { out.put(p) };
        SUCCESS
    }
    ExRegisterCallback(object: u64, f: u64, context: u64) -> u64 {
        // The handle is some memory of its own, too.
        let h = ex::zeroed(0x10);
        super::state().callbacks.lock().push((h, object, f, context));
        h
    }
    ExUnregisterCallback(h: u64) {
        super::state().callbacks.lock().retain(|c| c.0 != h);
        ex::free(h);
    }
    ExNotifyCallback(object: u64, a: u64, b: u64) { notify(object, a, b) }
}

/// Calls what is registered. No locks may be held.
pub fn notify(object: u64, a: u64, b: u64) {
    let all: Vec<_> = super::state().callbacks.lock().iter().filter(|c| c.1 == object).copied().collect();
    for (_, _, f, context) in all {
        super::enter(f, [context, a, b, 0]);
    }
}

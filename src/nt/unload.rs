//! How hives are unloaded while keys of them are open: not at all, by force, or once the last of
//! them is closed.
use super::{Attributes, Cx, apphive, registry, rights, token};
use crate::{
    kernel::kernel,
    ob::{ObjId, Object, tables},
    status::*,
};
use std::sync::atomic::Ordering::*;
use wk_registry::{KeyId, Registry};

/// A hive that is to go with the last open key of it.
pub struct Leaving {
    root: KeyId,
    /// What to signal then. It has a reference.
    event: Option<ObjId>,
}

#[derive(Clone, Copy, PartialEq)]
pub enum How {
    /// Only if no key is open.
    Unused,
    Forced,
    Later,
}

/// Loading and unloading take it.
const SE_RESTORE: u32 = 18;
pub fn demand() -> Result<()> {
    token::demand(SE_RESTORE)
}

/// Whether anybody has a key of the hive open, be it one that was deleted.
fn in_use(r: &Registry, root: KeyId) -> bool {
    tables().any_open(|o| match o {
        Object::Key(k) | Object::TransactedKey(k, _) | Object::AppKey(k, _) => r.same_hive(root, KeyId(*k)),
        _ => false,
    })
}

/// NtUnloadKey(key), NtUnloadKey2(key, flags), NtUnloadKeyEx(key, event)
pub fn unload(cx: &mut Cx, how: How) -> Result<Status> {
    demand()?;
    let a = Attributes::read(cx.a(0));
    let event = match cx.a(1) {
        h if how == How::Later && h != 0 => {
            let mut t = tables();
            let e = t.find(h, rights::state::MODIFY)?;
            let Object::Event { signaled, .. } = t.object(e) else { return Err(OBJECT_TYPE_MISMATCH) };
            *signaled = false;
            t.hold(e);
            Some(e)
        }
        _ => None,
    };
    let mut kept = event;
    let end = begin(&a, how, &mut kept);
    if let Some(e) = kept {
        tables().unref(e);
    }
    if end == Ok(PENDING) {
        // The last key may have been closed meanwhile.
        kernel().hive_left.store(true, Release);
        apphive::settle();
    }
    end
}

/// Takes the event if the hive goes later.
fn begin(a: &Attributes, how: How, event: &mut Option<ObjId>) -> Result<Status> {
    let (base, name) = registry::target_of(a)?;
    let mut r = registry::registry();
    let k = r.open_key(base, &name, false).map_err(|e| match e {
        wk_registry::Error::NotFound => INVALID_PARAMETER,
        e => registry::status(e),
    })?;
    if apphive::unload(&mut r, k, how == How::Forced)? {
        return Ok(SUCCESS);
    }
    let mut leaving = kernel().hives_leaving.lock();
    if leaving.iter().any(|l| r.same_hive(l.root, k)) {
        return Err(TOO_LATE);
    }
    if registry::is_systems(&r, k) {
        return Err(ACCESS_DENIED);
    }
    if r.hive_root(k) != Ok(k) {
        return Err(INVALID_PARAMETER);
    }
    if how != How::Forced && in_use(&r, k) {
        if how == How::Unused {
            return Err(CANNOT_DELETE);
        }
        leaving.push(Leaving { root: k, event: event.take() });
        kernel().hives_wait.store(true, Release);
        return Ok(PENDING);
    }
    registry::unmount(&mut r, k).map(|()| SUCCESS)
}

/// The last handle of a key is closed: a hive may be able to go.
pub fn closed() {
    if kernel().hives_wait.load(Acquire) {
        kernel().hive_left.store(true, Release);
    }
}

/// Unloads the hives that waited for their last key. The caller holds no locks.
pub fn settle() {
    if !kernel().hives_wait.load(Acquire) {
        return;
    }
    let mut r = registry::registry();
    let mut all = kernel().hives_leaving.lock();
    let gone: Vec<Leaving> = all.extract_if(.., |l| !in_use(&r, l.root)).collect();
    kernel().hives_wait.store(!all.is_empty(), Release);
    drop(all);
    for l in &gone {
        if let Err(e) = registry::unmount(&mut r, l.root) {
            gap!("a hive that nobody uses stays: {e:#x}");
        }
    }
    drop(r);
    let mut t = tables();
    for e in gone.into_iter().filter_map(|l| l.event) {
        if let Object::Event { signaled, .. } = t.object(e) {
            *signaled = true;
        }
        t.changed(e);
        t.unref(e);
    }
}

/// A hive that is loaded again stays.
pub fn stay(r: &Registry, root: KeyId) {
    let mut all = kernel().hives_leaving.lock();
    let left: Vec<Leaving> = all.extract_if(.., |l| r.same_hive(l.root, root)).collect();
    kernel().hives_wait.store(!all.is_empty(), Release);
    drop(all);
    left.into_iter().filter_map(|l| l.event).for_each(|e| tables().unref(e));
}

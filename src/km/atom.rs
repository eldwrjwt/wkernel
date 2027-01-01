//! Atom tables of drivers.
use super::{Out as _, exports};
use crate::{
    nt::atom::{Table, name},
    status::*,
    vm,
};
use std::sync::atomic::{AtomicU32, Ordering::*};

struct Shared {
    table: Table,
    refs: AtomicU32,
}

fn at<'a>(p: u64) -> Option<&'a Shared> {
    unsafe { (p as *const Shared).as_ref() }
}
/// The table a driver knows by a pointer.
pub fn table<'a>(p: u64) -> Option<&'a Table> {
    at(p).map(|s| &s.table)
}

fn give(p: u64, f: impl FnOnce(&Table) -> Result<u16>, atom: *mut u16) -> Status {
    let Some(t) = table(p) else { return INVALID_PARAMETER };
    match f(t) {
        Ok(a) => {
            if !atom.is_null() {
                unsafe { atom.put(a) }
            }
            SUCCESS
        }
        Err(e) => e,
    }
}
fn change(p: u64, f: impl FnOnce(&Table) -> Result<Status>) -> Status {
    table(p).ok_or(INVALID_PARAMETER).and_then(f).unwrap_or_else(|e| e)
}

exports! { TABLE:
    RtlCreateAtomTable(_buckets: u32, out: *mut u64) -> Status {
        unsafe {
            if out.read() == 0 {
                let t = Box::new(Shared { table: Table::default(), refs: AtomicU32::new(1) });
                out.put(Box::into_raw(t) as u64);
            }
        }
        SUCCESS
    }
    RtlCreateAtomTableEx(buckets: u32, _flags: u32, out: *mut u64) -> Status { RtlCreateAtomTable(buckets, out) }
    RtlReferenceAtomTable(p: u64) { if let Some(t) = at(p) { t.refs.fetch_add(1, AcqRel); } }
    RtlDereferenceAtomTable(p: u64) -> Status {
        if at(p).is_some_and(|t| t.refs.fetch_sub(1, AcqRel) == 1) {
            drop(unsafe { Box::from_raw(p as *mut Shared) });
        }
        SUCCESS
    }
    RtlDestroyAtomTable(p: u64) -> Status { RtlDereferenceAtomTable(p) }
    RtlAddAtomToAtomTable(p: u64, text: u64, atom: *mut u16) -> Status { give(p, |t| t.add(name(text, None)?), atom) }
    RtlAddAtomToAtomTableEx(p: u64, text: u64, atom: *mut u16, _flags: u32) -> Status { give(p, |t| t.add(name(text, None)?), atom) }
    RtlLookupAtomInAtomTable(p: u64, text: u64, atom: *mut u16) -> Status { give(p, |t| t.find(name(text, None)?), atom) }
    RtlDeleteAtomFromAtomTable(p: u64, atom: u16) -> Status { change(p, |t| t.delete(atom)) }
    RtlPinAtomInAtomTable(p: u64, atom: u16) -> Status { change(p, |t| t.pin(atom)) }
    RtlQueryAtomInAtomTable(p: u64, atom: u16, refs: *mut u32, flags: *mut u32, text: u64, len: *mut u32) -> Status {
        let r = table(p).ok_or(INVALID_PARAMETER).and_then(|t| t.query(atom));
        let (name, n, pinned) = match r { Ok(r) => r, Err(e) => return e };
        unsafe {
            if !refs.is_null() { refs.put(n) }
            if !flags.is_null() { flags.put(pinned.into()) }
            if text != 0 {
                let have = (len.read() / 2) as usize;
                if have == 0 {
                    len.put(2 * name.len() as u32);
                    return BUFFER_TOO_SMALL;
                }
                let n = name.len().min(have - 1);
                vm::store(text, &name[..n]);
                vm::write(text + 2 * n as u64, 0u16);
                len.put(2 * n as u32);
            }
        }
        SUCCESS
    }
}

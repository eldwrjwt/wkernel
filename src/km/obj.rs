//! Objects by pointer. The memory a pointer leads to is made when a driver first asks for
//! it; objects that drivers define themselves consist of nothing else.
use super::{Out as _, exports, image, ps::callout, state};
use crate::{
    kernel::me,
    nt::{
        Attributes, put,
        security::{self, Descriptor},
    },
    ob::{self, Handle, News, ObjId, Object, Why, tables},
    status::*,
    vm,
};

/// The variables of the kernel that hold types, and the types.
const TYPES: &[(&str, &str)] = &[
    ("ExEventObjectType", "Event"),
    ("ExSemaphoreObjectType", "Semaphore"),
    ("ExTimerObjectType", "Timer"),
    ("ExDesktopObjectType", "Desktop"),
    ("ExWindowStationObjectType", "WindowStation"),
    ("ExActivationObjectType", "ActivationObject"),
    ("ExCompositionObjectType", "Composition"),
    ("ExCoreMessagingObjectType", "CoreMessaging"),
    ("ExRawInputManagerObjectType", "RawInputManager"),
    ("IoFileObjectType", "File"),
    ("LpcPortObjectType", "ALPC Port"),
    ("MmSectionObjectType", "Section"),
    ("PsJobType", "Job"),
    ("PsProcessType", "Process"),
    ("PsThreadType", "Thread"),
    ("SeTokenObjectType", "Token"),
];

pub fn init() {
    let mut types = state().types.lock();
    for (variable, name) in TYPES {
        let Some(at) = image::export("ntoskrnl.exe", variable) else { continue };
        // An OBJECT_TYPE, in which win32k sets some fields.
        let t = super::ex::zeroed(0x200);
        unsafe { vm::write(at, t) };
        types.insert(name, t);
    }
}

/// Where the OBJECT_TYPE_INITIALIZER is in a type, and the routines in there.
const INFO: u64 = 0x40;
const OPEN: u64 = 0x38;
const OKAY_TO_CLOSE: u64 = 0x68;
const DELETE: u64 = 0x48;
const CLOSE: u64 = 0x40;

/// The name of a type, as `Object::kind` gives it.
fn kind(t: u64) -> Option<&'static str> {
    let types = state().types.lock();
    types.iter().find(|e| *e.1 == t).map(|e| *e.0)
}

/// GENERIC_MAPPING in the OBJECT_TYPE_INITIALIZER of a driver's type.
pub fn mapping(kind: &str) -> Option<[u32; 4]> {
    let t = state().types.lock().get(kind).copied()?;
    Some(unsafe { vm::read::<[u32; 4]>(t + INFO + 0xC) }).filter(|m| m[3] != 0)
}

/// The rights that a handle gets, with the generic ones and MAXIMUM_ALLOWED spelled out as the
/// driver that made the type wants it.
fn granted(kind: &str, access: u32) -> u32 {
    const MAXIMUM: u32 = 1 << 25;
    let Some(map) = mapping(kind) else { return access };
    let all = if access & MAXIMUM != 0 { 1 << 28 } else { 0 };
    crate::nt::access::specific(access & !MAXIMUM | all, &map)
}

/// What the caller may do with an object that he opens, if a driver does not open it for itself.
fn admitted(p: u64, access: u32, mode: u8) -> Result<u32> {
    if mode == 0 {
        return Ok(access);
    }
    let mut t = tables();
    let id = t.by_body(p).ok_or(INVALID_PARAMETER)?;
    security::admit(&mut t, id, access)
}

/// The same for what an ACCESS_STATE still wants besides what was granted, as which it then counts.
unsafe fn admitted_by(p: u64, s: *mut [u64; 20], mode: u8) -> Result<u32> {
    let [left, before] = unsafe { vm::read::<[u32; 2]>(&raw const (*s)[2] as u64) };
    let more = if left == 0 && before != 0 { 0 } else { admitted(p, left, mode)? };
    unsafe { vm::write(&raw mut (*s)[2] as u64, [0, before | more]) };
    Ok(before | more)
}

/// A descriptor as drivers see it, in memory of its own. 0 for none.
fn shown(d: Option<&Descriptor>) -> u64 {
    d.map_or(0, |d| {
        let b = d.write(0x1FF);
        let p = super::ex::allocate(b.len() as u64, false);
        unsafe { vm::store(p, &b) };
        p
    })
}

/// Who calls in the name of a program must have the rights `access`.
fn by_handle(h: u64, access: u32, wanted: u64, mode: u8, out: *mut u64, info: *mut [u32; 2]) -> Status {
    let need = if mode == 0 { 0 } else { access & 0x1FF_FFFF };
    let wanted = if wanted == 0 { None } else { kind(wanted) };
    let mut t = tables();
    let id = match h {
        // The pseudo handles of the current process and thread.
        u64::MAX => *me().id.get().unwrap(),
        0xFFFF_FFFF_FFFF_FFFE => *crate::kernel::thread().id.get().unwrap(),
        h => match t.find(h, need) {
            Ok(id) => id,
            Err(e) => return e,
        },
    };
    if wanted.is_some_and(|w| w != t.object(id).kind()) {
        return OBJECT_TYPE_MISMATCH;
    }
    t.hold(id);
    let b = t.body(id);
    if !info.is_null() {
        let access = t.handle(crate::ob::holder(), h).map_or(0x1F_FFFF, |h| h.access);
        unsafe { info.put([0, access]) };
    }
    unsafe { out.put(b) };
    SUCCESS
}

fn hold(p: u64) -> u64 {
    let mut t = tables();
    match t.by_body(p) {
        Some(id) => t.hold(id),
        None => gap!("a driver references {p:#x}, which is no object"),
    }
    1
}
fn release(p: u64) -> u64 {
    let mut t = tables();
    match t.by_body(p) {
        Some(id) => t.unref(id),
        None => gap!("a driver dereferences {p:#x}, which is no object"),
    }
    drop(t);
    super::tidy(false);
    1
}

/// Gives an object its name and makes a handle to it, which takes over the reference of whoever
/// created it. Without a handle that reference stays with the creator.
fn insert(p: u64, access: u32, handle: *mut u64) -> Result<Status> {
    let of = |p| {
        let mut t = tables();
        t.by_body(p).map(|id| (id, t.object(id).kind()))
    };
    let Some((id, kind)) = of(p) else { return Err(INVALID_PARAMETER) };
    let access = granted(kind, access);
    let mut t = tables();
    let flags = t.inserting(id, kind)?;
    if handle.is_null() {
        return Ok(SUCCESS);
    }
    let made = ob::hand(t, ob::holder(), Handle { id, access, flags }, Why::Create);
    tables().unref(id);
    super::tidy(false);
    Ok(handed(made, handle))
}

fn handed(made: Result<u64>, out: *mut u64) -> Status {
    match made {
        Ok(h) => {
            unsafe { out.put(h) };
            SUCCESS
        }
        Err(e) => e,
    }
}

/// OBJECT_HEADER_NAME_INFO of an object: the directory, and the last part of its name. 0 if it
/// has no name. Lies in front of the object in Windows; here it is made when first asked for.
fn label(p: u64) -> u64 {
    let mut t = tables();
    let Some((name, parent)) = t.by_body(p).and_then(|id| t.label(id)) else { return 0 };
    let directory = parent.map_or(0, |d| t.body(d));
    drop(t);
    let w: Vec<u16> = name.encode_utf16().collect();
    let info = *state().labels.lock().entry(p).or_insert_with(|| {
        let n = super::ex::zeroed(0x20 + 2 * w.len() as u64 + 2);
        unsafe {
            vm::write(n + 8, [2 * w.len() as u16, 2 * w.len() as u16 + 2]);
            vm::write(n + 0x10, n + 0x20);
            vm::store(n + 0x20, &w);
        }
        n
    });
    unsafe { vm::write(info, directory) };
    info
}

exports! { TABLE:
    IoSetIoCompletionEx(port: u64, key: u64, context: u64, result: u32, info: u64, _quota: u8, _packet: u64) -> Status {
        let mut t = tables();
        let Some(id) = t.by_body(port) else { return INVALID_PARAMETER };
        t.post(id, [key, context, result.into(), info]);
        SUCCESS
    }
    IoSetIoCompletion(port: u64, key: u64, context: u64, result: u32, info: u64, quota: u8) -> Status {
        IoSetIoCompletionEx(port, key, context, result, info, quota, 0)
    }
    ObReferenceObjectByHandle(h: u64, access: u32, kind: u64, mode: u8, out: *mut u64, info: *mut [u32; 2]) -> Status {
        by_handle(h, access, kind, mode, out, info)
    }
    ObReferenceObjectByHandleWithTag(h: u64, access: u32, kind: u64, mode: u8, _tag: u32, out: *mut u64, info: *mut [u32; 2]) -> Status {
        by_handle(h, access, kind, mode, out, info)
    }
    ObfReferenceObject(p: u64) -> u64 { hold(p) }
    ObfReferenceObjectWithTag(p: u64, _tag: u32) -> u64 { hold(p) }
    ObReferenceObjectSafe(p: u64) -> u8 { hold(p) as u8 }
    ObReferenceObjectByPointer(p: u64, _access: u32, _kind: u64, _mode: u8) -> Status { hold(p); SUCCESS }
    ObReferenceObjectByPointerWithTag(p: u64, _access: u32, _kind: u64, _mode: u8, _tag: u32) -> Status { hold(p); SUCCESS }
    ObfDereferenceObject(p: u64) -> u64 { release(p) }
    ObfDereferenceObjectWithTag(p: u64, _tag: u32) -> u64 { release(p) }
    ObDereferenceObjectDeferDelete(p: u64) -> u64 { release(p) }
    ObCloseHandle(h: u64, _mode: u8) -> Status {
        let r = ob::close(h).map_or_else(|e| e, |_| SUCCESS);
        super::tidy(false);
        r
    }

    ObCreateObject(_probe: u8, ty: u64, oa: u64, mode: u8, _parse: u64, size: u32, _paged: u32, _nonpaged: u32, out: *mut u64) -> Status {
        let Some(kind) = kind(ty) else { return INVALID_PARAMETER };
        let a = Attributes::read(oa);
        let name = match a.full() { Ok(n) => n, Err(e) => return e };
        note!("new {kind} {name:?} of {size:#x} bytes, attributes {:#x}", a.flags);
        let mut t = tables();
        let id = t.add(Object::Driver(kind), None);
        t.prepare(id, size.into(), name, a.flags, mode == 0);
        *t.security(id) = (a.security != 0).then(|| unsafe { Descriptor::read(a.security) }.into());
        let b = t.body(id);
        unsafe { out.put(b) };
        SUCCESS
    }
    ObInsertObject(p: u64, _state: u64, access: u32, refs: u32, new: *mut u64, handle: *mut u64) -> Status {
        // References for the caller besides the handle's, and the object they are to.
        for _ in 0..refs { hold(p); }
        if refs != 0 { put(new as u64, p); }
        let r = insert(p, access, handle).unwrap_or_else(|e| e);
        if r != SUCCESS { for _ in 0..refs { release(p); } }
        r
    }
    ObOpenObjectByPointer(p: u64, flags: u32, _state: u64, access: u32, ty: u64, mode: u8, out: *mut u64) -> Status {
        let access = match admitted(p, access, mode) { Ok(a) => granted(kind(ty).unwrap_or_default(), a), Err(e) => return e };
        let t = tables();
        let Some(id) = t.by_body(p) else { return INVALID_PARAMETER };
        let made = ob::hand(t, ob::holder(), Handle { id, access, flags: flags & (ob::INHERIT | ob::KERNEL) }, Why::Open);
        super::tidy(false);
        handed(made, out)
    }
    ObCreateObjectType(name: u64, init: u64, _sd: u64, out: *mut u64) -> Status {
        let n = crate::nt::ustr(name);
        note!("new type {n}");
        let t = super::ex::zeroed(0x200);
        unsafe {
            let len = vm::read::<u16>(init).min(0x100);
            vm::copy(t + INFO, init, len.into());
            out.put(t);
        }
        state().types.lock().insert(Box::leak(n.into_boxed_str()), t);
        SUCCESS
    }
    ObQueryNameString(p: u64, info: u64, len: u32, used: *mut u32) -> Status {
        let name = {
            let mut t = tables();
            let Some(id) = t.by_body(p) else { return INVALID_PARAMETER };
            let n = t.name_of(id);
            // One that is in no directory: a desktop is in its window station.
            if n.is_empty() { t.label(id).map_or(n, |l| format!("\\{}", l.0)) } else { n }
        };
        let w: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // OBJECT_NAME_INFORMATION: a string and its text.
        let need = if name.is_empty() { 16 } else { 16 + 2 * w.len() as u32 };
        unsafe { used.put(need) };
        if len < need { return INFO_LENGTH_MISMATCH }
        unsafe {
            vm::fill(info, 16);
            if !name.is_empty() {
                vm::write(info, [2 * (w.len() - 1) as u16, 2 * w.len() as u16]);
                vm::write(info + 8, info + 16);
                vm::store(info + 16, &w);
            }
        }
        SUCCESS
    }
    ObGetObjectType(p: u64) -> u64 {
        let mut t = tables();
        let Some(id) = t.by_body(p) else { return 0 };
        let k = t.object(id).kind();
        drop(t);
        state().types.lock().get(k).copied().unwrap_or(0)
    }
    ObSetHandleAttributes(h: u64, info: *const [u8; 2], _mode: u8) -> Status {
        let [inherit, protect] = unsafe { info.read() };
        match tables().handle_mut(crate::ob::holder(), h) {
            Ok(h) => { h.flags = (u32::from(inherit != 0) * ob::INHERIT) | (u32::from(protect != 0) * ob::PROTECT); SUCCESS }
            Err(e) => e,
        }
    }
    ObFindHandleForObject(process: u64, p: u64, _kind: u64, _info: u64, out: *mut u64) -> u8 {
        let pid = super::ps::PsGetProcessId(process) as u32;
        let mut t = tables();
        let Some(id) = t.by_body(p) else { return 0 };
        match t.find_handle(pid, id) { Some(h) => { unsafe { out.put(h) }; 1 } None => 0 }
    }
    ObWaitForSingleObject(h: u64, alertable: u8, timeout: u64) -> Status {
        ob::wait(&[h], false, crate::nt::deadline(timeout), alertable != 0).unwrap_or_else(|e| e)
    }
    ObWaitForMultipleObjects(n: u32, list: *const u64, _access: u8, kind: u32, _mode: u8, alertable: u8, timeout: u64)
        -> Status {
        let list = &unsafe { vm::elements::<u64>(list as u64, n as usize) };
        ob::wait(list, kind == 0, crate::nt::deadline(timeout), alertable != 0).unwrap_or_else(|e| e)
    }
    ObOpenObjectByName(oa: u64, ty: u64, mode: u8, _state: u64, access: u32, context: u64, out: *mut u64) -> Status {
        let a = Attributes::read(oa);
        let name = match a.full() { Ok(n) => n.unwrap_or_default(), Err(e) => return e };
        let r = parse(&name, &a, ty, access, mode, context).unwrap_or_else(|| Ok((ob::open(&name, access, a.flags, kind(ty))?, SUCCESS)));
        super::tidy(false);
        match r {
            Ok((h, s)) => { unsafe { out.put(h) }; s }
            Err(e) => { note!("no object {name}: {e:#x}"); e }
        }
    }
    ObReferenceObjectByName(name: u64, _flags: u32, _state: u64, access: u32, ty: u64, mode: u8, _parse: u64, out: *mut u64) -> Status {
        let name = crate::nt::ustr(name);
        let mut t = tables();
        let Some(id) = t.lookup(&t.follow(&name, true)) else { note!("no object {name}"); return OBJECT_NAME_NOT_FOUND };
        if kind(ty).is_some_and(|k| k != t.object(id).kind()) { return OBJECT_TYPE_MISMATCH }
        t.hold(id);
        let b = t.body(id);
        drop(t);
        if let Err(e) = admitted(b, access, mode) { release(b); return e }
        unsafe { out.put(b) };
        SUCCESS
    }
    ObDuplicateObject(from: u64, h: u64, to: u64, out: *mut u64, access: u32, flags: u32, options: u32, _mode: u8) -> Status {
        let pid = |p| super::ps::PsGetProcessId(p) as u32;
        let mut t = tables();
        let mut new = match t.handle(pid(from), h) { Ok(h) => h, Err(e) => return e };
        // DUPLICATE_SAME_ACCESS, DUPLICATE_SAME_ATTRIBUTES, DUPLICATE_CLOSE_SOURCE
        if options & 2 == 0 { new.access = access }
        if options & 4 == 0 { new.flags = flags & (ob::INHERIT | ob::KERNEL) }
        let made = if to != 0 { ob::hand(t, pid(to), new, Why::Duplicate).map(Some) } else { drop(t); Ok(None) };
        // Even if there is no new one.
        if options & 1 != 0 { let _ = ob::close_of(pid(from), h); }
        super::tidy(false);
        match made {
            Ok(h) => { if let Some(h) = h && !out.is_null() { unsafe { out.put(h) } } SUCCESS }
            Err(e) => e,
        }
    }
    ObIsKernelHandle(h: u64, _mode: u8) -> u8 { (h as i64 >> 31 == -1 && (h as i64) < -2).into() }
    ObQueryNameInfo(p: u64) -> u64 { label(p) }

    ObCheckObjectAccess(p: u64, state: *mut [u64; 20], _held: u8, mode: u8, status: *mut Status) -> u8 {
        let r = unsafe { admitted_by(p, state, mode) };
        unsafe { status.put(r.err().unwrap_or(SUCCESS)) };
        r.is_ok().into()
    }
    // What is opened may be made in `p`.
    ObCheckCreateObjectAccess(p: u64, access: u32, _state: u64, _name: u64, _held: u8, mode: u8, status: *mut Status) -> u8 {
        let r = admitted(p, access, mode);
        unsafe { status.put(r.err().unwrap_or(SUCCESS)) };
        r.is_ok().into()
    }
    ObGetObjectSecurity(p: u64, sd: *mut u64, allocated: *mut u8) -> Status {
        let d = {
            let mut t = tables();
            t.by_body(p).and_then(|id| security::of_id(&mut t, id))
        };
        unsafe { sd.put(shown(d.as_deref())); allocated.put(d.is_some().into()) };
        SUCCESS
    }
    ObReleaseObjectSecurity(sd: u64, allocated: u8) { if allocated != 0 { super::ex::free(sd) } }
    ObAssignSecurity(state: *const [u64; 20], parent: u64, p: u64, ty: u64) -> Status {
        let s = unsafe { &*state };
        let Some(t) = super::se::subject(&raw const s[4] as u64) else { return NO_TOKEN };
        let parent = (parent != 0).then(|| unsafe { Descriptor::read(parent) });
        let d = security::of_child(kind(ty).unwrap_or_default(), s[8], parent.as_ref(), false, &t);
        let mut t = tables();
        let Some(id) = t.by_body(p) else { return INVALID_PARAMETER };
        *t.security(id) = Some(d.into());
        SUCCESS
    }
    // Only win32k asks for it, for its window stations. The caller frees what it gets.
    SeAssignSecurity(parent: u64, sd: u64, out: *mut u64, container: u8, context: u64, _mapping: u64, _pool: u32) -> Status {
        let Some(t) = super::se::subject(context) else { return NO_TOKEN };
        let parent = (parent != 0).then(|| unsafe { Descriptor::read(parent) });
        let d = security::of_child("WindowStation", sd, parent.as_ref(), container != 0, &t);
        unsafe { out.put(shown(Some(&d))) };
        SUCCESS
    }
    SeDeassignSecurity(p: *mut u64) -> Status {
        unsafe { super::ex::free(p.read()); p.put(0) };
        SUCCESS
    }
    // `_at` is where Windows keeps the pointer to it, in front of the object.
    ObSetSecurityDescriptorInfo(p: u64, info: *const u32, sd: u64, _at: u64, _pool: u32, _mapping: u64) -> Status {
        ObSetSecurityObjectByPointer(p, unsafe { info.read() }, sd)
    }
    ObSetSecurityObjectByPointer(p: u64, info: u32, sd: u64) -> Status {
        let mut t = tables();
        let Some(id) = t.by_body(p) else { return INVALID_PARAMETER };
        let mut d = security::of_id(&mut t, id).map_or_else(Descriptor::default, |d| (*d).clone());
        d.change(unsafe { Descriptor::read(sd) }, info, t.object(id).kind());
        *t.security(id) = Some(d.into());
        SUCCESS
    }
    ObDeleteCapturedInsertInfo(_p: u64) {}
}

/// The numbers by which win32k's callout knows what happens to objects of its types: opened,
/// may a handle be closed, closed, gone, and to find what is in one.
fn numbers(kind: &str) -> Option<[u32; 5]> {
    Some(match kind {
        "Desktop" => [8, 9, 10, 11, 0],
        "WindowStation" => [16, 12, 13, 14, 15],
        "Composition" => [0x12, 0x13, 0x14, 0x15, 0],
        "RawInputManager" => [0x1B, 0x1C, 0x1D, 0x1E, 0],
        "CoreMessaging" => [0x21, 0x22, 0x23, 0x24, 0],
        "ActivationObject" => [0x25, 0x26, 0x27, 0x28, 0],
        _ => return None,
    })
}
/// The routine at an offset in the OBJECT_TYPE_INITIALIZER of a type of a driver's own.
fn routine(kind: &str, at: u64) -> Option<u64> {
    let t = state().types.lock().get(kind).copied()?;
    Some(unsafe { vm::read::<u64>(t + INFO + at) }).filter(|f| *f != 0)
}

/// Tells drivers, in the context of the process whose handle it is; or if the object is gone, of
/// the process that is `behalf`.
pub fn tell(n: News, behalf: Option<ObjId>) {
    let (kind, body, process) = match n {
        News::Gone(kind, body) => (kind, body, behalf.map_or(0, |p| tables().body(p))),
        News::Closed(id, p, _) => {
            let mut t = tables();
            (t.object(id).kind(), t.body(id), t.body(p))
        }
    };
    let _for = super::ke::Behalf::of(process);
    let known = numbers(kind);
    match n {
        News::Closed(_, _, [own, all]) => match known {
            Some(k) => {
                let r = callout(k[2], &mut [0, 0, process, body, (all as u64) << 32 | own as u64, 0, 0, 0]);
                note!("{kind} {body:#x} loses one of {own}, {all} handles: {r:#x}");
            }
            None => {
                if let Some(f) = routine(kind, CLOSE) {
                    super::enter(f, [process, body, own.into(), all.into()]);
                }
            }
        },
        News::Gone(..) => {
            note!("{kind} {body:#x} is deleted");
            match known {
                Some(k) => {
                    callout(k[3], &mut [0, 0, body, 0, 0, 0, 0, 0]);
                }
                None if kind == "Job" => _ = super::ps::job(body, super::ps::DELETED, 0),
                None => {
                    if let Some(f) = routine(kind, DELETE) {
                        super::enter(f, [body, 0, 0, 0]);
                    }
                }
            }
            super::free_body(body);
        }
    }
    if let News::Closed(id, p, _) = n {
        let mut t = tables();
        t.unref(id);
        t.unref(p);
    }
    behalf.into_iter().for_each(|p| tables().unref(p));
}

/// Tells the driver whose object it is that a process has a new handle to it, the `own`th. The
/// driver may refuse that, or give other access than was asked for.
pub fn opens(kind: &str, body: u64, process: u64, mut access: u32, own: u32, why: Why) -> Result<u32> {
    // A new process inherits in the context of its maker.
    let _for = super::ke::Behalf::of(if why == Why::Inherit { 0 } else { process });
    let r = if let Some(k) = numbers(kind) {
        // All the access there is.
        callout(k[0], &mut [0, 0, why as u64, process, body, (own as u64) << 32 | 0x1F_FFFF, 0, 0])
    } else if let Some(f) = routine(kind, OPEN) {
        let a = [why as u64, super::ps::mode().into(), process, body, &raw mut access as u64, own.into()];
        super::outside(|| unsafe { crate::arch::call(f, a) }) as Status
    } else {
        return Ok(access);
    };
    note!("{kind} {body:#x} has a handle more, {own} in the process: {r:#x}");
    if (r as i32) < 0 { Err(r) } else { Ok(access) }
}

/// Whether the driver whose object it is lets go of a handle.
pub fn may_close(kind: &str, body: u64, process: u64, h: u64) -> bool {
    let _for = super::ke::Behalf::of(process);
    if let Some(k) = numbers(kind) {
        return (callout(k[1], &mut [0, 0, process, body, h, 0, 0, 0]) as i32) >= 0;
    }
    routine(kind, OKAY_TO_CLOSE).is_none_or(|f| super::enter(f, [process, body, h, super::ps::mode().into()]) as u8 != 0)
}

/// Opens what lies in a window station, or that itself, for which win32k has to be asked.
/// Without a window station in the name, nothing.
fn parse(name: &str, a: &Attributes, ty: u64, access: u32, mode: u8, context: u64) -> Option<Result<(u64, Status)>> {
    let (station, rest) = {
        let mut t = tables();
        let path = t.follow(name, true);
        let ends = path.match_indices('\\').map(|m| m.0).skip(1).chain([path.len()]);
        let found = ends.filter_map(|e| Some((t.lookup(path.get(..e)?)?, path[e..].to_string()))).collect::<Vec<_>>();
        let (id, rest) = found.into_iter().find(|f| t.object(f.0).kind() == "WindowStation")?;
        if let Err(e) = security::pass(&mut t, &path[..path.len() - rest.len()], "", None) {
            return Some(Err(e));
        }
        (t.body(id), rest)
    };
    let w: Vec<u16> = rest.encode_utf16().chain([0]).collect();
    let n = 2 * (w.len() - 1) as u64;
    let left = [n | (n + 2) << 16, w.as_ptr() as u64];
    let mut state = super::se::access_state(access);
    state[8] = a.security;
    let mut found = 0u64;
    let r = callout(15, &mut [
        0, 0, station, ty, state.as_ptr() as u64, mode as u64 | (a.flags as u64) << 32, left.as_ptr() as u64,
        left.as_ptr() as u64, context, a.quality, &raw mut found as u64, 0,
    ]);
    // With what to make one the answer for one that was there is OBJECT_NAME_EXISTS. Who makes it may do all with it.
    let made = context != 0 && r == SUCCESS;
    let may = match found {
        0 => Ok(0),
        _ if made => Ok(access),
        _ => unsafe { admitted_by(found, state.as_mut_ptr().cast(), mode) },
    };
    super::se::SeDeleteAccessState(state.as_mut_ptr().cast());
    note!("{rest:?} in the window station: {r:#x} {found:#x}");
    if r as i32 >= 0 && found != 0 {
        let access = match may {
            Ok(a) => granted(kind(ty).unwrap_or_default(), a),
            Err(e) => {
                release(found);
                return Some(Err(e));
            }
        };
        let t = tables();
        let Some(id) = t.by_body(found) else { return Some(Err(OBJECT_TYPE_MISMATCH)) };
        let h = ob::hand(t, ob::holder(), Handle { id, access, flags: a.handle() }, Why::Open);
        tables().unref(id);
        // OBJECT_NAME_EXISTS goes on to the caller, who else prepares the desktop once more.
        return Some(h.map(|h| (h, r)));
    }
    Some(Err(if r as i32 >= 0 { OBJECT_NAME_NOT_FOUND } else { r }))
}

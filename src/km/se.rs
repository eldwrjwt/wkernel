//! Security as drivers see it: who someone is, and what that allows them.
use super::{Out as _, exports, image};
use crate::{
    kernel::me,
    nt::{
        access, claims,
        token::{self, Token},
    },
    status::*,
    vm,
};

/// SeExports: well-known privileges and security identifiers.
pub fn init() {
    let Some(at) = image::export("ntoskrnl.exe", "SeExports") else { return };
    let p = super::ex::zeroed(0x400);
    unsafe { vm::write(at, p) };
    let privileges = [2u64, 3, 4, 5, 6, 7, 8, 9, 10, 15, 14, 11, 12, 13, 16, 17, 18, 19, 20, 21, 22, 23, 24];
    for (i, v) in privileges.iter().enumerate() {
        unsafe { vm::write(p + 8 * i as u64, *v) };
    }
    for (o, v) in [(0x168, 25u64), (0x170, 26), (0x178, 27), (0x190, 28), (0x198, 29), (0x1A0, 30), (0x1A8, 31), (0x1B0, 32), (0x1B8, 33), (0x1C0, 34), (0x1C8, 35), (0x228, 36)] {
        unsafe { vm::write(p + o, v) };
    }
    let sids: &[(u64, u8, &[u32])] = &[
        (0xB8, 0, &[0]),
        (0xC0, 1, &[0]),
        (0xC8, 2, &[0]),
        (0xD0, 3, &[0]),
        (0xD8, 3, &[1]),
        (0xE0, 5, &[]),
        (0xE8, 5, &[1]),
        (0xF0, 5, &[2]),
        (0xF8, 5, &[3]),
        (0x100, 5, &[4]),
        (0x108, 5, &[18]),
        (0x110, 5, &[32, 544]),
        (0x118, 5, &[32, 545]),
        (0x120, 5, &[32, 546]),
        (0x128, 5, &[32, 547]),
        (0x130, 5, &[32, 548]),
        (0x138, 5, &[32, 549]),
        (0x140, 5, &[32, 550]),
        (0x148, 5, &[32, 551]),
        (0x150, 5, &[11]),
        (0x158, 5, &[12]),
        (0x160, 5, &[7]),
        (0x180, 5, &[19]),
        (0x188, 5, &[20]),
        (0x1D0, 5, &[17]),
        // Integrity: untrusted, low, medium, high, system.
        (0x1D8, 16, &[0]),
        (0x1E0, 16, &[0x1000]),
        (0x1E8, 16, &[0x2000]),
        (0x1F0, 16, &[0x3000]),
        (0x1F8, 16, &[0x4000]),
        // Rights of the owner, all packages, drivers in user mode, protected processes of the base,
        // the installer.
        (0x200, 3, &[4]),
        (0x208, 15, &[2, 1]),
        (0x210, 5, &[84, 0, 0, 0, 0, 0]),
        (0x218, 19, &[1024, 8192]),
        (0x220, 5, &[80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464]),
        // Isolated programs: any, then capabilities, each the SHA-256 of its name in capitals:
        // isolatedWin32-volumeRootMinimal, -profilesRootMinimal, -promptForAccess and
        // -accessToPublisherDirectory.
        (0x230, 15, &[3, 65536]),
        (0x238, 15, &[3, 65536, 1888954469, 739942743, 1668119174, 2468466756, 4239452838, 1296943325, 355587736, 700089176]),
        (0x240, 15, &[3, 65536, 4045685566, 1323397456, 4055816110, 285687253, 194181, 4019357623, 1925838800, 191844675]),
        (0x248, 15, &[3, 65536, 3824507126, 3536883880, 1892970411, 4196641476, 2379744348, 824817663, 547559155, 3760721857]),
        (0x250, 15, &[3, 65536, 509389445, 3675524077, 1716841325, 2011005795, 3412030966, 3732123021, 197586076, 3747708056]),
    ];
    for (o, authority, rest) in sids {
        let s = crate::nt::token::sid(*authority, rest);
        let to = super::ex::zeroed(s.len() as u64);
        unsafe {
            vm::store(to, &s);
            vm::write(p + o, to);
        }
    }
}

/// Fills in an ACCESS_STATE, in which `aux` has the generic mapping and the privileges used.
fn fill_state(s: &mut [u64; 20], aux: u64, access: u32) {
    *s = [0; 20];
    // RemainingDesiredAccess; OriginalDesiredAccess; SubjectSecurityContext; AuxData
    s[2] = access.into();
    s[3] = access.into();
    SeCaptureSubjectContext(&raw mut s[4] as _);
    s[9] = aux;
}
/// An ACCESS_STATE, and what it refers to right after it.
pub fn access_state(access: u32) -> Box<[u64; 64]> {
    let mut b = Box::new([0u64; 64]);
    let aux = &raw const b[24] as u64;
    fill_state((&mut b[..20]).try_into().unwrap(), aux, access);
    b
}

exports! { TABLE:
    SeConvertStringSecurityDescriptorToSecurityDescriptor(text: *const u16, _rev: u32, out: *mut u64, size: *mut u32) -> Status {
        let n = (0..).take_while(|i| unsafe { text.add(*i).read_unaligned() } != 0).count();
        let text = String::from_utf16_lossy(&unsafe { vm::elements::<u16>(text as u64, n) });
        let Ok(d) = crate::nt::sddl::parse(&text) else {
            gap!("security descriptor {text} is not understood");
            return INVALID_PARAMETER;
        };
        let b = d.write(0x1FF);
        let p = super::ex::zeroed(b.len() as u64);
        unsafe {
            vm::store(p, &b);
            out.put(p);
            if !size.is_null() { size.put(b.len() as u32) }
        }
        SUCCESS
    }
    SeConvertStringSidToSid(text: u64, out: *mut u64) -> Status {
        let text = String::from_utf16_lossy(&super::reg::wide(text));
        let Some(sid) = crate::nt::sddl::identifier(&text) else { return INVALID_SID };
        let p = super::ex::allocate(sid.len() as u64, false);
        unsafe {
            vm::store(p, &sid);
            out.put(p);
        }
        SUCCESS
    }
    SeSinglePrivilegeCheck(luid: u64, mode: u8) -> u8 { (mode == 0 || token::effective().has(luid as u32)).into() }
    SePrivilegeCheck(set: u64, context: u64, mode: u8) -> u8 {
        // PRIVILEGE_SET: how many, whether all are needed, then numbers of 8 bytes with attributes.
        let (n, all): (u32, u32) = unsafe { (vm::read(set), vm::read(set + 4)) };
        let Some(t) = subject(context).filter(|_| mode != 0) else { return (mode == 0).into() };
        let mut has = (0..u64::from(n)).map(|i| t.has(unsafe { vm::read(set + 8 + 12 * i) }));
        (if all & 1 != 0 { has.all(|h| h) } else { has.any(|h| h) }).into()
    }
    SePrivilegeObjectAuditAlarm() {}
    SeCaptureSubjectContext(p: *mut [u64; 4]) {
        // ClientToken, ImpersonationLevel, PrimaryToken
        let t = token::effective();
        let client = if t.kind == 2 { (object(t.clone()), t.level.into()) } else { (0, 0) };
        unsafe { p.put([client.0, client.1, token(super::ps::own_process()), 0]) }
    }
    SeCaptureSubjectContextEx(_t: u64, process: u64, p: *mut [u64; 4]) { unsafe { p.put([0, 0, token(process), 0]) } }
    SeReleaseSubjectContext(p: *mut [u64; 4]) {
        for i in [0, 2] {
            let t = std::mem::take(unsafe { &mut (*p)[i] });
            if t != 0 { super::obj::ObfDereferenceObject(t); }
        }
    }
    SeLockSubjectContext(_p: u64) {}
    SeUnlockSubjectContext(_p: u64) {}
    SeCreateAccessState(state: *mut [u64; 20], aux: u64, access: u32, mapping: *const [u64; 2]) -> Status {
        unsafe {
            vm::fill(aux, 0xE0);
            if !mapping.is_null() { vm::write(aux + 8, mapping.read()) }
            fill_state(&mut *state, aux, access);
        }
        SUCCESS
    }
    SeDeleteAccessState(s: *mut [u64; 20]) { unsafe { SeReleaseSubjectContext(&raw mut (*s)[4] as _) } }
    SeReleaseSecurityDescriptor(_sd: u64, _mode: u8, _force: u8) -> Status { SUCCESS }
    SeCaptureSecurityDescriptor(sd: u64, _mode: u8, _pool: u32, _force: u8, out: *mut u64) -> Status {
        unsafe { out.put(sd) };
        SUCCESS
    }
    SeAssignSecurity(_parent: u64, sd: u64, out: *mut u64, _dir: u8, _ctx: u64, _mapping: u64, _pool: u32) -> Status {
        // Always one of its own, which the caller frees.
        let copy = super::ex::zeroed(0x400);
        if sd != 0 { unsafe { vm::write(copy, vm::read::<[u8; 0x28]>(sd)) } }
        unsafe { out.put(copy) };
        SUCCESS
    }
    SeDeassignSecurity(p: *mut u64) -> Status {
        unsafe { super::ex::free(p.read()); p.put(0) };
        SUCCESS
    }
    SeQueryAuthenticationIdToken(token: u64, luid: *mut u64) -> Status {
        let t = token_of(token).unwrap_or_else(|| me().token.lock().clone());
        unsafe { luid.put(t.logon) };
        SUCCESS
    }
    SeLocateProcessImageName(process: u64, out: *mut u64) -> Status {
        let Some(p) = super::ps::process(process) else { return INVALID_PARAMETER };
        let path = p.path.replacen(r"\??\C:", r"\Device\HarddiskVolume1", 1);
        let w: Vec<u16> = path.encode_utf16().chain([0]).collect();
        let n = 2 * w.len() as u64;
        let b = super::ex::zeroed(16 + n);
        unsafe {
            vm::write(b, [n as u16 - 2, n as u16]);
            vm::write(b + 8, b + 16);
            vm::store(b + 16, &w);
            out.put(b);
        }
        SUCCESS
    }
    SeTokenIsRestricted(_t: u64) -> u8 { 0 }
    SeAccessCheck(sd: u64, context: u64, _locked: u8, wanted: u32, held: u32, _set: *mut u64, mapping: *const access::Mapping, mode: u8,
                  granted: *mut u32, status: *mut Status) -> u8 {
        let map = if mapping.is_null() { [0; 4] } else { unsafe { mapping.read() } };
        let r = match subject(context) {
            // The kernel may do everything, and MAXIMUM_ALLOWED is that then.
            _ if mode == 0 => {
                let all = if wanted >> 25 & 1 != 0 { map[3] } else { 0 };
                Ok(access::specific(wanted & !(1 << 25), &map) | wanted & (1 << 24) | all)
            }
            _ if sd == 0 => Err(ACCESS_DENIED),
            _ if wanted == 0 => if held == 0 { Err(ACCESS_DENIED) } else { Ok(0) },
            Some(t) => unsafe { access::ask(sd, &t, wanted, &map) },
            None => Err(ACCESS_DENIED),
        };
        unsafe { granted.put(r.map_or(0, |a| a | held)); status.put(r.err().unwrap_or(SUCCESS)) };
        r.is_ok().into()
    }
    SeQueryInformationToken(t: u64, class: u32, out: *mut u64) -> Status {
        let Some(t) = token_of(t) else { return INVALID_PARAMETER };
        let b = match crate::nt::token::information(&t, class, 0) { Ok(b) => b, Err(e) => return e };
        // Single numbers are given as such.
        if matches!(class, 12 | 18 | 20 | 21 | 23 | 24 | 26 | 27 | 29 | 32) {
            unsafe { out.cast::<u32>().write(u32::from_le_bytes(b[..4].try_into().unwrap())) };
            return SUCCESS;
        }
        if class == 25 {
            unsafe { out.cast::<u32>().write(t.state.lock().integrity()) };
            return SUCCESS;
        }
        let p = super::ex::zeroed(b.len() as u64);
        let b = crate::nt::token::information(&t, class, p).unwrap_or(b);
        unsafe { vm::store(p, &b); out.put(p) };
        SUCCESS
    }
    // SECURITY_CLIENT_CONTEXT, with the token at 0x10.
    SeCreateClientSecurity(_thread: u64, _qos: u64, _remote: u8, out: u64) -> Status {
        unsafe { vm::fill(out, 0x48); vm::write(out + 0x10, token(super::ps::own_process())) };
        SUCCESS
    }
    SeDeleteClientSecurity(p: u64) { super::obj::ObfDereferenceObject(unsafe { vm::read(p + 0x10) }); }
    SeImpersonateClientEx(_p: u64, _thread: u64) -> Status { SUCCESS }
    SeSecurityAttributePresent(t: u64, name: u64) -> u8 {
        crate::nt::claims::names(name, 1).is_ok_and(|n| has(t, &n[0])).into()
    }
    SeIsParentOfChildAppContainer() -> u8 { 0 }
    RtlQueryPackageIdentity(t: u64, package: u64, size: u64, app: u64, app_size: u64, packaged: *mut u8) -> Status {
        let r = unsafe { query_package(t, (package, size), (app, app_size), 0) };
        r.map_or_else(|e| e, |a| {
            if !packaged.is_null() { unsafe { packaged.put(u8::from(a.present & 2 != 0)) } }
            SUCCESS
        })
    }
    RtlQueryPackageClaims(t: u64, package: u64, size: u64, app: u64, app_size: u64, dynamic: u64, claim: *mut u64, present: *mut u64) -> Status {
        let tell = |p: *mut u64, v| if !p.is_null() { unsafe { p.put(v) } };
        tell(present, 0);
        let r = unsafe { query_package(t, (package, size), (app, app_size), dynamic) };
        r.map_or_else(|e| e, |a| { tell(claim, a.claim); tell(present, a.present); SUCCESS })
    }
    RtlCapabilityCheck(_t: u64, _name: u64, has: *mut u8) -> Status { unsafe { has.put(0) }; SUCCESS }
    RtlCapabilityCheckForSingleSessionSku(_t: u64, _name: u64, has: *mut u8) -> Status { unsafe { has.put(0) }; SUCCESS }
    RtlCheckTokenMembership(_t: u64, sid: u64, is: *mut u8) -> Status {
        let t = me().token.lock().clone();
        let sid = crate::nt::token::read_sid(sid);
        let is_one = t.user == sid || t.state.lock().groups.iter().any(|g| g.0 == sid);
        unsafe { is.put(is_one.into()) };
        SUCCESS
    }
    ObGetObjectSecurity(_p: u64, sd: *mut u64, allocated: *mut u8) -> Status { unsafe { sd.put(0); allocated.put(0) }; SUCCESS }
    ObReleaseObjectSecurity(_sd: u64, _allocated: u8) {}
    ObAssignSecurity() -> Status { SUCCESS }
    ObSetSecurityObjectByPointer() -> Status { SUCCESS }
    ObSetSecurityDescriptorInfo() -> Status { SUCCESS }
    PsReferencePrimaryToken(p: u64) -> u64 { token(p) }
    PsDereferencePrimaryToken(p: u64) { super::obj::ObfDereferenceObject(p); }
    PsReferenceImpersonationToken() -> u64 { 0 }
    PsDereferenceImpersonationToken(_p: u64) {}
}


/// A pointer to the token of a process, with a reference.
fn token(p: u64) -> u64 {
    let Some(p) = super::ps::process(p) else { return 0 };
    let t = p.token.lock().clone();
    object(t)
}
fn object(token: std::sync::Arc<Token>) -> u64 {
    let mut t = crate::ob::tables();
    let id = t.add(crate::ob::Object::Token(token), None);
    t.body(id)
}

/// Who a SECURITY_SUBJECT_CONTEXT is about: the client, if there is one.
fn subject(context: u64) -> Option<std::sync::Arc<Token>> {
    let [client, _, primary]: [u64; 3] = unsafe { vm::read(context) };
    token_of(if client != 0 { client } else { primary })
}

/// Which app a token stands for, with its names as text in the buffers whose sizes are given, if
/// there are any, and its GUID if one is asked for.
unsafe fn query_package(t: u64, package: (u64, u64), app: (u64, u64), dynamic: u64) -> Result<claims::App> {
    const BUFFER_OVERFLOW: Status = 0x8000_0005;
    let t = token_of(t).ok_or(INVALID_PARAMETER)?;
    let a = claims::app(&t.state.lock().claims).ok_or(NOT_FOUND)?;
    for ((to, size), text) in [(package, &a.package), (app, &a.app)] {
        if to == 0 && size == 0 {
            continue;
        }
        if to == 0 || size == 0 {
            return Err(INVALID_PARAMETER);
        }
        let text = [&text[..], &[0]].concat();
        unsafe {
            if vm::read::<u64>(size) < 2 * text.len() as u64 {
                return Err(BUFFER_OVERFLOW);
            }
            vm::store(to, &text);
            vm::write(size, 2 * text.len() as u64);
        }
    }
    if dynamic != 0 {
        unsafe { vm::write(dynamic, a.dynamic.unwrap_or_default()) };
    }
    Ok(a)
}
/// Whether a token has an attribute of this name.
pub fn has(t: u64, name: &[u16]) -> bool {
    token_of(t).is_some_and(|t| claims::find(&t.state.lock().claims, name).is_some())
}
fn token_of(p: u64) -> Option<std::sync::Arc<Token>> {
    let mut t = crate::ob::tables();
    match t.by_body(p).map(|i| t.object(i).clone()) {
        Some(crate::ob::Object::Token(t)) => Some(t),
        _ => None,
    }
}

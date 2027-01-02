//! Access checks: which rights a security descriptor gives to a token.
//!
//! Programs that ask are answered from here, and so is who opens an object or a file, or wants more rights with
//! a copy of a handle.
use super::{
    Cx, Handler, rights,
    token::{self, Token},
};
use crate::{status::*, vm};

pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const SYSTEM_SECURITY: u32 = 0x0100_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
/// READ_CONTROL and WRITE_DAC, which owners have.
const OWNER_RIGHTS: u32 = 0x0006_0000;
const SE_SECURITY: u32 = 8;
const SE_TAKE_OWNERSHIP: u32 = 9;
const SE_RELABEL: u32 = 32;
pub const MEDIUM: u32 = 0x2000;
const ENABLED: u32 = 4;
const DENY_ONLY: u32 = 0x10;
/// PRINCIPAL_SELF: stands for the SID given with the check.
const SELF: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 10, 0, 0, 0];
/// OWNER RIGHTS.
const OWNER: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0];
/// ALL APPLICATION PACKAGES, and all those that have less.
const APPS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 1, 0, 0, 0];
const LESSER_APPS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 2, 0, 0, 0];

/// GENERIC_MAPPING: read, write, execute, all.
pub type Mapping = [u32; 4];

pub fn specific(mask: u32, map: &Mapping) -> u32 {
    let generic = [1 << 31, 1 << 30, 1 << 29, 1 << 28];
    let rights = generic.iter().zip(map).filter(|(bit, _)| mask & *bit != 0).fold(0, |a, (_, m)| a | m);
    mask & 0x0FFF_FFFF | rights
}

/// The bytes of a SID in the guest.
unsafe fn sid_at<'a>(p: u64) -> &'a [u8] {
    unsafe { vm::slice(p, 8 + 4 * vm::read::<u8>(p + 1) as usize) }
}

/// Where a security descriptor has its owner, its SACL if it has one, and its DACL if it has one
/// that restricts anything.
type Parts = (u64, u64, u64);

unsafe fn parts(sd: u64) -> Parts {
    unsafe {
        let control: u16 = vm::read(sd + 2);
        let (owner, sacl, dacl) = if control & 0x8000 != 0 {
            let at = |o: u64| match vm::read::<u32>(sd + o) {
                0 => 0,
                n => sd + u64::from(n),
            };
            (at(4), at(12), at(16))
        } else {
            (vm::read(sd + 8), vm::read(sd + 24), vm::read(sd + 32))
        };
        (owner, if control & 0x10 != 0 { sacl } else { 0 }, if control & 4 != 0 { dacl } else { 0 })
    }
}

/// The entries of an ACL: type, flags, mask, and where the rest is.
unsafe fn entries(acl: u64) -> impl Iterator<Item = (u8, u8, u32, u64)> + Clone {
    let mut at = acl + 8;
    (0..if acl == 0 { 0 } else { unsafe { vm::read::<u16>(acl + 4) } }).map(move |_| unsafe {
        let a = at;
        at += u64::from(vm::read::<u16>(a + 2));
        (vm::read(a), vm::read(a + 1), vm::read(a + 4), a + 8)
    })
}

/// The rights that its integrity leaves to a token, by the label of the object; one without is
/// as good as medium, and not to be written from below. Who may not read may not have the rights that
/// make up reading in any way, as far as these are also for something else.
unsafe fn left_by_label(sacl: u64, integrity: u32, map: &Mapping) -> u32 {
    const LABEL: u8 = 0x11;
    const NO_WRITE_UP: u32 = 1;
    const NO_READ_UP: u32 = 2;
    const NO_EXECUTE_UP: u32 = 4;
    let label = unsafe { entries(sacl) }.find(|e| e.0 == LABEL && e.1 & 8 == 0);
    let (level, policy) = label.map_or((MEDIUM, NO_WRITE_UP), |e| (unsafe { vm::read(e.3 + 8) }, e.2));
    if integrity >= level {
        return !0;
    }
    let left = |bit, rights| if policy & bit == 0 { rights } else { 0 };
    let all = left(NO_READ_UP, map[0]) | left(NO_WRITE_UP, map[1]) | left(NO_EXECUTE_UP, map[2] | SYNCHRONIZE);
    if policy & NO_READ_UP == 0 { all } else { all & !map[0] }
}

/// Whether two SIDs are equal. Most that are not differ in their last number.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.last_chunk::<4>() == b.last_chunk() && a == b
}

/// The rights granted out of those wanted, or a refusal.
///
/// # Safety
/// The parts must be those of a security descriptor.
unsafe fn check((owner, sacl, dacl): Parts, me: Option<&[u8]>, t: &Token, want: u32, map: &Mapping) -> Result<u32> {
    let s = t.state.lock();
    fn real<'a>(x: &'a [u8], me: Option<&'a [u8]>) -> &'a [u8] {
        if x == SELF { me.unwrap_or(x) } else { x }
    }
    let listed = |list: &[(token::Sid, u32)], x: &[u8], deny: bool| {
        list.iter().any(|g| same(&g.0, x) && (g.1 & ENABLED != 0 || deny && g.1 & DENY_ONLY != 0))
    };
    let has = |x: &[u8], deny: bool| {
        let x = real(x, me);
        same(x, &t.user) && (deny || t.user_enabled()) || listed(&s.groups, x, deny)
    };
    let restricted = |x: &[u8], deny: bool| listed(&t.restricted, real(x, me), deny);
    let privileged = |p: u32| s.privileges.iter().any(|x| x.0 == p && x.1 & 2 != 0);

    let maximum = want & MAXIMUM_ALLOWED != 0;
    let want = specific(want & !MAXIMUM_ALLOWED, map);
    let mut granted = 0;
    let audits = want & SYSTEM_SECURITY != 0;
    if audits && privileged(SE_SECURITY) {
        granted |= SYSTEM_SECURITY;
    }
    let relabels = if privileged(SE_RELABEL) { WRITE_OWNER } else { 0 };
    // What an app container may do is for the entries of its own to say, so that it counts as medium.
    let integrity = if t.package.is_some() { s.integrity().max(MEDIUM) } else { s.integrity() };
    let left = unsafe { left_by_label(sacl, integrity, map) } | relabels | granted;
    if want & !left != 0 {
        note!("refused: integrity {:#x} leaves {left:#x} of {want:#x}", s.integrity());
        return Err(ACCESS_DENIED);
    }
    if audits && granted == 0 {
        return Err(PRIVILEGE_NOT_HELD);
    }
    if dacl == 0 && t.package.is_some() {
        note!("refused: no list names the app");
        return Err(ACCESS_DENIED);
    }
    if dacl == 0 {
        return Ok(granted | want | if maximum { specific(1 << 28, map) & left } else { 0 });
    }
    if (maximum || want & WRITE_OWNER != 0) && privileged(SE_TAKE_OWNERSHIP) {
        granted |= WRITE_OWNER;
    }
    let entries = unsafe { entries(dacl) };
    // What is for an app is not for others that are as low as apps are.
    let for_app = |e: &(u8, u8, u32, u64)| {
        let who = unsafe { sid_at(e.3) };
        e.0 == 0 && e.1 & 8 == 0 && who.len() > 16 && who.starts_with(&[1, who[1], 0, 0, 0, 0, 0, 15, 2])
    };
    if integrity < MEDIUM && entries.clone().any(|e| for_app(&e)) {
        note!("refused: integrity {integrity:#x}, and it is an app's");
        return Err(ACCESS_DENIED);
    }
    // An entry for OWNER RIGHTS replaces what owners have by themselves.
    let limited = entries.clone().any(|e| e.0 < 2 && e.1 & 8 == 0 && unsafe { sid_at(e.3) } == OWNER);
    let owns = owner != 0 && has(unsafe { sid_at(owner) }, false);
    if owns && !limited {
        granted |= OWNER_RIGHTS;
    }
    let restricted_owns = owner != 0 && restricted(unsafe { sid_at(owner) }, false);
    // Whether an entry is for the app that the process is confined to.
    let app = |x: &[u8]| {
        t.package.as_ref().is_some_and(|p| {
            x == p.sid || x == APPS || x == LESSER_APPS || p.capabilities.iter().any(|c| c.0 == x && c.1 & ENABLED != 0)
        })
    };
    let mut apps = granted & SYSTEM_SECURITY;
    let mut denied = 0;
    // The same for the SIDs that the token is restricted to. Privileges are not lessened by them.
    let (mut second, mut second_denied) = (granted & !OWNER_RIGHTS, 0);
    if restricted_owns && !limited {
        second |= OWNER_RIGHTS;
    }
    let whole = !t.is_restricted() && t.package.is_none();
    for (kind, flags, mask, p) in entries {
        // What is granted once stays so, whatever comes after it.
        if whole && !maximum && want & !granted == 0 {
            break;
        }
        // Entries that are only there to be inherited.
        if flags & 8 != 0 {
            continue;
        }
        let deny = matches!(kind, 1 | 6 | 10);
        let who = match kind {
            0 | 1 | 10 => p,
            // Object entries: flags, then up to two GUIDs.
            5 | 6 => p + 4 + 16 * u64::from(unsafe { vm::read::<u32>(p) & 3 }.count_ones()),
            _ => {
                note!("access entry of type {kind} is skipped");
                continue;
            }
        };
        let who = unsafe { sid_at(who) };
        note!("entry {kind} {mask:#x} {}", text(who));
        if !deny && app(who) {
            apps |= specific(mask, map) & !denied;
        }
        if has(who, deny) || owns && who == OWNER {
            let mask = specific(mask, map);
            if deny {
                denied |= mask & !granted;
            } else {
                granted |= mask & !denied;
            }
        }
        if restricted(who, deny) || restricted_owns && who == OWNER {
            let mask = specific(mask, map);
            if deny {
                second_denied |= mask & !second;
            } else {
                second |= mask & !second_denied;
            }
        }
    }
    if t.only_writes_restricted() {
        // DELETE, WRITE_DAC and WRITE_OWNER, and what only writing takes.
        granted &= second | !(0xD_0000 | map[1] & !(map[0] | map[2]));
    } else if t.is_restricted() {
        granted &= second;
    }
    if t.package.is_some() {
        granted &= apps;
    }
    granted &= left;
    if want & !granted != 0 || maximum && granted == 0 {
        note!("refused: groups {:?}, user {}", s.groups.iter().map(|g| text(&g.0)).collect::<Vec<_>>(), text(&t.user));
        return Err(ACCESS_DENIED);
    }
    Ok(if maximum { granted } else { want })
}

pub fn text(sid: &[u8]) -> String {
    let subs = sid[8..].as_chunks().0.iter().map(|c| format!("-{}", u32::from_le_bytes(*c)));
    format!("S-1-{}{}", sid[7], subs.collect::<String>())
}

/// What a driver learns that asks whether `t` may do something.
///
/// # Safety
/// `sd` must be a security descriptor.
pub unsafe fn ask(sd: u64, t: &Token, want: u32, map: &Mapping) -> Result<u32> {
    let r = unsafe { check(parts(sd), None, t, want, map) };
    note!("a driver asks for {want:#x}: {r:x?}");
    r
}

/// What an object with the descriptor `d` grants to `t`.
pub fn granted(d: &super::security::Descriptor, t: &Token, want: u32, map: &Mapping) -> Result<u32> {
    let at = |b: &[u8]| if b.is_empty() { 0 } else { b.as_ptr() as u64 };
    let list = |l: &Option<Vec<u8>>| at(l.as_deref().unwrap_or_default());
    let r = unsafe { check((at(&d.owner), list(&d.sacl), list(&d.dacl)), None, t, want, map) };
    note!("a handle is to have {want:#x}: {r:x?}");
    r
}

/// Where the arguments are: descriptor, own SID, wanted rights, mapping, granted rights; the
/// status follows those. `t` is who is checked.
fn answer(cx: &mut Cx, t: &Token, at: [usize; 5]) -> Result<Status> {
    let [sd, own, want, map, granted] = at;
    let map: Mapping = cx.at(map)?;
    let own = Some(own).filter(|o| *o != 0).map(|o| cx.a(o)).filter(|p| *p != 0);
    if cx.a(sd) == 0 {
        return Err(INVALID_PARAMETER);
    }
    let r = unsafe { check(parts(cx.a(sd)), own.map(|p| sid_at(p)), t, cx.d(want), &map) };
    note!("wants {:#x}: {r:x?}", cx.d(want));
    cx.put(granted, r.unwrap_or(0));
    cx.put(granted + 1, r.err().unwrap_or(SUCCESS));
    Ok(SUCCESS)
}

pub const TABLE: &[(&str, Handler)] = &[
    ("NtAccessCheck", |cx| {
        cx.put(5, 20u32);
        let t = token::get(cx.a(1), rights::token::QUERY)?;
        answer(cx, &t, [0, 0, 2, 3, 6])
    }),
    ("NtAccessCheckByType", |cx| {
        cx.put(8, 20u32);
        let t = token::get(cx.a(2), rights::token::QUERY)?;
        answer(cx, &t, [0, 1, 3, 6, 9])
    }),
    ("NtAccessCheckAndAuditAlarm", |cx| {
        cx.put(10, 0u8);
        answer(cx, &token::effective(), [4, 0, 5, 6, 8])
    }),
    ("NtAccessCheckByTypeAndAuditAlarm", |cx| {
        cx.put(15, 0u8);
        answer(cx, &token::effective(), [4, 5, 6, 11, 13])
    }),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nt::{
        Blob,
        token::{Package, sid},
    };

    /// A descriptor with entries that allow.
    fn descriptor(entries: &[(Vec<u8>, u32)]) -> Vec<u8> {
        let mut b = Blob::default().b(1).b(0).w(0x8004).zero(12).d(20);
        let aces = entries.iter().map(|(s, mask)| {
            let mut b = Blob::default().b(0).b(0).w(8 + s.len() as u16).d(*mask);
            b.0.extend(s);
            b.0
        });
        let aces = aces.collect::<Vec<_>>().concat();
        b = b.b(2).b(0).w(8 + aces.len() as u16).w(entries.len() as u16).w(0);
        b.0.extend(aces);
        b.0
    }

    #[test]
    fn an_app_gets_what_it_and_its_user_are_given() {
        let (system, apps, app, network) = (sid(5, &[18]), sid(15, &[2, 1]), sid(15, &[2, 7]), sid(15, &[3, 1]));
        let map = [1, 2, 4, 7];
        let sd = descriptor(&[(system, 7), (apps, 1), (network.clone(), 2), (app.clone(), 8)]);
        let may = |t: &Token, want| unsafe { check(parts(sd.as_ptr() as u64), None, t, want, &map) };
        let user = Token::system();
        assert_eq!(may(&user, 7), Ok(7));
        let package = |capabilities| Some(Package { sid: app.clone(), number: 1, capabilities });
        let poor = Token { package: package(vec![]), ..Token::system() };
        assert_eq!((may(&poor, 1), may(&poor, 2), may(&poor, 8)), (Ok(1), Err(ACCESS_DENIED), Err(ACCESS_DENIED)));
        let rich = Token { package: package(vec![(network, 4)]), ..Token::system() };
        assert_eq!((may(&rich, 3), may(&rich, 4), may(&rich, MAXIMUM_ALLOWED)), (Ok(3), Err(ACCESS_DENIED), Ok(3)));
    }

    #[test]
    fn who_is_below_the_label_only_reads() {
        let map = [1, 2, 4, 0xF_0007];
        let at = |integrity| {
            let t = Token::system();
            t.state.lock().set_integrity(integrity);
            t
        };
        let (low, medium, high) = (at(0x1000), at(0x2000), at(0x3000));
        let sd = descriptor(&[(sid(5, &[18]), 0xF_0007)]);
        let may = |sd: &[u8], t: &Token, want| unsafe { check(parts(sd.as_ptr() as u64), None, t, want, &map) };
        // Without a label it is medium.
        assert_eq!((may(&sd, &low, 5), may(&sd, &low, 2), may(&sd, &low, 0x1_0000)), (Ok(5), Err(ACCESS_DENIED), Err(ACCESS_DENIED)));
        assert_eq!((may(&sd, &low, MAXIMUM_ALLOWED), may(&sd, &medium, 0xF_0007)), (Ok(5 | may_own(&low)), Ok(0xF_0007)));
        // A label of its own: high, and not to be read from below either.
        let mut labelled = sd.clone();
        let label = Blob::default().b(2).b(0).w(28).w(1).w(0).b(0x11).b(0).w(20).d(3).b(1).b(1).w(0).d(0x1000_0000).d(0x3000).0;
        labelled[2] |= 0x10;
        let end = labelled.len() as u32;
        labelled[12..16].copy_from_slice(&end.to_le_bytes());
        labelled.extend(label);
        assert_eq!((may(&labelled, &medium, 4), may(&labelled, &medium, 1)), (Ok(4), Err(ACCESS_DENIED)));
        assert_eq!(may(&labelled, &high, 0xF_0007), Ok(0xF_0007));
    }

    #[test]
    fn labels_up_to_medium_are_nothing_to_an_app() {
        let (user, all, app, other) = (sid(5, &[18]), 0x1F_0007, sid(15, &[2, 1, 2, 3, 4, 5, 6, 7]), sid(15, &[3, 2]));
        let map = [0x2_0001, 0x2_0002, 0x2_0004, all];
        let token = |package| {
            let t = Token { package, ..Token::system() };
            t.state.lock().set_integrity(0x1000);
            t.state.lock().privileges.clear();
            t
        };
        let low = token(None);
        let boxed = token(Some(Package { sid: app.clone(), number: 1, capabilities: vec![(sid(15, &[3, 1]), ENABLED)] }));
        // A descriptor for the user and for `who` with a label.
        let of = |who: &[u8], label: Option<(u32, u32)>| {
            let mut sd = descriptor(&[(user.clone(), all), (who.to_vec(), all)]);
            if let Some((level, policy)) = label {
                sd[2] |= 0x10;
                let end = sd.len() as u32;
                sd[12..16].copy_from_slice(&end.to_le_bytes());
                sd.extend(Blob::default().b(2).b(0).w(28).w(1).w(0).b(0x11).b(0).w(20).d(policy).b(1).b(1).w(0).d(0x1000_0000).d(level).0);
            }
            sd
        };
        let may = |sd: &[u8], t: &Token, want| unsafe { check(parts(sd.as_ptr() as u64), None, t, want, &map) }.unwrap_or(0);
        for who in [&app, &sid(15, &[3, 1]), &sid(15, &[2, 1]), &sid(15, &[2, 2])] {
            for label in [None, Some((0x1000, 1)), Some((0x2000, 1)), Some((0x2000, 7))] {
                assert_eq!(may(&of(who, label), &boxed, MAXIMUM_ALLOWED), all, "{} {label:x?}", text(who));
            }
            assert_eq!((may(&of(who, Some((0x2100, 1))), &boxed, MAXIMUM_ALLOWED), may(&of(who, None), &boxed, 0x1_0001)), (0x12_0005, 0x1_0001));
            assert_eq!(may(&of(who, Some((0x3000, 3))), &boxed, MAXIMUM_ALLOWED), 0x10_0004);
        }
        // A capability that it has not, and no list at all.
        assert_eq!(may(&of(&other, None), &boxed, MAXIMUM_ALLOWED), 0);
        let open = Blob::default().b(1).b(0).w(0x8004).zero(16).0;
        assert_eq!((may(&open, &boxed, 1), may(&open, &low, 3), may(&open, &low, 1)), (0, 0, 1));
        // One that is low without being an app. It gets nothing of what is for one.
        assert_eq!(may(&of(&app, Some((0x1000, 1))), &low, MAXIMUM_ALLOWED), 0);
        for (label, left) in [(None, 0x12_0005), (Some((0x1000, 1)), all), (Some((0x2000, 3)), 0x10_0004), (Some((0x2000, 7)), 0)] {
            assert_eq!(may(&of(&other, label), &low, MAXIMUM_ALLOWED), left, "{label:x?}");
        }
    }

    /// WRITE_OWNER is left to who may change labels.
    fn may_own(t: &Token) -> u32 {
        if t.has(SE_RELABEL) { WRITE_OWNER } else { 0 }
    }

    #[test]
    fn a_restricted_token_needs_a_right_twice() {
        let (system, admins, service, all) = (sid(5, &[18]), sid(5, &[32, 544]), sid(5, &[80, 1]), sid(1, &[0]));
        let map = [1, 2, 4, 7];
        let sd = descriptor(&[(system.clone(), 7), (all.clone(), 1), (service.clone(), 2)]);
        let may = |t: &Token, want| unsafe { check(parts(sd.as_ptr() as u64), None, t, want, &map) };
        let t = Token::system().filter(0, &[], &[], vec![all.clone()]).unwrap();
        assert_eq!((may(&t, 1), may(&t, 2), may(&t, 4)), (Ok(1), Err(ACCESS_DENIED), Err(ACCESS_DENIED)));
        // Restricted for writing alone it still executes.
        let t = Token::system().filter(8, &[], &[], vec![all]).unwrap();
        assert_eq!((may(&t, 5), may(&t, 2)), (Ok(5), Err(ACCESS_DENIED)));
        let t = Token::system().filter(8, &[], &[], vec![service]).unwrap();
        assert_eq!(may(&t, 7), Ok(7));
        // Lists without anything in common leave nothing.
        let t = Token::system().filter(0, &[], &[], vec![sid(5, &[33])]).unwrap().filter(0, &[], &[], vec![sid(1, &[0])]);
        assert_eq!(may(&t.unwrap(), 1), Err(ACCESS_DENIED));
        // What is given to a group that only denies is not had.
        let sd = descriptor(&[(admins.clone(), 7)]);
        let may = |t: &Token, want| unsafe { check(parts(sd.as_ptr() as u64), None, t, want, &map) };
        assert_eq!(may(&Token::system(), 1), Ok(1));
        assert_eq!(may(&Token::system().filter(0, &[admins], &[], vec![]).unwrap(), 1), Err(ACCESS_DENIED));
    }
}

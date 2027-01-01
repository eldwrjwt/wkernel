//! Access tokens. They describe who a process is; the kernel denies nothing on their account yet.
use super::{Attributes, Blob, Cx, Handler, put, reply};
use crate::{
    kernel::{Process, kernel, me, thread},
    lock::Mutex,
    ob::{self, Object},
    status::*,
    vm,
};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering::Relaxed},
};

pub type Sid = Vec<u8>;

pub struct Token {
    pub id: u64,
    pub logon: u64,
    pub user: Sid,
    pub state: Mutex<State>,
    /// 1 is a primary token, 2 one to impersonate with.
    pub kind: u32,
    pub level: u32,
    pub source: [u8; 16],
    /// The protection of the process for which it was made, and of whoever acts with it.
    pub trust: u8,
    /// The app whose container confines the process.
    pub package: Option<Package>,
}
/// Who an app is, besides its user: a right of the user is the app's only if it goes to the
/// package or one of its capabilities too.
#[derive(Clone)]
pub struct Package {
    pub sid: Sid,
    pub number: u32,
    pub capabilities: Vec<(Sid, u32)>,
}
#[derive(Clone)]
pub struct State {
    /// Groups with their attributes.
    pub groups: Vec<(Sid, u32)>,
    /// Privileges by number, with their attributes.
    pub privileges: Vec<(u32, u32)>,
    pub integrity: u32,
    pub session: u32,
    pub owner: Sid,
    pub group: Sid,
    pub dacl: Vec<u8>,
}

impl Token {
    /// Whether a privilege is there and enabled.
    pub fn has(&self, privilege: u32) -> bool {
        self.state.lock().privileges.iter().any(|x| x.0 == privilege && x.1 & 2 != 0)
    }
}

pub fn sid(authority: u8, subs: &[u32]) -> Sid {
    let mut s = vec![1, subs.len() as u8, 0, 0, 0, 0, 0, authority];
    s.extend(subs.iter().flat_map(|v| v.to_le_bytes()));
    s
}
pub fn read_sid(p: u64) -> Sid {
    if p == 0 {
        return vec![];
    }
    let n = unsafe { vm::read::<u8>(p + 1) } as usize;
    unsafe { vm::bytes(p, 8 + 4 * n) }
}

/// Reads TOKEN_GROUPS.
fn read_groups(p: u64) -> Vec<(Sid, u32)> {
    if p == 0 {
        return vec![];
    }
    let n: u32 = unsafe { vm::read(p) };
    (0..u64::from(n)).map(|i| unsafe { (read_sid(vm::read(p + 8 + 16 * i)), vm::read(p + 16 + 16 * i)) }).collect()
}

fn new_luid() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    // The counter is per process; the process id keeps the values apart.
    let pid = if crate::kernel::in_guest() { me().pid } else { 0 };
    u64::from(pid) << 20 | (0x1_0000 + NEXT.fetch_add(1, Relaxed))
}

fn acl(entries: &[(&Sid, u32)]) -> Vec<u8> {
    let aces: Vec<u8> = entries
        .iter()
        .flat_map(|(s, mask)| Blob::default().b(0).b(0).w(8 + s.len() as u16).d(*mask).0.into_iter().chain(s.iter().copied()))
        .collect();
    let mut b = Blob::default().b(2).b(0).w(8 + aces.len() as u16).w(entries.len() as u16).w(0).0;
    b.extend(aces);
    b
}

impl Token {
    /// The token of the first process: LocalSystem with every privilege.
    pub fn system() -> Token {
        let (user, admins) = (sid(5, &[18]), sid(5, &[32, 544]));
        const DEFAULT: u32 = 7;
        const OWNER: u32 = 0xE;
        // SeCreateToken..SeDelegateSessionUserImpersonate
        let privileges = (2..=36).map(|p| (p, 3)).collect();
        Token {
            id: new_luid(),
            logon: 0x3E7,
            state: Mutex::new(State {
                groups: vec![(admins.clone(), OWNER), (sid(1, &[0]), DEFAULT), (sid(5, &[11]), DEFAULT)],
                privileges,
                integrity: 0x4000,
                session: 0,
                dacl: acl(&[(&user, 0x1000_0000), (&admins, 0xA002_0000)]),
                owner: admins,
                group: user.clone(),
            }),
            user,
            kind: 1,
            level: 0,
            source: *b"*SYSTEM*\0\0\0\0\0\0\0\0",
            trust: 0,
            package: None,
        }
    }
    pub fn copy(&self, kind: u32, level: u32) -> Token {
        Token {
            id: new_luid(),
            logon: self.logon,
            user: self.user.clone(),
            state: Mutex::new(self.state.lock().clone()),
            kind,
            level,
            source: self.source,
            trust: self.trust,
            package: self.package.clone(),
        }
    }
    /// The same for a process with this protection, which may need one of its own.
    pub fn of_process(self: Arc<Token>, protection: u8) -> Arc<Token> {
        if self.trust == protection {
            return self;
        }
        Token { trust: protection, ..self.copy(1, 0) }.into()
    }
}

/// The token a thread acts with.
pub fn effective() -> Arc<Token> {
    thread().token.lock().clone().unwrap_or_else(|| me().token.lock().clone())
}

/// A token by handle or pseudo-handle.
pub fn get(h: u64) -> Result<Arc<Token>> {
    match h as i64 {
        -4 => Ok(me().token.lock().clone()),
        -5 => thread().token.lock().clone().ok_or(NO_TOKEN),
        -6 => Ok(effective()),
        _ => match ob::get(h)? {
            Object::Token(t) => Ok(t),
            _ => Err(OBJECT_TYPE_MISMATCH),
        },
    }
}

fn open_process(cx: &mut Cx, out: usize, flags: u32) -> Result<Status> {
    let p: Arc<Process> = super::process::target(cx.a(0))?;
    let t = p.token.lock().clone();
    cx.put(out, ob::create_as(Object::Token(t), None, cx.d(1), flags)?.0);
    Ok(SUCCESS)
}
fn open_thread(cx: &mut Cx, out: usize, flags: u32) -> Result<Status> {
    let t = super::thread::target(cx.a(0))?;
    let t = t.token.lock().clone().ok_or(NO_TOKEN)?;
    cx.put(out, ob::create_as(Object::Token(t), None, cx.d(1), flags)?.0);
    Ok(SUCCESS)
}

/// SIDs with attributes behind an array of pointers to them.
fn groups(b: Blob, buf: u64, list: &[(Sid, u32)]) -> Blob {
    let base = b.0.len();
    let mut b = b;
    let mut at = buf + (base + 16 * list.len()) as u64;
    for (s, a) in list {
        b = b.q(at).d(*a).d(0);
        at += s.len() as u64;
    }
    list.iter().for_each(|(s, _)| b.0.extend(s));
    b
}

/// TOKEN_GROUPS_AND_PRIVILEGES: the user and the groups, no SIDs to restrict to, the privileges;
/// each with its count, its size in bytes and where it is.
fn whole(buf: u64, sids: &[(Sid, u32)], privileges: &[(u32, u32)], logon: u64) -> Blob {
    const HEAD: u64 = 0x38;
    let list = groups(Blob::default(), buf + HEAD, sids).0;
    let rights = privileges.iter().fold(Blob::default(), |b, p| b.d(p.0).d(0).d(p.1)).0;
    let b = Blob::default().d(sids.len() as u32).d(list.len() as u32).q(buf + HEAD);
    let b = b.d(0).d(0).q(0);
    let b = b.d(privileges.len() as u32).d(rights.len() as u32).q(buf + HEAD + list.len() as u64);
    Blob([b.q(logon).0, list, rights].concat())
}

fn query(cx: &mut Cx) -> Result<Status> {
    let t = get(cx.a(0))?;
    let (class, buf, len, ret) = (cx.d(1), cx.a(2), cx.d(3), cx.a(4));
    let b = information(&t, class, buf)?;
    put(ret, b.len() as u32);
    if (len as usize) < b.len() {
        return Err(BUFFER_TOO_SMALL);
    }
    reply(buf, len, 0, &b)
}

/// A class of information about a token, with pointers for it to be at `buf`.
pub fn information(t: &Token, class: u32, buf: u64) -> Result<Vec<u8>> {
    let s = t.state.lock().clone();
    let b = Blob::default();
    let level = sid(16, &[s.integrity]);
    let pointed = |sid: &[u8]| {
        let mut b = Blob::default().q(buf + 8);
        b.0.extend(sid);
        b
    };
    let b = match class {
        1 => groups(b, buf, &[(t.user.clone(), 0)]),
        2 => groups(b.d(s.groups.len() as u32).d(0), buf, &s.groups),
        3 => s.privileges.iter().fold(b.d(s.privileges.len() as u32), |b, p| b.d(p.0).d(0).d(p.1)),
        4 => pointed(&s.owner),
        5 => pointed(&s.group),
        6 => pointed(&s.dacl),
        7 => {
            let mut b = b;
            b.0.extend(t.source);
            b
        }
        8 => b.d(t.kind),
        9 if t.kind == 1 => return Err(INVALID_INFO_CLASS),
        9 => b.d(t.level),
        // Statistics.
        10 => {
            let b = b.q(t.id).q(t.logon).q(i64::MAX as u64).d(t.kind).d(t.level).d(0).d(0);
            b.d(s.groups.len() as u32).d(s.privileges.len() as u32).q(t.id)
        }
        11 => b.d(0),
        12 => b.d(s.session),
        13 => {
            let all = [&[(t.user.clone(), 0)], &s.groups[..]].concat();
            whole(buf, &all, &s.privileges, t.logon)
        }
        // Sandbox inert, virtualisation, UI access, restricted.
        15 | 23 | 24 | 26 | 40 | 42 | 46..=48 => b.d(0),
        17 => b.q(0),
        // Elevation type: default; elevated: yes.
        18 | 20 => b.d(1),
        19 => return Err(NO_SUCH_LOGON_SESSION),
        21 => b.d(u32::from(false)),
        25 => groups(b, buf, &[(level, 0x60)]),
        27 => b.d(1),
        28 => return Err(NOT_FOUND),
        // The app container: whether there is one, capabilities, SID, number.
        29 => b.d(t.package.is_some().into()),
        30 => {
            let all = t.package.as_ref().map_or(&[][..], |p| &p.capabilities);
            groups(b.d(all.len() as u32).d(0), buf, all)
        }
        31 => t.package.as_ref().map_or(b.q(0), |p| pointed(&p.sid)),
        32 => b.d(t.package.as_ref().map_or(0, |p| p.number)),
        // Groups of the device.
        37 | 38 => b.d(0).d(0),
        41 => trust(t.trust).map_or(b.q(0), |s| pointed(&s)),
        // Claims of the user and the device, security attributes: none. Whether what is denied is
        // only noted: no.
        33 | 34 | 39 => b.w(1).w(0).d(0).q(0),
        50 => b.d(0),
        // No isolation of BaseNamedObjects.
        44 => b.q(0).q(0),
        c => {
            gap!("NtQueryInformationToken class {c}");
            return Err(INVALID_INFO_CLASS);
        }
    };
    Ok(b.0)
}
/// The SID for a PS_PROTECTION, if it has one: the type, full or light, and the signer.
fn trust(protection: u8) -> Option<Sid> {
    let kind = match protection & 7 {
        1 => 0x200,
        2 => 0x400,
        _ => return None,
    };
    let signer = match protection >> 4 {
        1 => 0x400,
        3 => 0x600,
        5 => 0x1000,
        6 => 0x2000,
        8 => 0x800,
        _ => return None,
    };
    Some(sid(19, &[kind, signer]))
}
const NO_SUCH_LOGON_SESSION: Status = 0xC000_005F;

/// `last` is the argument number of the owner; the primary group, the default DACL and the
/// source come after it.
fn create(cx: &mut Cx, last: usize) -> Result<Status> {
    // handle, access, attributes, type, authentication id, expiration, user, groups,
    // privileges, and for the longer call: user attributes, device attributes, device groups,
    // mandatory policy
    let user = unsafe { read_sid(vm::read(cx.a(6))) };
    let p = cx.a(8);
    let privileges = if p == 0 {
        vec![]
    } else {
        let n: u32 = unsafe { vm::read(p) };
        (0..u64::from(n)).map(|i| unsafe { (vm::read(p + 4 + 12 * i), vm::read(p + 12 + 12 * i)) }).collect()
    };
    let owner = if cx.a(last) == 0 { user.clone() } else { unsafe { read_sid(vm::read(cx.a(last))) } };
    let dacl = match cx.a(last + 2) {
        0 => 0,
        p => unsafe { vm::read::<u64>(p) },
    };
    let dacl = match dacl {
        0 => acl(&[(&owner, 0x1000_0000)]),
        p => unsafe {
            vm::bytes(p, vm::read::<u16>(p + 2) as usize)
        },
    };
    let mut groups = read_groups(cx.a(7));
    let integrity = groups
        .iter()
        .find(|g| g.1 & 0x20 != 0)
        .and_then(|g| g.0.last_chunk::<4>())
        .map_or(0x4000, |v| u32::from_le_bytes(*v));
    groups.retain(|g| g.1 & 0x20 == 0);
    let group = unsafe { read_sid(vm::read(cx.a(last + 1))) };
    let t = Token {
        id: new_luid(),
        logon: cx.at(4)?,
        user,
        state: Mutex::new(State { groups, privileges, integrity, session: 0, owner, group, dacl }),
        kind: cx.d(3),
        level: 2,
        source: cx.at(last + 3)?,
        trust: 0,
        package: None,
    };
    cx.put(0, ob::create(Object::Token(t.into()), None, cx.d(1)).0);
    Ok(SUCCESS)
}

/// A token for a process in an app container: new token, token, access, attributes, package,
/// number of capabilities, capabilities, number of handles, handles.
fn confine(cx: &mut Cx) -> Result<Status> {
    const LOW: u32 = 0x1000;
    let (t, sid) = (get(cx.a(1))?, read_sid(cx.a(4)));
    // S-1-15-2 with at least one more part.
    if sid.len() < 16 || sid[7] != 15 || sid[8] != 2 || t.package.is_some() {
        return Err(INVALID_PARAMETER);
    }
    let flags = Attributes::read(cx.a(3)).handle();
    let at = cx.a(6);
    let capabilities = (0..u64::from(cx.d(5)))
        .map(|i| unsafe { (read_sid(vm::read(at + 16 * i)), vm::read(at + 8 + 16 * i)) })
        .collect();
    // The directories for the names of its objects, which are to last.
    let keep = unsafe { vm::elements::<u64>(cx.a(8), cx.d(7) as usize) };
    let number = {
        let mut t = ob::tables();
        let keep = keep.into_iter().map(|h| t.find(h)).collect::<Result<Vec<_>>>()?;
        let mut all = kernel().packages.lock();
        let i = all.iter().position(|p| p.0 == sid).unwrap_or_else(|| {
            all.push((sid.clone(), vec![]));
            all.len() - 1
        });
        for id in keep {
            if !all[i].1.contains(&id) {
                t.hold(id);
                all[i].1.push(id);
            }
        }
        i as u32 + 1
    };
    let new = Token { package: Some(Package { sid, number, capabilities }), ..t.copy(t.kind, t.level) };
    new.state.lock().integrity = LOW;
    cx.put(0, ob::create_as(Object::Token(new.into()), None, cx.d(2), flags)?.0);
    Ok(SUCCESS)
}

pub const TABLE: &[(&str, Handler)] = &[
    ("NtCreateLowBoxToken", confine),
    ("NtOpenProcessToken", |cx| open_process(cx, 2, 0)),
    ("NtOpenProcessTokenEx", |cx| open_process(cx, 3, cx.d(2))),
    ("NtOpenThreadToken", |cx| open_thread(cx, 3, 0)),
    ("NtOpenThreadTokenEx", |cx| open_thread(cx, 4, cx.d(3))),
    ("NtQueryInformationToken", query),
    ("NtSetInformationToken", |cx| {
        let t = get(cx.a(0))?;
        let v = match cx.d(3) {
            0..4 => 0,
            4..8 => u64::from(cx.at::<u32>(2)?),
            _ => cx.at(2)?,
        };
        match cx.d(1) {
            4..=6 | 25 if v == 0 => return Err(INFO_LENGTH_MISMATCH),
            4 => t.state.lock().owner = read_sid(v),
            5 => t.state.lock().group = read_sid(v),
            6 => {
                let n = unsafe { vm::read::<u16>(v + 2) } as usize;
                t.state.lock().dacl = unsafe { vm::bytes(v, n) };
            }
            12 => t.state.lock().session = v as u32,
            25 => {
                let s = read_sid(v);
                if let Some(l) = s.last_chunk::<4>() {
                    t.state.lock().integrity = u32::from_le_bytes(*l);
                }
            }
            c => note!("token class {c} is ignored"),
        }
        Ok(SUCCESS)
    }),
    ("NtQuerySecurityAttributesToken", |cx| {
        // No token has any here. Who asks for some by name takes this for an ordinary answer.
        if cx.d(2) != 0 {
            return Err(NOT_FOUND);
        }
        reply(cx.a(3), cx.d(4), cx.a(5), &Blob::default().w(1).w(0).d(0).q(0).0).map_err(|_| BUFFER_TOO_SMALL)
    }),
    ("NtAdjustPrivilegesToken", |cx| {
        let t = get(cx.a(0))?;
        let mut s = t.state.lock();
        let (all_off, new, prev, ret) = (cx.d(1) & 0xFF != 0, cx.a(2), cx.a(4), cx.a(5));
        let mut changes = vec![];
        if all_off {
            changes = s.privileges.iter().map(|p| (p.0, 0)).collect();
        } else if new != 0 {
            let n: u32 = unsafe { vm::read(new) };
            for i in 0..u64::from(n) {
                changes.push(unsafe { (vm::read::<u32>(new + 4 + 12 * i), vm::read::<u32>(new + 12 + 12 * i)) });
            }
        }
        let mut old = vec![];
        let mut missing = false;
        for (p, a) in changes {
            match s.privileges.iter_mut().find(|x| x.0 == p) {
                Some(x) => {
                    if (x.1 ^ a) & 2 != 0 {
                        old.push(*x);
                    }
                    x.1 = x.1 & !2 | a & 2;
                }
                None => missing = true,
            }
        }
        if prev != 0 {
            let b = old.iter().fold(Blob::default().d(old.len() as u32), |b, p| b.d(p.0).d(0).d(p.1));
            reply(prev, cx.d(3), ret, &b.0)?;
        }
        // STATUS_NOT_ALL_ASSIGNED
        Ok(if missing { 0x106 } else { SUCCESS })
    }),
    ("NtAdjustGroupsToken", |cx| {
        const MANDATORY: u32 = 1;
        const DEFAULT: u32 = 2;
        const ENABLED: u32 = 4;
        let t = get(cx.a(0))?;
        let mut s = t.state.lock();
        let changes = if cx.d(1) & 0xFF != 0 {
            s.groups.iter().map(|g| (g.0.clone(), if g.1 & DEFAULT != 0 { ENABLED } else { 0 })).collect()
        } else {
            read_groups(cx.a(2))
        };
        let (mut old, mut missing) = (vec![], false);
        for (sid, a) in changes {
            match s.groups.iter_mut().find(|g| g.0 == sid) {
                Some(g) if (g.1 ^ a) & ENABLED != 0 && g.1 & MANDATORY == 0 => {
                    old.push(g.clone());
                    g.1 ^= ENABLED;
                }
                Some(_) => {}
                None => missing = true,
            }
        }
        if cx.a(4) != 0 {
            let b = groups(Blob::default().d(old.len() as u32).d(0), cx.a(4), &old);
            reply(cx.a(4), cx.d(3), cx.a(5), &b.0)?;
        }
        Ok(if missing { 0x106 } else { SUCCESS })
    }),
    ("NtPrivilegeCheck", |cx| {
        let t = get(cx.a(0))?;
        let (n, _all): (u32, u32) = cx.at(1)?;
        let ok = (0..u64::from(n)).all(|i| t.has(unsafe { vm::read(cx.a(1) + 8 + 12 * i) }));
        cx.put(2, u8::from(ok));
        Ok(SUCCESS)
    }),
    ("NtDuplicateToken", |cx| {
        let t = get(cx.a(0))?;
        let kind = cx.d(4);
        // The impersonation level is in the security quality of service.
        let qos: u64 = if cx.a(2) == 0 { 0 } else { unsafe { vm::read(cx.a(2) + 40) } };
        let level = if qos == 0 { t.level } else { unsafe { vm::read(qos + 4) } };
        let flags = Attributes::read(cx.a(2)).flags;
        let new = t.copy(kind, level);
        cx.put(5, ob::create_as(Object::Token(new.into()), None, cx.d(1), flags & 0x202)?.0);
        Ok(SUCCESS)
    }),
    ("NtImpersonateThread", |cx| {
        let (server, client) = (super::thread::target(cx.a(0))?, super::thread::target(cx.a(1))?);
        // SECURITY_QUALITY_OF_SERVICE: length, level
        let level: u32 = unsafe { vm::read(cx.a(2) + 4) };
        let token = client.token.lock().clone();
        let token = match token {
            Some(t) => t.copy(2, t.level.min(level)),
            None => {
                let p = ob::tables().processes.get(&client.pid).cloned().ok_or(NO_SUCH_PROCESS)?;
                let t = p.token.lock().clone();
                t.copy(2, level)
            }
        };
        server.impersonate(Some(token.into()));
        Ok(SUCCESS)
    }),
    ("NtFilterToken", |cx| {
        let t = get(cx.a(0))?;
        let new = t.copy(t.kind, t.level);
        cx.put(5, ob::create(Object::Token(new.into()), None, 0xF_01FF).0);
        Ok(SUCCESS)
    }),
    ("NtCreateToken", |cx| create(cx, 9)),
    ("NtCreateTokenEx", |cx| create(cx, 13)),
    ("NtCompareTokens", |cx| {
        let same = get(cx.a(0))?.user == get(cx.a(1))?.user;
        cx.put(2, u8::from(same));
        Ok(SUCCESS)
    }),
    ("NtImpersonateAnonymousToken", |_| Ok(SUCCESS)),
    ("NtAllocateLocallyUniqueId", |cx| {
        cx.put(0, new_luid());
        Ok(SUCCESS)
    }),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_and_privileges_lie_behind_their_counts() {
        let sids = [(sid(5, &[18]), 0), (sid(1, &[0]), 7)];
        let b = whole(0x1000, &sids, &[(20, 2)], 0x3E7).0;
        let d = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
        // Two entries of 16 bytes and two SIDs of 12.
        assert_eq!((d(0), d(4), d(8)), (2, 56, 0x1038));
        assert_eq!((d(0x10), d(0x20), d(0x24), d(0x28), d(0x30)), (0, 1, 12, 0x1070, 0x3E7));
        assert_eq!((d(0x38), d(0x48), d(0x50)), (0x1058, 0x1064, 7));
        assert_eq!((&b[0x58..0x64], &b[0x70..]), (&sids[0].0[..], &[20, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0][..]));
    }
}

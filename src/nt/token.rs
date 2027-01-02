//! Access tokens. They describe who a process is. Nobody gets to be somebody else without the
//! privilege for it.
use super::{
    Attributes, Blob, Cx, Handler,
    claims::{self, Claim},
    put, reply,
    rights::{self, NONE, token as right},
    security::{Descriptor, admit_to, of_subject, of_token, spelled},
};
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
    /// SIDs of which one must have a right as well, besides the user or a group.
    pub restricted: Vec<(Sid, u32)>,
    /// What was done to it, see `filter`.
    pub marks: u32,
    /// The token it was filtered from, or 0.
    pub parent: u64,
    /// The logon session of who asked for the logon, if he was told of it.
    pub origin: AtomicU64,
    /// Who may have it. Without one the kernel made it, see `security::of_token`.
    pub security: Mutex<Option<Arc<Descriptor>>>,
}
/// The two tokens of an administrator who approves what needs rights, each of a logon of its
/// own. They are never freed: nothing tells when the last token of a logon is gone.
pub struct Linked {
    full: Arc<Token>,
    limited: Arc<Token>,
}

// Marks of tokens. With the first, only writing takes one of the restricted SIDs.
const WRITE_RESTRICTED: u32 = 8;
const RESTRICTED: u32 = 0x10;
const INERT: u32 = 0x40;
const FILTERED: u32 = 0x800;
/// The user counts only where something is denied.
const USER_DENIED: u32 = 0x1_0000;

const SE_CREATE_TOKEN: u32 = 2;
const SE_ASSIGN_PRIMARY: u32 = 3;
const SE_TCB: u32 = 7;
const SE_IMPERSONATE: u32 = 29;
pub const SE_DEBUG: u32 = 20;
/// The level from which on a token is good for more than to look at it.
const IMPERSONATION: u32 = 2;
const DENY_ONLY: u32 = 0x10;
/// The marks of the group that is the label.
const LABEL: u32 = 0x60;
/// The privileges that make a token an elevated one, by number.
const ELEVATING: u64 = 0x11_2016_0684;

/// Whether a privilege is in a set of them. Whoever makes a token may give any number.
fn among(set: u64, privilege: u32) -> bool {
    set.checked_shr(privilege).is_some_and(|s| s & 1 != 0)
}

/// Whether a group is one of those that an administrator has only once he approved.
fn is_elevated((sid, attributes): &(Sid, u32)) -> bool {
    /// Domain and enterprise administrators and the like, and the aliases of administrators,
    /// power users, operators of accounts, servers, printers and backups, and some more.
    const RIDS: [u32; 19] = [
        0x200, 0x204, 0x209, 0x1F2, 0x205, 0x206, 0x207, 0x208, 0x220, 0x223, 0x224, 0x225, 0x226, 0x227, 0x229, 0x22A,
        0x22C, 0x239, 0x72,
    ];
    let subs = sid.get(8..).unwrap_or_default().as_chunks::<4>().0;
    let (Some(first), Some(last)) = (subs.first(), subs.last()) else { return false };
    // The SIDs of services and virtual accounts end in hashes.
    attributes & (DENY_ONLY | LABEL) == 0
        && !(80..=111).contains(&u32::from_le_bytes(*first))
        && RIDS.contains(&u32::from_le_bytes(*last))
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
    /// Groups with their attributes, and among them the label with the integrity.
    pub groups: Vec<(Sid, u32)>,
    /// Privileges by number, with their attributes.
    pub privileges: Vec<(u32, u32)>,
    pub session: u32,
    pub owner: Sid,
    pub group: Sid,
    pub dacl: Vec<u8>,
    pub claims: Vec<Claim>,
    /// May drive the windows of processes with more integrity: screen readers, input methods.
    pub ui_access: bool,
    pub children: super::policy::Children,
}

fn is_label(g: &(Sid, u32)) -> bool {
    g.1 & LABEL == LABEL
}

impl State {
    /// Who has no label is trusted with nothing.
    pub fn integrity(&self) -> u32 {
        let label = self.groups.iter().find(|g| is_label(g));
        label.and_then(|g| g.0.last_chunk::<4>()).map_or(0, |v| u32::from_le_bytes(*v))
    }
    pub fn set_integrity(&mut self, level: u32) {
        let label = (sid(16, &[level]), LABEL);
        match self.groups.iter_mut().find(|g| is_label(g)) {
            Some(g) => *g = label,
            None => self.groups.push(label),
        }
    }
}

/// The groups of a new token of `user`: nobody is in there twice or next to himself. The last one
/// takes the place of one that goes.
fn distinct(mut groups: Vec<(Sid, u32)>, user: &Sid) -> Result<Vec<(Sid, u32)>> {
    if groups.iter().filter(|g| is_label(g)).count() > 1 {
        return Err(INVALID_PARAMETER);
    }
    let mut i = 0;
    while i < groups.len() {
        if groups[i].0 == *user || groups[..i].iter().any(|g| g.0 == groups[i].0) {
            groups.swap_remove(i);
        } else {
            i += 1;
        }
    }
    Ok(groups)
}

impl Token {
    /// Whether who acts with it may make use of a privilege.
    pub fn has(&self, privilege: u32) -> bool {
        (self.kind == 1 || self.level >= IMPERSONATION) && self.enabled(privilege)
    }
    /// The level for another token of the same, if `level` is asked for.
    pub fn at_most(&self, level: u32) -> u32 {
        if self.kind == 2 { level.min(self.level) } else { level }
    }
    /// Whether a process with the token `own` may start others with this one without a privilege:
    /// it is its own with fewer rights, or both are the same one's.
    fn is_kin(&self, own: &Token) -> bool {
        self.parent == own.id || self.parent == own.parent && self.logon == own.logon
    }
    /// Whether threads of a process with the token `own` may act as this one.
    fn suits(&self, own: &Token) -> bool {
        const ANONYMOUS: u64 = 0x3E6;
        let integrity = |t: &Token| t.state.lock().integrity();
        let confined = |t: &Token| t.package.as_ref().map(|p| p.sid.clone());
        self.level < IMPERSONATION
            || self.logon == ANONYMOUS
            || own.has(SE_IMPERSONATE)
            || self.origin.load(Relaxed) == own.logon
            || self.user == own.user
                && integrity(self) <= integrity(own)
                && (!own.is_restricted() || self.is_restricted())
                && (own.package.is_none() || confined(own) == confined(self))
    }
    /// What a thread of a process with the token `own` gets that is to act as this one: if it
    /// may not, a token that only tells who that is.
    pub fn lent(self: Arc<Token>, own: &Token) -> Arc<Token> {
        const IDENTIFICATION: u32 = 1;
        if self.suits(own) {
            return self;
        }
        let new = self.copy(2, IDENTIFICATION);
        *new.security.lock() = Some(of_subject("Token", 0, own, 0));
        new.into()
    }
    /// Whether a privilege is there, enabled or not.
    fn holds(&self, privilege: u32) -> bool {
        self.state.lock().privileges.iter().any(|x| x.0 == privilege)
    }
    /// Whether a privilege is there and enabled.
    pub fn enabled(&self, privilege: u32) -> bool {
        self.state.lock().privileges.iter().any(|x| x.0 == privilege && x.1 & 2 != 0)
    }
    /// The attributes of the user.
    fn user_attributes(&self) -> u32 {
        if self.marks & USER_DENIED != 0 { DENY_ONLY } else { 0 }
    }
    /// Whether the user has what is given to him, or is only denied what is denied to him.
    pub fn user_enabled(&self) -> bool {
        self.marks & USER_DENIED == 0
    }
    pub fn is_restricted(&self) -> bool {
        self.marks & (RESTRICTED | WRITE_RESTRICTED) != 0
    }
    pub fn only_writes_restricted(&self) -> bool {
        self.marks & WRITE_RESTRICTED != 0
    }

    /// The same with fewer rights: `off` are SIDs that from now on only deny, `remove` are
    /// privileges that go, and `to` are SIDs to restrict it to.
    pub fn filter(&self, flags: u32, off: &[Sid], remove: &[u32], to: Vec<Sid>) -> Result<Token> {
        const NO_PRIVILEGES: u32 = 1;
        const SANDBOX_INERT: u32 = 2;
        const LIMITED_USER: u32 = 4;
        const ONLY_WRITES: u32 = 8;
        const CHANGE_NOTIFY: u32 = 23;
        /// What users have who are no administrators: to shut down, pass through directories,
        /// undock, grow working sets, set the time zone.
        const OF_USERS: u64 = 0x6_0288_0000;
        if flags & !0xF != 0 || flags & ONLY_WRITES != 0 && self.is_restricted() {
            return Err(INVALID_PARAMETER);
        }
        let mut new = self.copy(self.kind, self.level);
        let mut s = self.state.lock().clone();
        let mut elevated = false;
        for g in &mut s.groups {
            let admin = flags & LIMITED_USER != 0 && is_elevated(g);
            elevated |= admin;
            if admin || off.contains(&g.0) && !is_label(g) {
                g.1 = g.1 & !0xF | DENY_ONLY;
                new.marks |= FILTERED;
                if s.owner == g.0 {
                    s.owner = self.user.clone();
                }
            }
        }
        if off.contains(&self.user) {
            new.marks |= FILTERED | USER_DENIED;
        }
        let before = s.privileges.len();
        s.privileges.retain(|&(p, _)| match flags {
            f if f & NO_PRIVILEGES != 0 => p == CHANGE_NOTIFY,
            f if f & LIMITED_USER != 0 => among(if elevated { OF_USERS } else { !ELEVATING }, p),
            _ => !remove.contains(&p),
        });
        if s.privileges.len() < before {
            new.marks |= FILTERED;
        }
        if flags & SANDBOX_INERT != 0 {
            new.marks |= INERT;
        }
        if flags & ONLY_WRITES != 0 {
            new.marks |= WRITE_RESTRICTED | RESTRICTED;
        }
        if !to.is_empty() {
            // One that is restricted already is so to what is in both lists.
            let both = |x: &Sid| !self.is_restricted() || self.restricted.iter().any(|r| r.0 == *x);
            new.restricted = to.into_iter().filter(both).map(|x| (x, 7)).collect();
            new.marks |= FILTERED | RESTRICTED;
        }
        new.state = Mutex::new(s);
        new.parent = self.id;
        Ok(new)
    }

    fn is_elevated(&self) -> bool {
        let s = self.state.lock();
        s.privileges.iter().any(|p| among(ELEVATING, p.0)) || s.groups.iter().any(is_elevated)
    }
    /// The other token of the user, and whether that is the one with all rights.
    fn linked(&self) -> Option<(Arc<Token>, bool)> {
        kernel().logons.lock().iter().find_map(|l| {
            if l.full.logon == self.logon {
                Some((l.limited.clone(), false))
            } else {
                (l.limited.logon == self.logon).then(|| (l.full.clone(), true))
            }
        })
    }
    /// Makes this the token with all rights of the user of `limited`.
    fn link(&self, limited: &Token) -> Result<()> {
        let proper = self.kind == 1 && limited.kind == 1 && self.logon != limited.logon;
        if !proper || self.linked().is_some() || limited.linked().is_some() {
            return Err(INVALID_PARAMETER);
        }
        let new = Linked { full: self.copy(1, 0).into(), limited: limited.copy(1, 0).into() };
        kernel().logons.lock().push(new);
        Ok(())
    }
    /// Whether an access check gives the same for both.
    fn equals(&self, other: &Token) -> bool {
        const COUNTS: u32 = 4 | DENY_ONLY;
        let parts = |t: &Token| {
            let s = t.state.lock();
            let mut groups: Vec<_> = s.groups.iter().map(|g| (g.0.clone(), g.1 & COUNTS)).collect();
            let mut privileges: Vec<_> = s.privileges.iter().map(|p| p.0).collect();
            let mut restricted = t.restricted.clone();
            groups.sort();
            privileges.sort();
            restricted.sort();
            let package = t.package.as_ref().map(|p| {
                let mut c = p.capabilities.clone();
                c.sort();
                (p.sid.clone(), c)
            });
            (t.user.clone(), t.marks & !FILTERED, groups, privileges, restricted, package)
        };
        parts(self) == parts(other)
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

pub fn new_luid() -> u64 {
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
        // As Windows 11 has them: all from SeCreateToken to SeDelegateSessionUserImpersonate but those
        // for domains and docks, and some only for who enables them.
        let there = (2..=36).filter(|p| ![6, 24, 26, 27].contains(p));
        let off = [2, 3, 5, 8, 9, 10, 12, 17, 18, 19, 22, 25, 28, 31, 32];
        let privileges = there.map(|p| (p, if off.contains(&p) { 0 } else { 3 })).collect();
        Token {
            id: new_luid(),
            logon: 0x3E7,
            state: Mutex::new(State {
                groups: vec![(admins.clone(), OWNER), (sid(1, &[0]), DEFAULT), (sid(5, &[11]), DEFAULT), (sid(16, &[0x4000]), LABEL)],
                privileges,
                session: 0,
                dacl: acl(&[(&user, 0x1000_0000), (&admins, 0xA002_0000)]),
                owner: admins,
                group: user.clone(),
                claims: vec![],
                ui_access: false,
                children: Default::default(),
            }),
            user,
            kind: 1,
            level: 0,
            source: *b"*SYSTEM*\0\0\0\0\0\0\0\0",
            trust: 0,
            package: None,
            restricted: vec![],
            marks: 0,
            parent: 0,
            origin: AtomicU64::new(0),
            security: Mutex::new(None),
        }
    }
    /// Whoever did not say who he is: in no group, not even that of everyone.
    fn anonymous(session: u32) -> Token {
        let user = sid(5, &[7]);
        let state = State {
            groups: vec![],
            privileges: vec![],
            session,
            dacl: acl(&[(&user, 0x1000_0000)]),
            owner: user.clone(),
            group: user.clone(),
            claims: vec![],
            ui_access: false,
            children: Default::default(),
        };
        Token { logon: 0x3E6, user, state: Mutex::new(state), kind: 2, level: 2, ..Token::system() }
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
            restricted: self.restricted.clone(),
            marks: self.marks,
            parent: self.parent,
            origin: AtomicU64::new(self.origin.load(Relaxed)),
            security: Mutex::new(None),
        }
    }
    /// One for a new process, which gets what may be inherited and what tells it from others.
    pub fn of_new_process(&self, protection: u8) -> Token {
        static NUMBER: AtomicU64 = AtomicU64::new(1);
        let new = Token { trust: protection, ..self.copy(1, 0) };
        // As with LUIDs, the process that counts is part of the number.
        let pid = if crate::kernel::in_guest() { me().pid } else { 0 };
        let number = u64::from(pid) << 20 | NUMBER.fetch_add(1, Relaxed);
        let mut s = new.state.lock();
        s.claims.retain(|c| c.flags & claims::NOT_INHERITED == 0);
        s.claims.push(Claim::of_process(number, new_luid()));
        drop(s);
        new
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

/// Whether the caller may do what takes a privilege. The kernel's own code may.
pub fn demand(privilege: u32) -> Result<()> {
    if crate::km::is_caller() || effective().has(privilege) {
        Ok(())
    } else {
        Err(PRIVILEGE_NOT_HELD)
    }
}
/// To say who somebody is takes being part of the system.
pub fn demand_system() -> Result<()> {
    demand(SE_TCB)
}
/// Whether the caller may give `t` to a process that runs, or to one it makes. To make one it is
/// enough that its process has the privilege, even off: the service manager does it as the user of
/// the service, to open the program as he would.
pub fn assignable(t: &Token, new: bool) -> Result<()> {
    if t.kind != 1 {
        return Err(BAD_TOKEN_TYPE);
    }
    let own = me().token.lock().clone();
    if t.is_kin(&own) || new && own.holds(SE_ASSIGN_PRIMARY) { Ok(()) } else { demand(SE_ASSIGN_PRIMARY) }
}

/// A token by pseudo-handle or a handle, which must have the rights `need`.
pub fn get(h: u64, need: u32) -> Result<Arc<Token>> {
    match h as i64 {
        -4 => Ok(me().token.lock().clone()),
        -5 => thread().token.lock().clone().ok_or(NO_TOKEN),
        -6 => Ok(effective()),
        _ => match ob::get_for(h, need)? {
            Object::Token(t) => Ok(t),
            _ => Err(OBJECT_TYPE_MISMATCH),
        },
    }
}

fn open_process(cx: &mut Cx, out: usize, flags: u32) -> Result<Status> {
    let p: Arc<Process> = super::process::target(cx.a(0), rights::process::QUERY_LIMITED)?;
    let t = p.token.lock().clone();
    let access = admit_to(&t, cx.d(1), &effective())?;
    cx.put(out, ob::create_as(Object::Token(t), None, access, flags)?.0);
    Ok(SUCCESS)
}
/// A token that the kernel gave to a thread becomes an object when it is first opened: the opener has
/// what he asks for, and the thread goes on with the one that he sees.
fn open_thread(cx: &mut Cx, out: usize, flags: u32) -> Result<Status> {
    let thread = super::thread::target(cx.a(0), rights::thread::QUERY_LIMITED)?;
    let t = thread.token.lock().clone().ok_or(NO_TOKEN)?;
    let as_process = cx.d(2) & 0xFF != 0;
    if t.kind == 2 && t.level == 0 {
        return Err(CANT_OPEN_ANONYMOUS);
    }
    let bare = t.kind == 2 && t.security.lock().is_none();
    let (t, access) = if bare {
        let new = t.copy(2, t.level);
        // Who may only look at who it is needs no protection.
        *new.security.lock() = Some(if t.level < IMPERSONATION { Arc::default() } else { of_token(&t) });
        let new = Arc::new(new);
        *thread.token.lock() = Some(new.clone());
        (new, spelled("Token", cx.d(1)))
    } else {
        let who = if as_process { me().token.lock().clone() } else { effective() };
        let access = admit_to(&t, cx.d(1), &who)?;
        (t, access)
    };
    cx.put(out, ob::create_as(Object::Token(t), None, access, flags)?.0);
    Ok(SUCCESS)
}
/// A handle to a token that the caller has made, with the descriptor that he gives or one by what
/// he is himself.
fn publish(t: Token, access: u32, a: &Attributes) -> Result<u64> {
    *t.security.lock() = Some(of_subject("Token", a.security, &effective(), 0));
    Ok(ob::create_as(Object::Token(t.into()), None, access, a.handle())?.0)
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

/// TOKEN_GROUPS_AND_PRIVILEGES: the user and the groups, the SIDs it is restricted to, the
/// privileges; each with its count, its size in bytes and where it is.
fn whole(buf: u64, sids: &[(Sid, u32)], to: &[(Sid, u32)], privileges: &[(u32, u32)], logon: u64) -> Blob {
    const HEAD: u64 = 0x38;
    let list = groups(Blob::default(), buf + HEAD, sids).0;
    let behind = buf + HEAD + list.len() as u64;
    let to_list = groups(Blob::default(), behind, to).0;
    let rights = privileges.iter().fold(Blob::default(), |b, p| b.d(p.0).d(0).d(p.1)).0;
    let b = Blob::default().d(sids.len() as u32).d(list.len() as u32).q(buf + HEAD);
    let b = b.d(to.len() as u32).d(to_list.len() as u32).q(if to.is_empty() { 0 } else { behind });
    let b = b.d(privileges.len() as u32).d(rights.len() as u32).q(behind + to_list.len() as u64);
    Blob([b.q(logon).0, list, to_list, rights].concat())
}

fn query(cx: &mut Cx) -> Result<Status> {
    let need = if cx.d(1) == 7 { right::QUERY_SOURCE } else { right::QUERY };
    let t = get(cx.a(0), need)?;
    let (class, buf, len, ret) = (cx.d(1), cx.a(2), cx.d(3), cx.a(4));
    if class == 19 {
        return query_linked(&t, buf, len, ret);
    }
    let b = information(&t, class, buf)?;
    put(ret, b.len() as u32);
    if (len as usize) < b.len() {
        return Err(BUFFER_TOO_SMALL);
    }
    reply(buf, len, 0, &b)
}

/// Opens the other token of the user. Only who is part of the system may act with it.
fn query_linked(t: &Token, buf: u64, len: u32, ret: u64) -> Result<Status> {
    const IDENTIFICATION: u32 = 1;
    let (other, _) = t.linked().ok_or(NO_SUCH_LOGON_SESSION)?;
    put(ret, 8u32);
    if len < 8 {
        return Err(BUFFER_TOO_SMALL);
    }
    let new = if effective().has(SE_TCB) { other.copy(1, 0) } else { other.copy(2, IDENTIFICATION) };
    put(buf, ob::create(Object::Token(new.into()), None, 0xF_01FF).0);
    Ok(SUCCESS)
}

/// A class of information about a token, with pointers for it to be at `buf`.
pub fn information(t: &Token, class: u32, buf: u64) -> Result<Vec<u8>> {
    let s = t.state.lock().clone();
    let b = Blob::default();
    let level = sid(16, &[s.integrity()]);
    let pointed = |sid: &[u8]| {
        let mut b = Blob::default().q(buf + 8);
        b.0.extend(sid);
        b
    };
    let b = match class {
        1 => groups(b, buf, &[(t.user.clone(), t.user_attributes())]),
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
        11 => groups(b.d(t.restricted.len() as u32).d(0), buf, &t.restricted),
        12 => b.d(s.session),
        13 => {
            let all = [&[(t.user.clone(), t.user_attributes())], &s.groups[..]].concat();
            whole(buf, &all, &t.restricted, &s.privileges, t.logon)
        }
        15 => b.d((t.marks & INERT != 0).into()),
        26 => b.d(s.ui_access.into()),
        // Virtualisation.
        23 | 24 | 42 | 46..=48 => b.d(0),
        40 => b.d(t.is_restricted().into()),
        17 => b.q(t.origin.load(Relaxed)),
        // Elevation type: the only token of the user, the one with all rights, the limited one.
        18 => b.d(t.linked().map_or(1, |(_, full)| if full { 3 } else { 2 })),
        20 => b.d(t.is_elevated().into()),
        21 => b.d((t.marks & FILTERED != 0).into()),
        25 => groups(b, buf, &[(level, LABEL)]),
        27 => b.d(1),
        // The SID of the logon, which only tokens of those who have logged on hold.
        28 => {
            const LOGON_ID: u32 = 0xC000_0000;
            let of: Vec<_> = s.groups.iter().filter(|g| g.1 & LOGON_ID == LOGON_ID).cloned().collect();
            if of.is_empty() {
                return Err(NOT_FOUND);
            }
            groups(b.d(of.len() as u32).d(0), buf, &of)
        }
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
        39 => claims::write(&s.claims.iter().collect::<Vec<_>>(), buf),
        // Claims of the user and the device: none. Whether what is denied is only noted: no.
        33 | 34 => b.w(1).w(0).d(0).q(0),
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
    demand(SE_CREATE_TOKEN)?;
    if !(1..=2).contains(&cx.d(3)) {
        return Err(BAD_TOKEN_TYPE);
    }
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
    let groups = distinct(read_groups(cx.a(7)), &user)?;
    let group = unsafe { read_sid(vm::read(cx.a(last + 1))) };
    let t = Token {
        id: new_luid(),
        logon: cx.at(4)?,
        user,
        state: Mutex::new(State { groups, privileges, session: 0, owner, group, dacl, claims: vec![], ui_access: false, children: Default::default() }),
        kind: cx.d(3),
        level: 2,
        source: cx.at(last + 3)?,
        trust: 0,
        package: None,
        restricted: vec![],
        marks: 0,
        parent: 0,
        origin: AtomicU64::new(0),
        security: Mutex::new(None),
    };
    cx.put(0, publish(t, cx.d(1), &Attributes::read(cx.a(2)))?);
    Ok(SUCCESS)
}

/// A token for a process in an app container: new token, token, access, attributes, package,
/// number of capabilities, capabilities, number of handles, handles.
fn confine(cx: &mut Cx) -> Result<Status> {
    const LOW: u32 = 0x1000;
    let (t, sid) = (get(cx.a(1), right::DUPLICATE)?, read_sid(cx.a(4)));
    // S-1-15-2 with at least one more part.
    if sid.len() < 16 || sid[7] != 15 || sid[8] != 2 || t.package.is_some() {
        return Err(INVALID_PARAMETER);
    }
    let at = cx.a(6);
    let capabilities = (0..u64::from(cx.d(5)))
        .map(|i| unsafe { (read_sid(vm::read(at + 16 * i)), vm::read(at + 8 + 16 * i)) })
        .collect();
    // The directories for the names of its objects, which are to last.
    let keep = unsafe { vm::elements::<u64>(cx.a(8), cx.d(7) as usize) };
    let number = {
        let mut t = ob::tables();
        let keep = keep.into_iter().map(|h| t.find(h, NONE)).collect::<Result<Vec<_>>>()?;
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
    let new = Token { package: Some(Package { sid: sid.clone(), number, capabilities }), ..t.copy(t.kind, t.level) };
    {
        // What the app makes is the app's too, such as its own process.
        let mut s = new.state.lock();
        s.set_integrity(LOW);
        s.dacl = super::security::with(&s.dacl, &sid, 1 << 28);
    }
    cx.put(0, publish(new, cx.d(2), &Attributes::read(cx.a(3)))?);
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
        let need = if cx.d(1) == 12 { right::ADJUST_DEFAULT | right::ADJUST_SESSION } else { right::ADJUST_DEFAULT };
        let t = get(cx.a(0), need)?;
        let v = match cx.d(3) {
            0..4 => 0,
            4..8 => u64::from(cx.at::<u32>(2)?),
            _ => cx.at(2)?,
        };
        // The session, the audit policy, the origin, the linked token, access to the windows of
        // others, the policy for integrity.
        if matches!(cx.d(1), 12 | 14 | 17 | 19 | 26 | 27) {
            demand_system()?;
        }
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
                let level = u32::from_le_bytes(*s.last_chunk::<4>().ok_or(INVALID_PARAMETER)?);
                if level > t.state.lock().integrity() {
                    demand_system()?;
                }
                t.state.lock().set_integrity(level);
            }
            17 => t.origin.store(v, Relaxed),
            26 if cx.d(3) != 4 => return Err(INFO_LENGTH_MISMATCH),
            26 => t.state.lock().ui_access = v as u32 != 0,
            19 if v == 0 => return Err(INFO_LENGTH_MISMATCH),
            19 => t.link(&*get(v, NONE)?)?,
            39 if cx.d(3) < 16 || cx.a(2) == 0 => return Err(INFO_LENGTH_MISMATCH),
            39 => {
                let (anew, changes) = claims::read(cx.a(2))?;
                if !effective().has(SE_TCB) {
                    return Err(PRIVILEGE_NOT_HELD);
                }
                let mut s = t.state.lock();
                s.claims = claims::change(if anew { &[] } else { &s.claims }, changes)?;
            }
            c => note!("token class {c} is ignored"),
        }
        Ok(SUCCESS)
    }),
    ("NtQuerySecurityAttributesToken", |cx| {
        let (t, buf, len) = (get(cx.a(0), right::QUERY)?, cx.a(3), cx.d(4));
        let names = claims::names(cx.a(1), cx.d(2))?;
        let s = t.state.lock().clone();
        // All that are asked for must be there, unless the token has none of any name.
        let all: Vec<&Claim> = if names.is_empty() || s.claims.is_empty() {
            s.claims.iter().collect()
        } else {
            names.iter().map(|n| s.claims.iter().find(|c| c.is(n)).ok_or(NOT_FOUND)).collect::<Result<_>>()?
        };
        reply(buf, len, cx.a(5), &claims::write(&all, buf).0).map_err(|_| BUFFER_TOO_SMALL)
    }),
    ("NtAdjustPrivilegesToken", |cx| {
        const ENABLED: u32 = 2;
        const REMOVED: u32 = 4;
        let need = right::ADJUST_PRIVILEGES | if cx.a(4) != 0 { right::QUERY } else { NONE };
        let t = get(cx.a(0), need)?;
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
            match s.privileges.iter().position(|x| x.0 == p) {
                // For good.
                Some(i) if a & REMOVED != 0 => _ = s.privileges.remove(i),
                Some(i) => {
                    let x = &mut s.privileges[i];
                    if (x.1 ^ a) & ENABLED != 0 {
                        old.push(*x);
                    }
                    x.1 = x.1 & !ENABLED | a & ENABLED;
                }
                None => missing = a & REMOVED == 0 || missing,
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
        let need = right::ADJUST_GROUPS | if cx.a(4) != 0 { right::QUERY } else { NONE };
        let t = get(cx.a(0), need)?;
        let mut s = t.state.lock();
        let changes = if cx.d(1) & 0xFF != 0 {
            s.groups.iter().map(|g| (g.0.clone(), if g.1 & DEFAULT != 0 { ENABLED } else { 0 })).collect()
        } else {
            read_groups(cx.a(2))
        };
        let (mut old, mut missing) = (vec![], false);
        let denies = |x: &(Sid, u32)| s.groups.iter().any(|g| g.0 == x.0 && g.1 & DENY_ONLY != 0);
        if changes.iter().any(|x| x.1 & ENABLED != 0 && denies(x)) {
            return Err(CANT_ENABLE_DENY_ONLY);
        }
        for (sid, a) in changes {
            match s.groups.iter_mut().find(|g| g.0 == sid) {
                Some(g) if (g.1 ^ a) & ENABLED != 0 && g.1 & MANDATORY == 0 && !is_label(g) => {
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
        let t = get(cx.a(0), right::QUERY)?;
        let (n, _all): (u32, u32) = cx.at(1)?;
        let ok = (0..u64::from(n)).all(|i| t.enabled(unsafe { vm::read(cx.a(1) + 8 + 12 * i) }));
        cx.put(2, u8::from(ok));
        Ok(SUCCESS)
    }),
    ("NtDuplicateToken", |cx| {
        let t = get(cx.a(0), right::DUPLICATE)?;
        let kind = cx.d(4);
        // The impersonation level is in the security quality of service.
        let qos: u64 = if cx.a(2) == 0 { 0 } else { unsafe { vm::read(cx.a(2) + 40) } };
        let level = if qos == 0 { t.level } else { unsafe { vm::read(qos + 4) } };
        // From one to impersonate with comes none that is good for more.
        let least = if kind == 1 { IMPERSONATION } else { level };
        match kind {
            1 | 2 if level > 3 || t.at_most(least) < least => return Err(BAD_IMPERSONATION_LEVEL),
            1 | 2 => {}
            _ => return Err(INVALID_PARAMETER),
        }
        let new = t.copy(kind, level);
        // Without any rights wanted it gets those of the handle that there is.
        let access = match cx.d(1) {
            0 => ob::tables().handle(ob::holder(), cx.a(0)).map_or(right::QUERY | right::QUERY_SOURCE, |h| h.access),
            a => a,
        };
        cx.put(5, publish(new, access, &Attributes::read(cx.a(2)))?);
        Ok(SUCCESS)
    }),
    ("NtImpersonateThread", |cx| {
        let (server, client) = (
            super::thread::target(cx.a(0), rights::thread::IMPERSONATE)?,
            super::thread::target(cx.a(1), rights::thread::DIRECT_IMPERSONATION)?,
        );
        // SECURITY_QUALITY_OF_SERVICE: length, level
        let level: u32 = unsafe { vm::read(cx.a(2) + 4) };
        let token = client.token.lock().clone();
        let token = match token {
            Some(t) => t.copy(2, t.at_most(level)),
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
        // token, flags, SIDs to disable, privileges to remove, SIDs to restrict to, new token
        let t = get(cx.a(0), right::DUPLICATE)?;
        let sids = |p| read_groups(p).into_iter().map(|g| g.0).collect::<Vec<_>>();
        let remove = match cx.a(3) {
            0 => vec![],
            p => unsafe { (0..u64::from(vm::read::<u32>(p))).map(|i| vm::read(p + 4 + 12 * i)).collect() },
        };
        let new = t.filter(cx.d(1), &sids(cx.a(2)), &remove, sids(cx.a(4)))?;
        note!("filtered with {:#x}", cx.d(1));
        cx.put(5, publish(new, 0xF_01FF, &Attributes::read(0))?);
        Ok(SUCCESS)
    }),
    ("NtCreateToken", |cx| create(cx, 9)),
    ("NtCreateTokenEx", |cx| create(cx, 13)),
    ("NtCompareTokens", |cx| {
        let same = get(cx.a(0), right::QUERY)?.equals(&*get(cx.a(1), right::QUERY)?);
        cx.put(2, u8::from(same));
        Ok(SUCCESS)
    }),
    ("NtImpersonateAnonymousToken", |cx| {
        let t = super::thread::target(cx.a(0), rights::thread::IMPERSONATE)?;
        // Who is confined does not get out of it this way.
        if !effective().restricted.is_empty() {
            return Err(ACCESS_DENIED);
        }
        let session = me().token.lock().state.lock().session;
        t.impersonate(Some(Token::anonymous(session).into()));
        Ok(SUCCESS)
    }),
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
        let b = whole(0x1000, &sids, &[], &[(20, 2)], 0x3E7).0;
        let d = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
        // Two entries of 16 bytes and two SIDs of 12.
        assert_eq!((d(0), d(4), d(8)), (2, 56, 0x1038));
        assert_eq!((d(0x10), d(0x20), d(0x24), d(0x28), d(0x30)), (0, 1, 12, 0x1070, 0x3E7));
        assert_eq!((d(0x38), d(0x48), d(0x50)), (0x1058, 0x1064, 7));
        assert_eq!((&b[0x58..0x64], &b[0x70..]), (&sids[0].0[..], &[20, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0][..]));
    }
    #[test]
    fn a_limited_user_keeps_administrators_only_to_deny() {
        let (user, admins, users) = (sid(5, &[21, 1, 2, 3, 1001]), sid(5, &[32, 544]), sid(5, &[32, 545]));
        let t = Token { user: user.clone(), ..Token::system() };
        t.state.lock().groups = vec![(admins.clone(), 0xF), (users.clone(), 7)];
        assert!(t.is_elevated());
        let new = t.filter(4, &[], &[], vec![]).unwrap();
        let s = new.state.lock().clone();
        assert_eq!(s.groups, [(admins, 0x10), (users.clone(), 7)]);
        assert_eq!(s.privileges.iter().map(|p| p.0).collect::<Vec<_>>(), [19, 23, 25, 33, 34]);
        // Who asks for the token sets its level.
        assert_eq!(s.integrity(), t.state.lock().integrity());
        assert_eq!((s.owner, new.marks & FILTERED), (user, FILTERED));
        assert!(!new.is_elevated() && !t.equals(&new) && new.equals(&new.copy(2, 1)));
        // Without such a group only the strongest privileges go.
        t.state.lock().groups = vec![(users, 7)];
        let s = t.filter(4, &[], &[], vec![]).unwrap().state.lock().clone();
        assert!(s.privileges.iter().all(|p| !among(ELEVATING, p.0)) && s.privileges.len() == 21);
    }

    #[test]
    fn groups_of_a_new_token_are_distinct() {
        // As Windows 11 answers.
        let (user, users, all) = (sid(5, &[21, 1, 2, 3, 1000]), sid(5, &[32, 545]), sid(1, &[0]));
        let label = (sid(16, &[0x2000]), LABEL);
        let of = |g: &[(&Sid, u32)]| distinct(g.iter().map(|g| (g.0.clone(), g.1)).collect(), &user);
        let all_of_it = [(&user, 7), (&users, 7), (&label.0, LABEL), (&users, 0xF), (&all, 7)];
        assert_eq!(of(&all_of_it), Ok(vec![(all.clone(), 7), (users.clone(), 7), label.clone()]));
        assert_eq!(of(&[(&users, 0), (&all, 7), (&users, 0xF)]), Ok(vec![(users.clone(), 0), (all.clone(), 7)]));
        assert_eq!(of(&[(&label.0, LABEL), (&users, 7), (&label.0, LABEL)]), Err(INVALID_PARAMETER));
        // A label without all of its marks is none, and a level that is set goes where the label is.
        let mut s = Token::system().state.lock().clone();
        s.groups = vec![(sid(16, &[0x3000]), 0x20), (users.clone(), 7)];
        assert_eq!(s.integrity(), 0);
        s.groups = vec![label, (users, 7)];
        s.set_integrity(0x3000);
        assert_eq!((s.integrity(), &s.groups[0], s.groups.len()), (0x3000, &(sid(16, &[0x3000]), LABEL), 2));
    }

    fn of_user(logon: u64, integrity: u32) -> Token {
        let t = Token { user: sid(5, &[21, 1, 2, 3, 1001]), logon, ..Token::system() };
        let mut s = t.state.lock();
        s.set_integrity(integrity);
        s.privileges = vec![(23, 3)];
        drop(s);
        t
    }
    #[test]
    fn a_process_starts_others_with_tokens_of_its_own() {
        let (system, user) = (Token::system(), of_user(77, 0x2000));
        assert!(!system.is_kin(&user) && !user.is_kin(&system) && !of_user(78, 0x2000).is_kin(&user));
        assert!(user.copy(1, 0).is_kin(&user));
        // Fewer rights may be given away, but not got back.
        let less = user.filter(1, &[], &[], vec![]).unwrap();
        assert!(less.is_kin(&user) && less.copy(1, 0).is_kin(&user) && less.copy(1, 0).is_kin(&less));
        assert!(!user.is_kin(&less));
    }
    #[test]
    fn who_may_not_act_as_somebody_only_learns_who_that_is() {
        let level = |t: &Token, own: &Token| Arc::new(t.copy(2, 2)).lent(own).level;
        let (system, user) = (Token::system(), of_user(77, 0x2000));
        assert_eq!((level(&user, &system), level(&system, &user), level(&user, &user)), (2, 1, 2));
        assert_eq!(level(&Token::anonymous(1), &user), 2);
        // The same user with more rights, or with fewer.
        let (more, less) = (of_user(78, 0x3000), user.filter(0, &[], &[], vec![sid(1, &[0])]).unwrap());
        assert_eq!((level(&more, &user), level(&user, &more)), (1, 2));
        assert_eq!((level(&user, &less), level(&less, &user), level(&less, &less)), (1, 2, 2));
        // One whose logon the process has asked for.
        system.origin.store(77, Relaxed);
        assert_eq!(level(&system, &user), 2);
    }
    #[test]
    fn a_token_to_look_at_has_no_privileges() {
        let t = Token::system();
        assert!(t.has(SE_TCB) && t.copy(2, 2).has(SE_TCB) && !t.copy(2, 1).has(SE_TCB));
        assert_eq!((t.at_most(3), t.copy(2, 1).at_most(3), t.copy(2, 3).at_most(1)), (3, 1, 1));
    }

    #[test]
    fn the_sid_of_a_logon_comes_as_a_group() {
        let (users, logon) = (sid(5, &[32, 545]), sid(5, &[5, 0, 77]));
        let t = Token::system();
        t.state.lock().groups = vec![(users.clone(), 7)];
        assert_eq!(information(&t, 28, 0x1000).err(), Some(NOT_FOUND));
        t.state.lock().groups = vec![(users, 7), (logon.clone(), 0xC000_0007)];
        let b = information(&t, 28, 0x1000).unwrap();
        // A count, an entry of 16 bytes that points behind itself, and the SID.
        assert_eq!((&b[..4], &b[8..16], &b[16..20]), (&[1, 0, 0, 0][..], &0x1018u64.to_le_bytes()[..], &[7, 0, 0, 0xC0][..]));
        assert_eq!(b[24..], logon[..]);
    }

    #[test]
    fn restrictions_only_grow() {
        let (a, b) = (sid(1, &[0]), sid(5, &[33]));
        let t = Token::system();
        let one = t.filter(8, &[], &[20], vec![a.clone(), b.clone()]).unwrap();
        assert_eq!((one.restricted.len(), one.state.lock().privileges.len()), (2, 30));
        assert!(one.only_writes_restricted() && one.filter(8, &[], &[], vec![]).is_err());
        assert!(one.is_kin(&t) && !t.is_kin(&one));
        let two = one.filter(1, &[t.user.clone()], &[], vec![b.clone()]).unwrap();
        assert_eq!(two.restricted, [(b, 7)]);
        assert!(!two.user_enabled());
        assert_eq!(two.state.lock().privileges, [(23, 3)]);
    }
}

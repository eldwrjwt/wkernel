//! Security descriptors of objects: what they were made with, what they inherit from the
//! directory they are in, and what is asked and set later.
use super::{
    Attributes, Blob, Cx, Handler, rights,
    access::{MAXIMUM_ALLOWED, Mapping, specific},
    reply,
    token::{Sid, Token, effective, read_sid, sid},
};
use crate::{
    ob::{Handle, ObjId, Object, Tables, tables},
    status::*,
    vm,
};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering::Relaxed},
};

const DACL_PRESENT: u16 = 4;
const SACL_PRESENT: u16 = 0x10;
const SELF_RELATIVE: u16 = 0x8000;

// Flags of access control entries.
const OBJECT_INHERIT: u8 = 1;
const CONTAINER_INHERIT: u8 = 2;
const NO_PROPAGATE: u8 = 4;
const INHERIT_ONLY: u8 = 8;
const INHERITED: u8 = 0x10;

/// The parts of a security descriptor; an ACL without bytes is a null one.
#[derive(Clone, Default)]
pub struct Descriptor {
    pub owner: Sid,
    pub group: Sid,
    pub dacl: Option<Vec<u8>>,
    pub sacl: Option<Vec<u8>>,
    /// Control bits besides those that say what is there.
    pub control: u16,
}

unsafe fn read_acl(p: u64) -> Vec<u8> {
    if p == 0 {
        return vec![];
    }
    unsafe { vm::bytes(p, vm::read::<u16>(p + 2) as usize) }
}

/// Entries of an ACL: type, flags, everything from the mask on.
fn entries(acl: &[u8]) -> Vec<(u8, u8, &[u8])> {
    let mut v = vec![];
    let mut rest = acl.get(8..).unwrap_or_default();
    while let [kind, flags, a, b, ..] = *rest {
        let n = u16::from_le_bytes([a, b]) as usize;
        if n < 8 || n > rest.len() {
            break;
        }
        v.push((kind, flags, &rest[4..n]));
        rest = &rest[n..];
    }
    v
}
pub fn acl(revision: u8, entries: &[(u8, u8, Vec<u8>)]) -> Vec<u8> {
    let size = 8 + entries.iter().map(|e| 4 + e.2.len()).sum::<usize>();
    let mut b = Blob::default().b(revision).b(0).w(size as u16).w(entries.len() as u16).w(0);
    for (kind, flags, body) in entries {
        b = b.b(*kind).b(*flags).w(4 + body.len() as u16);
        b.0.extend(body);
    }
    b.0
}

/// The list with one more entry, which grants `mask` to `who`. One that restricts nobody stays.
pub fn with(list: &[u8], who: &Sid, mask: u32) -> Vec<u8> {
    if list.is_empty() {
        return vec![];
    }
    let one = Blob::default().d(mask).0.into_iter().chain(who.iter().copied()).collect();
    let all = entries(list).into_iter().map(|(k, f, b)| (k, f, b.to_vec())).chain([(0, 0, one)]);
    acl(list[0], &all.collect::<Vec<_>>())
}

/// GENERIC_MAPPING of a kind of object.
pub fn mapping(kind: &str) -> Mapping {
    match kind {
        "Directory" => [0x2_0003, 0x2_000C, 0x2_0003, 0xF_000F],
        "SymbolicLink" => [0x2_0001, 0x2_0000, 0x2_0001, 0xF_0001],
        "Token" => [0x2_001A, 0x2_01E0, 0x2_0005, 0xF_01FF],
        "Job" => [0x2_0004, 0x2_000B, 0x12_0000, 0x1F_003F],
        "Process" => [0x2_0410, 0x2_0BEA, 0x12_1001, 0x1F_FFFF],
        "Thread" => [0x2_0048, 0x2_0437, 0x12_1800, 0x1F_FFFF],
        "Session" => [0x2_0001, 0x2_0002, 0x12_0001, 0xF_0003],
        "ProcessStateChange" | "ThreadStateChange" => [0x2_0000, 0x2_0001, 0x2_0001, 0xF_0001],
        "DebugObject" => [0x2_0001, 0x2_0002, 0x12_0000, 0x1F_000F],
        "Event" | "Semaphore" | "IoCompletion" | "Timer" | "IRTimer" | "Partition" => {
            [0x2_0001, 0x2_0002, 0x12_0000, 0x1F_0003]
        }
        "Mutant" => [0x2_0001, 0x2_0000, 0x12_0000, 0x1F_0001],
        "KeyedEvent" | "Composition" | "RawInputManager" | "ActivationObject" | "UserApcReserve"
        | "IoCompletionReserve" => [0x2_0001, 0x2_0002, 0x2_0000, 0xF_0003],
        "WaitCompletionPacket" => [0x2_0001, 0x2_0001, 0x2_0001, 0xF_0001],
        "TpWorkerFactory" => [0x2_0008, 0x2_0004, 0x2_0003, 0xF_00FF],
        "WindowStation" => [0x2_0303, 0x2_001C, 0x2_0060, 0xF_037F],
        "Desktop" => [0x2_0041, 0x2_00BE, 0x2_0100, 0xF_01FF],
        "Section" => [0x2_0005, 0x2_0002, 0x2_0008, 0xF_001F],
        "ALPC Port" | "FilterConnectionPort" => [0x2_0001, 0x1_0001, 0, 0x1F_0001],
        "Key" => [0x2_0019, 0x2_0006, 0x2_0039, 0xF_003F],
        "File" | "Device" | "Driver" => [0x12_0089, 0x12_0116, 0x12_00A0, 0x1F_01FF],
        "TmTm" => [0x2_0001, 0x2_001E, 0x2_0000, 0xF_003F],
        "TmTx" => [0x12_0001, 0x12_003E, 0x12_0018, 0x1F_007F],
        "TmRm" => [0x12_0001, 0x12_007E, 0x12_005C, 0x1F_007F],
        "TmEn" => [0x2_0001, 0x2_001E, 0x2_001C, 0xF_001F],
        "RegistryTransaction" => [0x12_0001, 0x12_003E, 0x12_0018, 0x1F_003F],
        "WmiGuid" => [1, 2, 0x10, 0x12_1FFF],
        "EtwRegistration" | "EtwConsumer" => [0x2_000D, 0x2_0062, 0x2_1E90, 0x2_1EFF],
        "PcwObject" => [1, 2, 0, 0xF_0003],
        "ActivityReference" | "PowerRequest" => [0x2_0000, 0x2_0000, 0x2_0000, 0x1F_0000],
        _ => [0x2_0000, 0x2_0000, 0x2_0000, 0x1F_FFFF],
    }
}
/// The rights that `access` stands for, without generic ones. Who may ask or set everything about
/// a process or a thread may also do so for the harmless part.
pub fn spelled(kind: &str, access: u32) -> u32 {
    let mut a = access;
    if access & (0xF000_0000 | MAXIMUM_ALLOWED) != 0 {
        let map = mapping(kind);
        a = specific(access & !MAXIMUM_ALLOWED, &map) | if access & MAXIMUM_ALLOWED != 0 { map[3] } else { 0 };
    }
    let implied: &[(u32, u32)] = match kind {
        "Process" => &[(0x400, 0x1000), (0x200, 0x2000)],
        "Thread" => &[(0x40, 0x800), (0x20, 0x400), (2, 0x1000)],
        _ => &[],
    };
    implied.iter().filter(|(more, _)| a & more != 0).fold(a, |a, (_, less)| a | less)
}
/// Replaces the generic rights in an entry.
fn map(body: &mut [u8], kind: &str) {
    let Some(m) = body.first_chunk_mut::<4>() else { return };
    let mapped = specific(u32::from_le_bytes(*m), &mapping(kind));
    *m = mapped.to_le_bytes();
}

impl Descriptor {
    /// # Safety
    /// `p` must be a security descriptor of the guest.
    pub unsafe fn read(p: u64) -> Self {
        unsafe {
            let control: u16 = vm::read(p + 2);
            let part = |i: u64| match control & SELF_RELATIVE {
                0 => vm::read::<u64>(p + 8 + 8 * i),
                _ => match vm::read::<u32>(p + 4 + 4 * i) {
                    0 => 0,
                    n => p + u64::from(n),
                },
            };
            Descriptor {
                owner: read_sid(part(0)),
                group: read_sid(part(1)),
                sacl: (control & SACL_PRESENT != 0).then(|| read_acl(part(2))),
                dacl: (control & DACL_PRESENT != 0).then(|| read_acl(part(3))),
                control: control & !(SELF_RELATIVE | SACL_PRESENT | DACL_PRESENT),
            }
        }
    }

    /// The self-relative form with the parts that `info` asks for.
    pub fn write(&self, info: u32) -> Vec<u8> {
        let empty = vec![];
        let sid = |bit, s| if info & bit != 0 { s } else { &empty };
        let list = |bits, l: &Option<Vec<u8>>| if info & bits != 0 { l.clone() } else { None };
        let (dacl, sacl) = (list(4, &self.dacl), list(0x1F8, &self.sacl));
        let mut control = self.control | SELF_RELATIVE;
        if dacl.is_some() {
            control |= DACL_PRESENT;
        }
        if sacl.is_some() {
            control |= SACL_PRESENT;
        }
        let parts = [sid(1, &self.owner), sid(2, &self.group), &sacl.unwrap_or_default(), &dacl.unwrap_or_default()];
        let mut b = Blob::default().b(1).b(0).w(control);
        let mut at = 20;
        for p in parts {
            b = b.d(if p.is_empty() { 0 } else { at });
            at += p.len() as u32;
        }
        for p in parts {
            b.0.extend(p);
        }
        b.0
    }

    /// The entries of this DACL that go to something made inside of the object.
    fn inherited(&self, container: bool, kind: &str, owner: &Sid, group: &Sid) -> Option<Vec<u8>> {
        let dacl = self.dacl.as_ref()?;
        let mut out = vec![];
        for (ace, flags, body) in entries(dacl) {
            let keep = flags & (OBJECT_INHERIT | CONTAINER_INHERIT);
            let effective = flags & if container { CONTAINER_INHERIT } else { OBJECT_INHERIT } != 0;
            if effective {
                let mut b = body.to_vec();
                map(&mut b, kind);
                for (creator, real) in [(sid(3, &[0]), owner), (sid(3, &[1]), group)] {
                    if b[4..] == creator {
                        b.truncate(4);
                        b.extend(real);
                    }
                }
                out.push((ace, INHERITED, b));
            }
            // What is made inside of a container in turn gets the entry as it was.
            if container && keep != 0 && flags & NO_PROPAGATE == 0 {
                out.push((ace, keep | INHERIT_ONLY | INHERITED, body.to_vec()));
            }
        }
        (!out.is_empty()).then(|| acl(dacl[0], &out))
    }
}

/// The label of something that `token` makes, if it gets one by itself. Processes, threads and tokens
/// always do, that of `level`, and the first two are not to be read from below either.
fn label(kind: &str, token: &Token, level: u32) -> Option<Vec<u8>> {
    const MEDIUM: u32 = 0x2000;
    const LABEL: u8 = 0x11;
    const NO_WRITE_UP: u32 = 1;
    const NO_READ_UP: u32 = 2;
    let own = token.state.lock().integrity;
    let (level, policy) = match kind {
        "Process" | "Thread" => (level, NO_WRITE_UP | NO_READ_UP),
        "Token" => (level, NO_WRITE_UP),
        _ if own < MEDIUM => (own, NO_WRITE_UP),
        _ => return None,
    };
    Some(acl(2, &[(LABEL, 0, Blob::default().d(policy).0.into_iter().chain(sid(16, &[level])).collect())]))
}

/// The descriptor of something new: `d` is what its maker gave, `parent` what the directory has
/// that it is in.
fn complete(mut d: Descriptor, kind: &str, parent: Option<&Descriptor>, token: &Token, level: u32) -> Descriptor {
    if !d.sacl.as_ref().is_some_and(|s| entries(s).iter().any(|e| e.0 == 0x11))
        && let Some(l) = label(kind, token, level)
    {
        d.sacl = Some(match d.sacl {
            Some(s) if !s.is_empty() => {
                let all: Vec<_> = entries(&s).into_iter().chain(entries(&l)).map(|(k, f, b)| (k, f, b.to_vec())).collect();
                acl(s[0], &all)
            }
            _ => l,
        });
    }
    let s = token.state.lock();
    if d.owner.is_empty() {
        d.owner = s.owner.clone();
    }
    if d.group.is_empty() {
        d.group = s.group.clone();
    }
    // Generic rights stand for those of the kind, but not where they are only inherited.
    let mapped = |l: &[u8]| {
        let all = entries(l).into_iter().map(|(ace, flags, body)| {
            let mut b = body.to_vec();
            if flags & INHERIT_ONLY == 0 {
                map(&mut b, kind);
            }
            (ace, flags, b)
        });
        acl(l[0], &all.collect::<Vec<_>>())
    };
    d.dacl = Some(match &d.dacl {
        Some(l) if l.is_empty() => vec![],
        Some(l) => mapped(l),
        None => parent.and_then(|p| p.inherited(kind == "Directory", kind, &d.owner, &d.group)).unwrap_or_else(|| mapped(&s.dacl)),
    });
    d
}

/// The descriptor of a process, a thread or a token that `token` makes, unless it is given one by
/// the attributes. `level` is the integrity of who the new one is.
pub fn of_subject(kind: &str, given: u64, token: &Token, level: u32) -> Arc<Descriptor> {
    let d = if given == 0 { Descriptor::default() } else { unsafe { Descriptor::read(given) } };
    complete(d, kind, None, token, level).into()
}

/// Gives a new object its descriptor, from the attributes it is made with or the directory it
/// is in. Without either it has none, which stands for the defaults of a token.
pub fn assign(handle: u64, a: &Attributes, name: Option<&str>) -> Result<()> {
    let mut t = tables();
    let id = t.handle(crate::ob::holder(), handle)?.id;
    let parent = name
        .and_then(|n| n.rsplit_once('\\'))
        .and_then(|(p, _)| t.lookup(&t.follow(if p.is_empty() { r"\" } else { p }, true)))
        .and_then(|p| t.security(p).clone());
    if a.security == 0 && parent.is_none() {
        return Ok(());
    }
    let kind = t.object(id).kind();
    let d = if a.security == 0 { Descriptor::default() } else { unsafe { Descriptor::read(a.security) } };
    let d = complete(d, kind, parent.as_deref(), &effective(), 0);
    *t.security(id) = Some(Arc::new(d));
    Ok(())
}

/// What is refused; of the rest it is only told.
static HELD: AtomicU32 = AtomicU32::new(PROCESSES | RIGHTS);
const PROCESSES: u32 = 1;
const RIGHTS: u32 = 2;

/// `--refuse`: a list of what is refused to who may not have it: processes and threads, and calls by
/// handles without the right.
pub fn set_held(list: &str) {
    let bit = |k: &str| match k {
        "processes" => PROCESSES,
        "rights" => RIGHTS,
        "none" => 0,
        k => {
            eprintln!("wkernel: --refuse {k} is not known");
            0
        }
    };
    HELD.store(list.split(',').map(bit).fold(0, |a, b| a | b), Relaxed);
}

/// What a refusal comes to.
fn settle<T>(bit: u32, what: impl std::fmt::Display, instead: T, e: Status) -> Result<T> {
    if HELD.load(Relaxed) & bit != 0 {
        note!("refused: {what}: {e:#x}");
        return Err(e);
    }
    let t = effective();
    let user = super::access::text(&t.user);
    gap!("would be refused to {user} in {}: {what}: {e:#x}", crate::kernel::me().path);
    Ok(instead)
}

/// Whether the process that is protected by `other` has nothing to fear from one with `own`:
/// kind in bits 0-2, signer in bits 4-7.
fn dominates(own: u8, other: u8) -> bool {
    /// The core of the system: csrss works with every process, though it is only lightly protected.
    const SYSTEM: u8 = 6;
    own >> 4 >= SYSTEM || own & 7 >= other & 7 && own >> 4 >= other >> 4
}

/// What others may do to protected processes and threads, as documented for these.
fn allowed(t: &mut Tables, id: ObjId) -> u32 {
    const OF_PROCESS: u32 = 0x10_3801;
    const OF_THREAD: u32 = 0x10_1C02;
    let (protection, rest) = match t.object(id) {
        Object::Process(p) => (p.protection, OF_PROCESS),
        Object::Thread(x) => {
            let pid = x.pid;
            (t.processes.get(&pid).map_or(0, |p| p.protection), OF_THREAD)
        }
        _ => return !0,
    };
    if dominates(crate::kernel::me().protection, protection) { !0 } else { rest }
}

/// The rights to an object that `token` gets who wants it, by its descriptor. One without restricts
/// nothing.
fn judge(t: &mut Tables, id: ObjId, want: u32, token: &Token) -> Result<u32> {
    const SE_DEBUG: u32 = 20;
    const HIGH: u32 = 0x3000;
    let kind = t.object(id).kind();
    let map = mapping(kind);
    let all = spelled(kind, want);
    let subject = matches!(kind, "Process" | "Thread");
    let mut r = match t.security(id) {
        // The privilege is of no use to who is below high integrity.
        Some(_) if subject && token.has(SE_DEBUG) && token.state.lock().integrity >= HIGH => all,
        Some(d) => super::access::granted(d, token, want, &map)?,
        None => all,
    };
    let left = allowed(t, id);
    if specific(want & !MAXIMUM_ALLOWED, &map) & !left != 0 {
        return Err(ACCESS_DENIED);
    }
    r &= left;
    Ok(r)
}

/// The rights of a handle to an object that the caller opens. The kernel's own code may do
/// anything.
pub fn admit(t: &mut Tables, id: ObjId, want: u32) -> Result<u32> {
    if crate::km::is_caller() {
        return Ok(want);
    }
    judge(t, id, want, &effective()).or_else(|e| {
        let what = match t.object(id) {
            Object::Process(p) => format!("process {} {}", p.pid, p.path),
            Object::Thread(x) => format!("thread {} of {}", x.tid, x.pid),
            o => o.kind().into(),
        };
        settle(PROCESSES, format_args!("{what} for {want:#x}"), want, e)
    })
}

/// A call by a handle that lacks a right for it.
#[cold]
pub fn lacks(kind: &str, has: u32, need: u32) -> Result<()> {
    if crate::km::is_caller() {
        return Ok(());
    }
    settle(RIGHTS, format_args!("a handle to a {kind} with {has:#x} needs {need:#x}"), (), ACCESS_DENIED)
}

/// The rights of a copy of a handle. More than the handle has is for the object's descriptor to
/// grant.
pub fn widen(t: &mut Tables, from: &Handle, want: u32, token: &Token) -> Result<u32> {
    let map = mapping(t.object(from.id).kind());
    let spelled = specific(want, &map);
    if spelled & !specific(from.access, &map) == 0 { Ok(spelled) } else { judge(t, from.id, want, token) }
}

/// The object of a handle, or of a pseudo-handle of the calling process or thread.
fn object_of(t: &mut Tables, h: u64, need: u32) -> Result<ObjId> {
    let own = match h as i64 {
        -1 => crate::kernel::me().id.get(),
        -2 => crate::kernel::thread().id.get(),
        _ => return t.find(h, need),
    };
    own.copied().ok_or(INVALID_HANDLE)
}

/// The rights that it takes to see the parts of a descriptor that `info` names, or to set them.
fn to_see(info: u32) -> u32 {
    (if info & 0x17 != 0 { rights::READ_CONTROL } else { 0 }) | if info & 8 != 0 { rights::SYSTEM_SECURITY } else { 0 }
}
fn to_set(info: u32) -> u32 {
    (if info & 0x13 != 0 { rights::WRITE_OWNER } else { 0 })
        | (if info & 4 != 0 { rights::WRITE_DAC } else { 0 })
        | if info & 8 != 0 { rights::SYSTEM_SECURITY } else { 0 }
}

fn of(h: u64, need: u32) -> Result<Arc<Descriptor>> {
    let d = {
        let mut t = tables();
        let id = object_of(&mut t, h, need)?;
        t.security(id).clone()
    };
    Ok(d.unwrap_or_else(|| {
        let t = effective();
        let s = t.state.lock();
        Descriptor { owner: s.owner.clone(), group: s.group.clone(), dacl: Some(s.dacl.clone()), ..Default::default() }.into()
    }))
}

pub const TABLE: &[(&str, Handler)] = &[
    // The policy of code integrity: there is none, so that no value of it is set.
    ("NtQuerySecurityPolicy", |_| Err(NOT_FOUND)),
    // What was once found out about a signature is not kept with the file, so each who wants to
    // know verifies it.
    ("NtGetCachedSigningLevel", |_| Err(NOT_FOUND)),
    // Whether the first is at least the second.
    ("NtCompareSigningLevels", |cx: &mut Cx| {
        let (a, b) = (cx.a(0) as u8, cx.a(1) as u8);
        if a < 16 && b < 16 && a >= b { Ok(SUCCESS) } else { Err(INVALID_IMAGE_HASH) }
    }),
    ("NtSetCachedSigningLevel", |_| Err(NOT_SUPPORTED)),
    ("NtQuerySecurityObject", |cx: &mut Cx| {
        let d = of(cx.a(0), to_see(cx.d(1)))?.write(cx.d(1));
        cx.put(4, d.len() as u32);
        if (cx.d(3) as usize) < d.len() {
            return Err(BUFFER_TOO_SMALL);
        }
        reply(cx.a(2), cx.d(3), 0, &d)
    }),
    ("NtSetSecurityObject", |cx| {
        let (h, info) = (cx.a(0), cx.d(1));
        let new = unsafe { Descriptor::read(cx.a(2)) };
        let mut d = (*of(h, to_set(info))?).clone();
        if info & 1 != 0 {
            d.owner = new.owner;
        }
        if info & 2 != 0 {
            d.group = new.group;
        }
        if info & 4 != 0 {
            d.dacl = new.dacl;
        }
        if info & 0x1F8 != 0 {
            d.sacl = new.sacl;
        }
        let mut t = tables();
        let id = object_of(&mut t, h, rights::NONE)?;
        *t.security(id) = Some(Arc::new(d));
        Ok(SUCCESS)
    }),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_are_spelled_out() {
        assert_eq!(spelled("Event", 0x8000_0000), 0x2_0001);
        assert_eq!(spelled("Event", MAXIMUM_ALLOWED), 0x1F_0003);
        assert_eq!(spelled("Process", 0x400), 0x1400);
        assert_eq!(spelled("Thread", 0x62), 0x1C62);
        assert_eq!(spelled("Key", 0x62), 0x62);
    }

    #[test]
    fn a_process_is_its_users_and_labelled() {
        let user = Token::system();
        let d = of_subject("Process", 0, &user, 0x4000);
        // Generic rights of the token's list are those of a process.
        let list = entries(d.dacl.as_ref().unwrap()).iter().map(|e| e.2[..4].to_vec()).collect::<Vec<_>>();
        assert_eq!(list, [0x1F_FFFFu32.to_le_bytes(), 0x12_1411u32.to_le_bytes()]);
        let label = entries(d.sacl.as_ref().unwrap())[0];
        assert_eq!((label.0, &label.2[..4], &label.2[12..]), (0x11, &[3, 0, 0, 0][..], &0x4000u32.to_le_bytes()[..]));
        let may = |t: &Token, want| super::super::access::granted(&d, t, want, &mapping("Process"));
        assert_eq!(may(&user, 0x1F_FFFF), Ok(0x1F_FFFF));
        // Another user, and the same one with little trust: no more than what may be executed.
        let other = Token { user: sid(5, &[21, 1, 2, 3, 1001]), ..Token::system() };
        other.state.lock().groups.clear();
        assert_eq!(may(&other, 0x1000), Err(ACCESS_DENIED));
        user.state.lock().integrity = 0x1000;
        assert_eq!((may(&user, 0x1000), may(&user, 0x10), may(&user, 0x20)), (Ok(0x1000), Err(ACCESS_DENIED), Err(ACCESS_DENIED)));
    }

    #[test]
    fn a_list_gets_one_more_entry() {
        let t = Token::system();
        let old = t.state.lock().dacl.clone();
        let new = with(&old, &sid(15, &[2, 7]), 1 << 28);
        let (old, all) = (entries(&old), entries(&new));
        assert_eq!((old.len(), all.len(), &all[..2]), (2, 3, &old[..]));
        assert_eq!((all[2].2[..4].to_vec(), &all[2].2[4..]), (0x1000_0000u32.to_le_bytes().to_vec(), &sid(15, &[2, 7])[..]));
        assert!(with(&[], &sid(15, &[2, 7]), 1).is_empty());
    }

    #[test]
    fn what_low_ones_make_is_low() {
        let t = Token::system();
        assert!(complete(Descriptor::default(), "Event", None, &t, 0).sacl.is_none());
        t.state.lock().integrity = 0x1000;
        let d = complete(Descriptor::default(), "Event", None, &t, 0);
        assert_eq!(entries(d.sacl.as_ref().unwrap())[0].2[12..], 0x1000u32.to_le_bytes());
        // A label that is given stays alone.
        let d = complete((*of_subject("Process", 0, &t, 0x3000)).clone(), "Event", None, &t, 0);
        assert_eq!(entries(d.sacl.as_ref().unwrap()).len(), 1);
    }

    #[test]
    fn protection_has_an_order() {
        // Protected lightly for antimalware and for Windows, protected fully by the system.
        let (malware, windows, system) = (0x31, 0x51, 0x72);
        assert!(dominates(windows, malware) && dominates(system, windows) && dominates(windows, windows) && dominates(0, 0));
        assert!(!dominates(0, malware) && !dominates(malware, windows) && !dominates(windows, system));
    }
}

//! Security descriptors of objects: what they were made with, what they inherit from the
//! directory they are in, and what is asked and set later.
use super::{
    Blob, Cx, Handler, device_security, file, file_security, pipe, rights,
    access::{MAXIMUM_ALLOWED, Mapping, specific},
    reply,
    token::{Sid, Token, effective, read_sid, sid},
};
use crate::{
    ob::{File, Handle, ObjId, Object, Tables, tables},
    status::*,
    vm,
};
use std::{
    hash::{DefaultHasher, Hash, Hasher},
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
    },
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

// Control bits: inheritance is not to touch a list, or has made it. The latter stays only where it is
// asked for, and not in what is given to something new.
const PROTECTED: u16 = 0x3000;
const DACL_INHERITED: u16 = 0x400;
const SACL_INHERITED: u16 = 0x800;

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
fn walk(acl: &[u8]) -> impl Iterator<Item = (u8, u8, &[u8])> {
    let mut rest = acl.get(8..).unwrap_or_default();
    std::iter::from_fn(move || {
        let [kind, flags, a, b, ..] = *rest else { return None };
        let n = u16::from_le_bytes([a, b]) as usize;
        let body = rest.get(4..n).filter(|b| b.len() >= 4)?;
        rest = &rest[n..];
        Some((kind, flags, body))
    })
}
fn entries(acl: &[u8]) -> Vec<(u8, u8, &[u8])> {
    walk(acl).collect()
}
/// Whether the SID of an entry is all there.
fn names_one((kind, _, body): (u8, u8, &[u8])) -> bool {
    let at = match kind {
        // Flags, then up to two GUIDs.
        5..=8 | 11 | 12 | 15 | 16 => 8 + 16 * body.get(4).map_or(0, |f| (f & 3).count_ones() as usize),
        _ => 4,
    };
    body.get(at + 1).is_some_and(|n| body.len() >= at + 8 + 4 * usize::from(*n))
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
        kind => crate::km::mapping(kind).unwrap_or([0x2_0000, 0x2_0000, 0x2_0000, 0x1F_FFFF]),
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
/// Replaces the generic rights in an entry, and leaves out what the kind does not have.
fn map(body: &mut [u8], kind: &str) {
    let Some(m) = body.first_chunk_mut::<4>() else { return };
    let map = mapping(kind);
    let mapped = specific(u32::from_le_bytes(*m), &map) & map[3];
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

    /// Reads the self-relative form from where anybody may have written it.
    pub fn parse(b: &[u8]) -> Option<Self> {
        let (control, owner, group, sacl, dacl) = pieces(b)?;
        Some(Descriptor {
            owner: owner.to_vec(),
            group: group.to_vec(),
            sacl: sacl.map(<[u8]>::to_vec),
            dacl: dacl.map(<[u8]>::to_vec),
            control: control & !(SELF_RELATIVE | SACL_PRESENT | DACL_PRESENT),
        })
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
}

/// The control bits, owner, group, SACL and DACL of a descriptor in one piece, if it is sound.
type Pieces<'a> = (u16, &'a [u8], &'a [u8], Option<&'a [u8]>, Option<&'a [u8]>);
fn pieces(b: &[u8]) -> Option<Pieces<'_>> {
    let word = |at: usize| Some(u16::from_le_bytes(*b.get(at..)?.first_chunk()?));
    let part = |i: usize| {
        let at = u32::from_le_bytes(*b.get(4 + 4 * i..)?.first_chunk()?) as usize;
        Some(if at == 0 { None } else { Some((at, b.get(at..)?)) })
    };
    let sid = |i| match part(i)? {
        None => Some(&b[..0]),
        Some((_, s)) => s.get(..8 + 4 * usize::from(*s.get(1)?)),
    };
    let list = |i, bit| match part(i)? {
        _ if word(2)? & bit == 0 => Some(None),
        None => Some(Some(&b[..0])),
        Some((at, l)) => {
            let l = l.get(..usize::from(word(at + 2)?)).filter(|l| l.len() >= 8)?;
            let told = usize::from(u16::from_le_bytes([l[4], l[5]]));
            (walk(l).filter(|e| names_one(*e)).count() == told).then_some(Some(l))
        }
    };
    let control = word(2)?;
    if b[0] != 1 || control & SELF_RELATIVE == 0 {
        return None;
    }
    Some((control, sid(0)?, sid(1)?, list(2, SACL_PRESENT)?, list(3, DACL_PRESENT)?))
}

/// Entries of a new list for an object of a kind: type, flags, everything from the mask on.
struct List<'a>(&'a str, Vec<(u8, u8, Vec<u8>)>);

impl List<'_> {
    fn add(&mut self, ace: u8, flags: u8, body: Vec<u8>) {
        let e = (ace, flags, body);
        // Those of files have the same entry only once.
        if self.0 != "File" || !self.1.contains(&e) {
            self.1.push(e);
        }
    }

    /// Whether an entry for the same one gives all of `body` already: to the object itself, or if
    /// `further` is not zero, to what is made in it in the same way.
    fn covers(&self, ace: u8, further: u8, body: &[u8]) -> bool {
        let mask = |b: &[u8]| b.first_chunk().map_or(0, |m| u32::from_le_bytes(*m));
        self.1.iter().any(|(a, flags, b)| {
            let fits = if further == 0 { flags & INHERIT_ONLY == 0 } else { flags & (OBJECT_INHERIT | CONTAINER_INHERIT) == further };
            *a == ace && fits && b[4..] == body[4..] && mask(body) & !mask(b) == 0
        })
    }
}

/// The entries of a list that go to something made inside of the object. `mark` says whether they
/// tell where they are from, which they do where the parent's list did so too; then those are left
/// out that add nothing.
fn inherited(list: &[u8], container: bool, kind: &str, mark: bool, owner: &Sid, group: &Sid) -> Option<Vec<u8>> {
    let (marked, mark) = (mark, if mark { INHERITED } else { 0 });
    let mut out = List(kind, vec![]);
    for (ace, flags, body) in entries(list) {
        let keep = flags & (OBJECT_INHERIT | CONTAINER_INHERIT);
        let effective = flags & if container { CONTAINER_INHERIT } else { OBJECT_INHERIT } != 0;
        // What is made inside of a container in turn gets the entry as it was.
        let further = if container && flags & NO_PROPAGATE == 0 { keep } else { 0 };
        let mut b = body.to_vec();
        map(&mut b, kind);
        for (creator, real) in [(sid(3, &[0]), owner), (sid(3, &[1]), group)] {
            if b[4..] == creator {
                b.truncate(4);
                b.extend(real);
            }
        }
        // Seen for entries that allow or deny.
        let marked = marked && ace < 2;
        let effective = effective && !(marked && out.covers(ace, 0, &b));
        let further = if marked && further != 0 && out.covers(ace, further, body) { 0 } else { further };
        if effective && further != 0 && b == body {
            out.add(ace, further | mark, b);
            continue;
        }
        if effective {
            out.add(ace, mark, b);
        }
        if further != 0 {
            out.add(ace, further | INHERIT_ONLY | mark, body.to_vec());
        }
    }
    (!out.1.is_empty()).then(|| acl(list[0], &out.1))
}

/// The label of something that `token` makes, if it gets one by itself. Processes, threads, tokens and
/// jobs always do. The first two have that of who they are, `level`, and are not to be read from below
/// either.
fn label(kind: &str, token: &Token, level: u32) -> Option<Vec<u8>> {
    const MEDIUM: u32 = 0x2000;
    const LABEL: u8 = 0x11;
    const NO_WRITE_UP: u32 = 1;
    const NO_READ_UP: u32 = 2;
    let own = token.state.lock().integrity();
    let (level, policy) = match kind {
        "Process" | "Thread" => (level, NO_WRITE_UP | NO_READ_UP),
        "Token" => (own, NO_WRITE_UP),
        _ if own < MEDIUM || kind == "Job" => (own, NO_WRITE_UP),
        _ => return None,
    };
    Some(acl(2, &[(LABEL, 0, Blob::default().d(policy).0.into_iter().chain(sid(16, &[level])).collect())]))
}

/// The list with the rights of the kind for generic ones, but not where they are only inherited.
fn mapped(l: &[u8], kind: &str) -> Vec<u8> {
    if l.is_empty() {
        return vec![];
    }
    let mut all = List(kind, vec![]);
    for (ace, flags, body) in entries(l) {
        let mut b = body.to_vec();
        if flags & INHERIT_ONLY == 0 {
            map(&mut b, kind);
        }
        all.add(ace, flags, b);
    }
    acl(l[0], &all.1)
}

/// The descriptor of something new: `d` is what its maker gave, `parent` what the directory has
/// that it is in, `container` whether others can be made inside.
fn complete(mut d: Descriptor, kind: &str, container: bool, parent: Option<&Descriptor>, token: &Token, level: u32) -> Descriptor {
    d.control &= PROTECTED;
    let s = token.state.lock();
    if d.owner.is_empty() {
        d.owner = s.owner.clone();
    }
    if d.group.is_empty() {
        d.group = s.group.clone();
    }
    let own = mapped(&s.dacl, kind);
    drop(s);
    let above = parent.map_or(0, |p| p.control);
    let from = |list: &Option<Vec<u8>>, mark| inherited(list.as_ref()?, container, kind, mark, &d.owner, &d.group);
    let more = parent.and_then(|p| from(&p.dacl, above & DACL_INHERITED != 0));
    // What a SACL hands on is marked in any case.
    let sacl = parent.and_then(|p| from(&p.sacl, true));
    d.sacl = d.sacl.or(sacl);
    if d.sacl.is_some() || above & SACL_INHERITED != 0 || matches!(kind, "Process" | "Thread" | "Token" | "Job") {
        d.control |= SACL_INHERITED;
    }
    let list = match (&d.dacl, more) {
        (Some(l), _) => mapped(l, kind),
        (None, Some(more)) => {
            d.control |= above & DACL_INHERITED;
            more
        }
        (None, None) => {
            let admins = sid(5, &[32, 544]);
            let named = entries(&own).iter().any(|e| e.2[4..] == admins);
            // Administrators can always look at a token.
            if kind == "Token" && !named { with(&own, &admins, rights::token::QUERY) } else { own }
        }
    };
    d.dacl = Some(list);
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
    d
}

/// The descriptor of a new file, if its maker, its directory or the label of its maker say more than
/// the defaults.
pub fn of_file(given: Option<Descriptor>, parent: Option<&Descriptor>, dir: bool, token: &Token) -> Option<Descriptor> {
    if given.is_none() && parent.is_none() && label("File", token, 0).is_none() {
        return None;
    }
    Some(complete(given.unwrap_or_default(), "File", dir, parent, token, 0))
}

/// The descriptor of a process, a thread or a token that `token` makes, unless it is given one by
/// the attributes. `level` is the integrity of who the new one is.
pub fn of_subject(kind: &str, given: u64, token: &Token, level: u32) -> Arc<Descriptor> {
    let d = if given == 0 { Descriptor::default() } else { unsafe { Descriptor::read(given) } };
    complete(d, kind, false, None, token, level).into()
}

/// The descriptor of a new object of the caller's: with a name it always has one, from who made it,
/// from the directory it is in, or as his token says. Without either it restricts nobody.
pub fn of_object(t: &mut Tables, kind: &str, name: Option<&str>, given: Option<Descriptor>) -> Option<Arc<Descriptor>> {
    let parent = name.and_then(|n| directory(t, n)).and_then(|p| t.security(p).clone());
    if name.is_none() && given.is_none() {
        return None;
    }
    Some(complete(given.unwrap_or_default(), kind, kind == "Directory", parent.as_deref(), &effective(), 0).into())
}

/// The descriptor of something new that a driver puts into `parent`, and for which `given` was asked.
pub fn of_child(kind: &str, given: u64, parent: Option<&Descriptor>, container: bool, token: &Token) -> Descriptor {
    let given = if given == 0 { Descriptor::default() } else { unsafe { Descriptor::read(given) } };
    complete(given, kind, container, parent, token, 0)
}

/// The descriptor of an object, if it has one.
pub fn of_id(t: &mut Tables, id: ObjId) -> Option<Arc<Descriptor>> {
    of_any(t, id)
}

/// The descriptor of a named object that the kernel makes itself.
pub fn of_kernel(path: &str, kind: &str) -> Arc<Descriptor> {
    const ALL: u32 = 1 << 28;
    const SEE: u32 = 1 << 31 | 1 << 29;
    const TRAVERSE: u32 = rights::directory::TRAVERSE;
    let (everyone, restricted, system, admins) = (sid(1, &[0]), sid(5, &[12]), sid(5, &[18]), sid(5, &[32, 544]));
    // ALL APPLICATION PACKAGES, and those that have less.
    let (apps, lesser_apps, creator) = (sid(15, &[2, 1]), sid(15, &[2, 2]), sid(3, &[0]));
    let inherit = OBJECT_INHERIT | CONTAINER_INHERIT | INHERIT_ONLY;
    let list: Vec<(u8, u32, Sid)> = match path {
        r"\Security" => vec![(0, ALL, system), (0, SEE, admins), (0, TRAVERSE, everyone)],
        r"\??" | r"\GLOBAL??" => vec![
            (0, SEE, everyone.clone()),
            (0, ALL, system.clone()),
            (inherit, 1 << 29, everyone),
            (inherit, ALL, admins),
            (inherit, ALL, system),
            (inherit, ALL, creator),
        ],
        // The service that starts the hosts of user-mode drivers has its own SID.
        r"\UMDFCommunicationPorts" => {
            let hosts = sid(5, &[80, 2652678385, 582572993, 1835434367, 1344795993, 749280709]);
            vec![(0, ALL, system), (0, ALL, hosts)]
        }
        r"\KernelObjects" | r"\Callback" => vec![(0, SEE, everyone), (0, ALL, system), (0, ALL, admins)],
        r"\KernelObjects\SuperfetchScenarioNotify" | r"\KernelObjects\SuperfetchParametersChanged" => {
            vec![(0, ALL, admins), (0, ALL, system)]
        }
        p if p.starts_with(r"\KernelObjects\") => {
            vec![(0, SEE, everyone), (0, ALL, admins), (0, ALL, system), (0, SEE, apps), (0, SEE, lesser_apps)]
        }
        p if p.starts_with(r"\KnownDlls") => {
            vec![(0, ALL, admins), (0, SEE, everyone), (0, SEE, apps), (0, SEE, restricted), (0, SEE, lesser_apps)]
        }
        r"\" | r"\ArcName" | r"\Device" | r"\DriverStore" | r"\DriverStore\Nodes" => {
            vec![(0, SEE, everyone), (0, ALL, system), (0, ALL, admins), (0, SEE, restricted)]
        }
        _ if kind == "SymbolicLink" => {
            vec![(0, SEE, everyone), (0, ALL, system), (0, ALL, admins), (0, SEE, restricted)]
        }
        // As the token of the system says.
        _ => vec![],
    };
    let entries: Vec<_> = list.iter().map(|(f, mask, who)| (0, *f, Blob::default().d(*mask).0.into_iter().chain(who.iter().copied()).collect())).collect();
    let dacl = (!entries.is_empty()).then(|| acl(2, &entries));
    complete(Descriptor { dacl, ..Default::default() }, kind, kind == "Directory", None, &Token::system(), 0).into()
}

/// The descriptor of a token. One that the kernel made for a process is as if the process had made
/// it; one to act as somebody else is for who got it and for who that is.
pub fn of_token(x: &Token) -> Arc<Descriptor> {
    if let Some(d) = &*x.security.lock() {
        return d.clone();
    }
    if x.kind == 1 {
        return complete(Descriptor::default(), "Token", false, None, x, 0).into();
    }
    let own = crate::kernel::me().token.lock().clone();
    let mut who = vec![own.user.clone(), x.user.clone(), sid(5, &[32, 544]), sid(5, &[18])];
    if own.is_restricted() {
        who.push(sid(5, &[12]));
    }
    let entry = |s: Sid| (0, 0, Blob::default().d(1 << 28).0.into_iter().chain(s).collect());
    let dacl = Some(acl(2, &who.into_iter().map(entry).collect::<Vec<_>>()));
    complete(Descriptor { dacl, ..Default::default() }, "Token", false, None, x, 0).into()
}

/// The descriptor that an object has.
fn of_any(t: &mut Tables, id: ObjId) -> Option<Arc<Descriptor>> {
    let object = t.object(id);
    match object {
        Object::Token(x) => return Some(of_token(x)),
        Object::Pipe(e) if let Some(d) = pipe::security(e) => return Some(d.lock().clone()),
        Object::File(f) if !file::is_device(f) => return None,
        _ => {}
    }
    let device = object.kind() == "File";
    let own = t.security(id).clone();
    own.or_else(|| device.then(|| device_security::of(&t.name_of(id)).into()))
}

/// The directory that an object of this name is in.
fn directory(t: &Tables, path: &str) -> Option<ObjId> {
    let (parent, _) = path.rsplit_once('\\')?;
    t.lookup(if parent.is_empty() { r"\" } else { parent })
}

/// What is refused; of the rest it is only told.
static HELD: AtomicU32 = AtomicU32::new(PROCESSES | RIGHTS | TOKENS | OBJECTS | KEYS | FILES | DEVICES | WINDOWS);
const PROCESSES: u32 = 1;
const RIGHTS: u32 = 2;
const TOKENS: u32 = 4;
const OBJECTS: u32 = 8;
const KEYS: u32 = 16;
pub const FILES: u32 = 64;
/// With the named pipes.
pub const DEVICES: u32 = 128;
/// Window stations and desktops.
const WINDOWS: u32 = 256;
/// Each refusal is told once by each process.
const TOLD: u32 = 32;

/// `--refuse`: a list of what is refused to who may not have it: processes and threads, tokens, named
/// objects, keys, files, devices with pipes, window stations with desktops, and calls by handles
/// without the right.
pub fn set_held(list: &str) {
    let bit = |k: &str| match k {
        "processes" => PROCESSES,
        "rights" => RIGHTS,
        "tokens" => TOKENS,
        "objects" => OBJECTS,
        "keys" => KEYS,
        "files" => FILES,
        "devices" => DEVICES,
        "windows" => WINDOWS,
        "told" => TOLD,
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
    let held = HELD.load(Relaxed);
    let refuses = held & bit != 0;
    if !refuses || held & TOLD != 0 {
        let user = super::access::text(&effective().user);
        let text = format!("{user} in {}: {what}: {e:#x}", crate::kernel::me().path);
        match refuses {
            _ if !is_news(&text) => {}
            true => crate::log::line(format_args!("wkernel: refused to {text}\n")),
            false => gap!("would be refused to {text}"),
        }
    }
    if refuses {
        note!("refused: {what}: {e:#x}");
        return Err(e);
    }
    Ok(instead)
}

/// Whether the process has not said this yet, as far as it remembers: some programs try the same
/// thousands of times.
fn is_news(text: &str) -> bool {
    static SAID: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];
    let mut h = DefaultHasher::new();
    text.hash(&mut h);
    let h = h.finish();
    SAID[h as usize % SAID.len()].swap(h, Relaxed) != h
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

/// The same for files and devices, which others decide.
pub fn settle_rights(bit: u32, r: Result<u32>, what: impl Fn() -> String, want: u32) -> Result<u32> {
    r.or_else(|e| settle(bit, what(), spelled("File", want), e))
}

/// The rights that `token` gets by a descriptor in one piece.
pub fn ask(kind: &str, sd: &[u8], token: &Token, want: u32) -> Result<u32> {
    if pieces(sd).is_none() {
        return Err(ACCESS_DENIED);
    }
    unsafe { super::access::ask(sd.as_ptr() as u64, token, want, &mapping(kind)) }
}

/// Whether it goes through all directories without being asked.
pub fn passes(token: &Token) -> bool {
    const CHANGE_NOTIFY: u32 = 23;
    token.enabled(CHANGE_NOTIFY)
}

/// A token that only tells who somebody is opens nothing.
pub fn may_act(token: &Token) -> Result<()> {
    const IMPERSONATION: u32 = 2;
    if token.kind == 2 && token.level < IMPERSONATION { Err(BAD_IMPERSONATION_LEVEL) } else { Ok(()) }
}

/// The rights to an object that `token` gets who wants it, by its descriptor. One without restricts
/// nothing.
fn judge(t: &mut Tables, id: ObjId, want: u32, token: &Token) -> Result<u32> {
    const SE_DEBUG: u32 = 20;
    const HIGH: u32 = 0x3000;
    may_act(token)?;
    let kind = t.object(id).kind();
    let map = mapping(kind);
    let all = spelled(kind, want);
    let subject = matches!(kind, "Process" | "Thread");
    if want == 0 && matches!(kind, "WindowStation" | "Desktop") {
        return Err(ACCESS_DENIED);
    }
    let mut r = match of_any(t, id) {
        // The privilege is of no use to who is below high integrity.
        Some(_) if subject && token.has(SE_DEBUG) && token.state.lock().integrity() >= HIGH => all,
        Some(d) => super::access::granted(&d, token, want, &map)?,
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
        let (bit, what) = match t.object(id) {
            Object::Process(p) => (PROCESSES, format!("process {} {}", p.pid, p.path)),
            Object::Thread(x) => (PROCESSES, format!("thread {} of {}", x.tid, x.pid)),
            Object::Driver(kind @ ("WindowStation" | "Desktop")) => {
                let kind: &'static str = kind;
                (WINDOWS, format!("{kind} {}", t.label(id).unwrap_or_default().0))
            }
            o => (OBJECTS, format!("{} {}", o.kind(), t.name_of(id))),
        };
        settle(bit, format_args!("{what} for {want:#x}"), want, e)
    })
}

/// The bits of KEY_WOW64_64KEY and KEY_WOW64_32KEY, which are no rights.
const VIEWS: u32 = 0x300;

/// The descriptor of \REGISTRY and of the keys in it that are no hives. What the kernel makes below
/// has the same.
pub fn of_registry() -> Vec<u8> {
    const ALL: u32 = 0xF_003F;
    const READ: u32 = 0x2_0019;
    // Apps, and those of them that may read the registry.
    let able = [3, 1024, 1065365936, 1281604716, 3511738428, 1654721687, 432734479, 3232135806, 4053264122, 3456934681];
    let (system, admins) = (sid(5, &[18]), sid(5, &[32, 544]));
    let list = [(ALL, system.clone()), (ALL, admins), (READ, sid(1, &[0])), (READ, sid(5, &[12])), (READ, sid(15, &[2, 1])), (READ, sid(15, &able))];
    let list = list.map(|(mask, who)| (0, CONTAINER_INHERIT, Blob::default().d(mask).0.into_iter().chain(who).collect()));
    Descriptor { owner: system.clone(), group: system, dacl: Some(acl(2, &list)), ..Default::default() }.write(7)
}

/// The descriptor of the root of a new hive: only what its maker's token says.
pub fn of_hive() -> Vec<u8> {
    complete(Descriptor::default(), "Key", true, None, &effective(), 0).write(0x1FF)
}

/// The same for a hive that a program has for itself. Apps may share it.
pub fn of_app_hive() -> Vec<u8> {
    const ALL: u32 = 0xF_003F;
    let entry = |mask: u32, who: Sid| Blob::default().d(mask).0.into_iter().chain(who).collect::<Vec<u8>>();
    let list = [sid(1, &[0]), sid(15, &[2, 1]), sid(5, &[12])].map(|who| (0, CONTAINER_INHERIT, entry(ALL, who)));
    let low = [(0x11, 0, entry(1, sid(16, &[0x1000])))];
    let t = effective();
    let s = t.state.lock();
    Descriptor { owner: s.owner.clone(), group: s.group.clone(), dacl: Some(acl(2, &list)), sacl: Some(acl(2, &low)), ..Default::default() }.write(0x1FF)
}

/// The rights of a handle to a key with the descriptor `sd`, by its bytes, that the caller opens as
/// `want`. `backup`: for a copy of it or to put one back, for which the privileges are what counts.
pub fn admit_key(sd: &[u8], want: u32, backup: bool, name: impl Fn() -> String) -> Result<u32> {
    if crate::km::is_caller() {
        return Ok(want);
    }
    let (token, want) = (effective(), want & !VIEWS);
    if backup {
        return key_copier(&token).ok_or(ACCESS_DENIED).or_else(|e| settle(KEYS, format_args!("key {} for a backup", name()), want, e));
    }
    let r = match sd {
        _ if want == 0 => Err(ACCESS_DENIED),
        [] => Ok(spelled("Key", want)),
        // Anybody can have written the file of a hive.
        _ if pieces(sd).is_none() => Err(ACCESS_DENIED),
        _ => may_act(&token).and_then(|()| unsafe { super::access::ask(sd.as_ptr() as u64, &token, want, &mapping("Key")) }),
    };
    // For keys neither a privilege that is missing nor a token's level is an answer of its own.
    let r = r.map_err(|e| if matches!(e, PRIVILEGE_NOT_HELD | BAD_IMPERSONATION_LEVEL) { ACCESS_DENIED } else { e });
    r.or_else(|e| settle(KEYS, format_args!("key {} for {want:#x}", name()), want, e))
}

/// What who copies something may do with it, by his privileges: to read it takes one, to write another.
pub fn copier(token: &Token, read: u32, write: u32) -> u32 {
    const BACKUP: u32 = 17;
    const RESTORE: u32 = 18;
    let by = |privilege, rights| if token.has(privilege) { rights | rights::SYSTEM_SECURITY } else { 0 };
    by(BACKUP, read) | by(RESTORE, write)
}
fn key_copier(token: &Token) -> Option<u32> {
    Some(copier(token, 0x2_0019, 0xF_0006)).filter(|r| *r != 0)
}

/// The rights to a key that the caller makes in one with the descriptor `parent`, and the descriptor
/// of the new one. Who makes a key gets all that he wants.
pub fn new_key(parent: &[u8], given: Option<Descriptor>, want: u32, link: bool, backup: bool, name: impl Fn() -> String) -> Result<(u32, Vec<u8>)> {
    const CREATE: u32 = 4;
    const CREATE_LINK: u32 = 0x20;
    let token = effective();
    let copier = if backup { key_copier(&token) } else { None };
    if copier.is_none() {
        admit_key(parent, CREATE | if link { CREATE_LINK } else { 0 }, false, || format!("{}, to make one in it", name()))?;
    }
    let parent = Descriptor::parse(parent);
    let d = complete(given.unwrap_or_default(), "Key", true, parent.as_ref(), &token, 0);
    Ok((copier.unwrap_or_else(|| spelled("Key", want & !VIEWS)), d.write(0x1FF)))
}

/// The same for the token `x`, which `token` opens.
pub fn admit_to(x: &Token, want: u32, token: &Token) -> Result<u32> {
    if crate::km::is_caller() {
        return Ok(want);
    }
    may_act(token)
        .and_then(|()| super::access::granted(&of_token(x), token, want, &mapping("Token")))
        .or_else(|e| settle(TOKENS, format_args!("token of {} for {want:#x}", super::access::text(&x.user)), want, e))
}

/// Whether the caller may pass through the directories to the object `path`, or make one there of
/// the kind `new`. Nearly everybody has the privilege to pass through all, which counts at any level.
/// Those up to `base` were passed through before.
pub fn pass(t: &mut Tables, path: &str, base: &str, new: Option<&str>) -> Result<()> {
    use rights::directory::*;
    if crate::km::is_caller() {
        return Ok(());
    }
    let token = effective();
    let refused = |e, what, d: &str| settle(OBJECTS, format_args!("to {what} directory {d}"), (), e);
    if !passes(&token) {
        let base = if path.starts_with(base) { base.len().max(1) } else { 1 };
        for end in path.match_indices('\\').map(|(i, _)| i.max(1)).filter(|i| *i >= base) {
            if let Some(d) = t.lookup(&path[..end]) {
                judge(t, d, TRAVERSE, &token).map(drop).or_else(|e| refused(e, "pass through the", &path[..end]))?;
            }
        }
    }
    if let Some(kind) = new
        && !path.starts_with(super::misc::PRIVATE)
    {
        let d = directory(t, path).ok_or(OBJECT_PATH_NOT_FOUND)?;
        let need = if kind == "Directory" { CREATE_SUBDIRECTORY } else { CREATE_OBJECT };
        judge(t, d, need, &token).map(drop).or_else(|e| refused(e, "make something in the", path))?;
    }
    Ok(())
}

/// A call by a handle that lacks a right for it.
#[cold]
pub fn lacks(kind: &str, has: u32, need: u32) -> Result<()> {
    if crate::km::is_caller() {
        return Ok(());
    }
    let bit = if kind == "File" { FILES } else { RIGHTS };
    settle(bit, format_args!("a handle to a {kind} with {has:#x} needs {need:#x}"), (), ACCESS_DENIED)
}

/// The rights of a copy of a handle. More than the handle has is for the object's descriptor to
/// grant.
pub fn widen(t: &mut Tables, from: &Handle, want: u32, token: &Token) -> Result<u32> {
    let map = mapping(t.object(from.id).kind());
    let spelled = specific(want, &map);
    match t.object(from.id).kind() {
        _ if spelled & !specific(from.access, &map) == 0 => Ok(spelled),
        // Their descriptors are not the object manager's, which then asks nobody.
        "File" | "Key" => Err(ACCESS_DENIED),
        _ => judge(t, from.id, want, token),
    }
}

/// The object of a handle, or of a pseudo-handle of the calling process or thread.
pub fn object_of(t: &mut Tables, h: u64, need: u32) -> Result<ObjId> {
    let own = match h as i64 {
        -1 => crate::kernel::me().id.get(),
        -2 => crate::kernel::thread().id.get(),
        _ => return t.find(h, need),
    };
    own.copied().ok_or(INVALID_HANDLE)
}

fn file_of(t: &mut Tables, id: ObjId) -> Option<Arc<File>> {
    match t.object(id) {
        Object::File(f) => Some(f.clone()),
        _ => None,
    }
}

impl Descriptor {
    /// Takes over those parts of another that `info` names, for an object of this kind.
    pub fn change(&mut self, new: Descriptor, info: u32, kind: &str) {
        if info & 1 != 0 {
            self.owner = new.owner;
        }
        if info & 2 != 0 {
            self.group = new.group;
        }
        if info & 4 != 0 {
            self.dacl = new.dacl.map(|l| mapped(&l, kind));
        }
        if info & 0x1F8 != 0 {
            self.sacl = new.sacl;
        }
        self.control = controls(self.control, new.control, info);
    }
}

/// The control bits after some lists are set: whether each is protected from what the parent has, and
/// whether it takes after that by itself, which only counts if the caller asks for it. What `info`
/// says of protection is for others.
fn controls(old: u16, new: u16, info: u32) -> u16 {
    let mut c = old;
    for (set, asks, auto, protected) in [(info & 4, 0x100, DACL_INHERITED, 0x1000), (info & 0x1F8, 0x200, SACL_INHERITED, 0x2000)] {
        if set != 0 {
            c = c & !(auto | protected) | new & protected | if new & asks != 0 { new & auto } else { 0 };
        }
    }
    c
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

/// The descriptor of the object of a handle, and the kind of that.
fn of(h: u64, need: u32) -> Result<(Arc<Descriptor>, &'static str)> {
    let (d, kind, file) = {
        let mut t = tables();
        let id = object_of(&mut t, h, need)?;
        (of_any(&mut t, id), t.object(id).kind(), file_of(&mut t, id))
    };
    let d = if kind == "Key" {
        let k = super::registry::key(h, need)?;
        let r = super::registry::look();
        let sd = r.security(k).map_err(super::registry::status)?;
        Descriptor::parse(sd).map(Arc::new)
    } else {
        file.and_then(|f| file_security::get(&f)).or(d)
    };
    // Keys of hives that we once made may lack their descriptors, and so do some files. What has no
    // name needs none.
    if d.is_none() && !matches!(kind, "Key" | "File") {
        return Ok((Default::default(), kind));
    }
    let d = d.unwrap_or_else(|| {
        let t = effective();
        let s = t.state.lock();
        Descriptor { owner: s.owner.clone(), group: s.group.clone(), dacl: Some(s.dacl.clone()), ..Default::default() }.into()
    });
    Ok((d, kind))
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
        let d = of(cx.a(0), to_see(cx.d(1)))?.0.write(cx.d(1));
        cx.put(4, d.len() as u32);
        if (cx.d(3) as usize) < d.len() {
            return Err(BUFFER_TOO_SMALL);
        }
        reply(cx.a(2), cx.d(3), 0, &d)
    }),
    ("NtSetSecurityObject", |cx| {
        let (h, info) = (cx.a(0), cx.d(1));
        let new = unsafe { Descriptor::read(cx.a(2)) };
        let (old, kind) = of(h, to_set(info))?;
        let mut d = (*old).clone();
        d.change(new, info, kind);
        if kind == "Key" {
            let k = super::registry::key(h, rights::NONE)?;
            return super::registry::registry().set_security(k, &d.write(0x1FF)).map(|()| SUCCESS).map_err(super::registry::status);
        }
        let mut t = tables();
        let id = object_of(&mut t, h, rights::NONE)?;
        if let Some(f) = file_of(&mut t, id) {
            drop(t);
            if file_security::set(&f, &d)? {
                return Ok(SUCCESS);
            }
            t = tables();
        }
        match t.object(id) {
            Object::Token(x) => *x.security.lock() = Some(d.into()),
            Object::Pipe(e) if let Some(own) = pipe::security(e) => *own.lock() = d.into(),
            _ => *t.security(id) = Some(d.into()),
        }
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
        user.state.lock().set_integrity(0x1000);
        assert_eq!((may(&user, 0x1000), may(&user, 0x10), may(&user, 0x20)), (Ok(0x1000), Err(ACCESS_DENIED), Err(ACCESS_DENIED)));
    }

    fn rights_of(list: &[u8]) -> Vec<(u8, u32)> {
        entries(list).iter().map(|e| (e.1, u32::from_le_bytes(*e.2.first_chunk().unwrap()))).collect()
    }

    // All of this is what Windows 11 was seen to do.
    #[test]
    fn what_is_in_a_directory_takes_after_it() {
        let t = Token::system();
        let to = |rights: u32, who: Sid| Blob::default().d(rights).0.into_iter().chain(who).collect::<Vec<_>>();
        let (admins, all) = (sid(5, &[32, 544]), sid(1, &[0]));
        let list = acl(2, &[
            (0, 3, to(1 << 28, admins.clone())),
            (0, 11, to(1 << 28, sid(3, &[0]))),
            (0, CONTAINER_INHERIT | NO_PROPAGATE, to(1 << 31, all.clone())),
            (0, 0, to(1 << 29, all.clone())),
            (0, 0, to(1 << 29, all.clone())),
        ]);
        let low = acl(2, &[(0x11, 11, to(1, sid(16, &[0x1000])))]);
        // Its maker cannot say that it takes after its parent.
        let given = Descriptor { owner: admins.clone(), dacl: Some(list), sacl: Some(low), control: 0x1500, ..Default::default() };
        let mut top = of_file(Some(given), None, true, &t).unwrap();
        assert_eq!(top.control, 0x1800);
        let lists = |d: &Descriptor| (rights_of(d.dacl.as_ref().unwrap()), rights_of(d.sacl.as_ref().unwrap()));
        assert_eq!(lists(&top), (vec![(3, 0x1F_01FF), (11, 1 << 28), (6, 0x12_0089), (0, 0x12_00A0)], vec![(11, 1)]));
        let owned = |parent: &Descriptor, dir| of_file(Some(Descriptor { owner: admins.clone(), ..Default::default() }), Some(parent), dir, &t).unwrap();
        // Entries of a list that is not marked itself are not either.
        let sub = owned(&top, true);
        assert_eq!(sub.control, 0x800);
        assert_eq!(lists(&sub), (vec![(3, 0x1F_01FF), (0, 0x1F_01FF), (11, 1 << 28), (0, 0x12_0089)], vec![(0x13, 1)]));
        // What the owner has is the same entry as that of the administrators, and is there once.
        assert_eq!(lists(&owned(&top, false)), (vec![(0, 0x1F_01FF)], vec![(0x10, 1)]));
        top.control |= DACL_INHERITED;
        assert_eq!((owned(&top, false).control, lists(&owned(&top, false)).0), (0xC00, vec![(0x10, 0x1F_01FF)]));
        // A list that is given takes nothing from above.
        let given = Descriptor { dacl: Some(acl(2, &[(0, 0, to(1 << 31, all))])), ..Default::default() };
        let d = of_file(Some(given), Some(&top), false, &t).unwrap();
        assert_eq!((d.control, lists(&d)), (0x800, (vec![(0, 0x12_0089)], vec![(0x10, 1)])));
        // Nothing to say.
        assert!(of_file(None, None, false, &t).is_none());
    }

    // So is this, with a key in one that SYSTEM made.
    #[test]
    fn what_an_earlier_entry_gives_is_inherited_once() {
        let system = sid(5, &[18]);
        let list = |text: &str| super::super::sddl::parse(&format!("D:AI{text}")).unwrap();
        for (above, inside) in [
            ("(A;CI;KA;;;SY)(A;CI;KA;;;CO)", "(A;CIID;KA;;;SY)(A;CIIOID;KA;;;CO)"),
            ("(A;CI;KA;;;CO)(A;CI;KA;;;SY)", "(A;ID;KA;;;SY)(A;CIIOID;KA;;;CO)(A;CIIOID;KA;;;SY)"),
            ("(A;CI;KA;;;SY)(A;CI;KR;;;CO)", "(A;CIID;KA;;;SY)(A;CIIOID;KR;;;CO)"),
            ("(A;CI;KA;;;SY)(A;CI;KA;;;SY)", "(A;CIID;KA;;;SY)"),
            ("(A;;KA;;;SY)(D;CI;KR;;;SY)(A;CI;KR;;;CO)", "(D;CIID;KR;;;SY)(A;ID;KR;;;SY)(A;CIIOID;KR;;;CO)"),
            ("(A;CINP;KA;;;SY)(A;CI;KA;;;CO)", "(A;ID;KA;;;SY)(A;CIIOID;KA;;;CO)"),
            ("(A;CIIO;GA;;;SY)(A;CI;KA;;;CO)(A;CI;KR;;;CG)(A;CI;KR;;;CG)", "(A;ID;KA;;;SY)(A;CIIOID;GA;;;SY)(A;CIIOID;KA;;;CO)(A;CIIOID;KR;;;CG)"),
            ("(A;CI;KA;;;SY)(A;OICI;KA;;;SY)", "(A;CIID;KA;;;SY)(A;OICIIOID;KA;;;SY)"),
        ] {
            let given = Descriptor { owner: system.clone(), group: system.clone(), ..Default::default() };
            let d = complete(given, "Key", true, Some(&list(above)), &Token::system(), 0);
            assert_eq!(d.dacl, list(inside).dacl, "{above}");
        }
    }

    // So is this.
    #[test]
    fn what_is_in_a_directory_of_objects_takes_after_it_too() {
        let t = Token::system();
        let to = |rights: u32, who: Sid| Blob::default().d(rights).0.into_iter().chain(who).collect::<Vec<_>>();
        let (admins, all, low) = (sid(5, &[32, 544]), sid(1, &[0]), sid(16, &[0x1000]));
        let list = acl(2, &[
            (0, 3, to(1 << 28, admins.clone())),
            (0, 3, to(1 << 28, admins)),
            (0, OBJECT_INHERIT, to(0x2_0001, all.clone())),
            (0, 0, to(0xE0_0000, all.clone())),
        ]);
        let label = |flags| Some(acl(2, &[(0x11, flags, to(1, low.clone()))]));
        let lists = |d: &Descriptor| (d.control, rights_of(d.dacl.as_ref().unwrap()), d.sacl.as_ref().map(|s| rights_of(s)));
        let inside = |top: &Descriptor, kind| lists(&complete(Descriptor::default(), kind, kind == "Directory", Some(top), &t, 0));
        let given = Descriptor { dacl: Some(list), sacl: label(3), ..Default::default() };
        let mut top = complete(given, "Directory", true, None, &t, 0);
        // The same entry stays twice, and rights that the kind does not have are left out.
        assert_eq!(lists(&top), (0x800, vec![(3, 0xF_000F), (3, 0xF_000F), (1, 0x2_0001), (0, 0)], Some(vec![(3, 1)])));
        assert_eq!(inside(&top, "Event"), (0x800, vec![(0, 0xF_0003), (0, 0xF_0003), (0, 0x2_0001)], Some(vec![(0x10, 1)])));
        assert_eq!(inside(&top, "Directory"), (0x800, vec![(3, 0xF_000F), (3, 0xF_000F), (9, 0x2_0001)], Some(vec![(0x13, 1)])));
        // A label that was set later is handed on and marked; one that stays leaves only the control bit.
        top.control = 0;
        assert_eq!(inside(&top, "Event").0, 0x800);
        top.sacl = label(0);
        assert_eq!((inside(&top, "Event").0, inside(&top, "Event").2), (0, None));
        top.control = SACL_INHERITED;
        assert_eq!((inside(&top, "Event").0, inside(&top, "Event").2), (0x800, None));
    }

    #[test]
    fn a_descriptor_in_one_piece_is_checked() {
        let d = of_subject("Process", 0, &Token::system(), 0x4000);
        let b = d.write(0x1FF);
        let back = Descriptor::parse(&b).unwrap();
        assert_eq!((&back.owner, &back.group, &back.dacl, &back.sacl), (&d.owner, &d.group, &d.dacl, &d.sacl));
        // Cut anywhere, or with any byte wrong, it is refused or read, but never beyond its end.
        assert!((0..b.len()).all(|n| Descriptor::parse(&b[..n]).is_none()));
        // The same for a SID that leaves its entry.
        let long = acl(2, &[(0, 0, Blob::default().d(1).b(1).b(3).0.into_iter().chain([0; 10]).collect())]);
        assert!(Descriptor::parse(&Descriptor { dacl: Some(long), ..Default::default() }.write(4)).is_none());
        for i in 0..b.len() {
            let mut bad = b.clone();
            bad[i] = 0xFF;
            _ = Descriptor::parse(&bad);
        }
    }

    #[test]
    fn who_sets_a_list_says_how_it_inherits() {
        assert_eq!((controls(0, 0x1000, 4), controls(0x1400, 0, 4), controls(0x1000, 0, 1)), (0x1000, 0, 0x1000));
        assert_eq!((controls(0, 0x400, 4), controls(0, 0x500, 4)), (0, 0x400));
        assert_eq!((controls(0, 0, 4 | 1 << 31), controls(0, 0x1000, 4 | 1 << 29)), (0, 0x1000));
        assert_eq!((controls(0x1800, 0, 0x10), controls(0x1000, 0x2A00, 0x10)), (0x1000, 0x3800));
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
        assert!(complete(Descriptor::default(), "Event", false, None, &t, 0).sacl.is_none());
        t.state.lock().set_integrity(0x1000);
        let d = complete(Descriptor::default(), "Event", false, None, &t, 0);
        assert_eq!(entries(d.sacl.as_ref().unwrap())[0].2[12..], 0x1000u32.to_le_bytes());
        // A label that is given stays alone.
        let d = complete((*of_subject("Process", 0, &t, 0x3000)).clone(), "Event", false, None, &t, 0);
        assert_eq!(entries(d.sacl.as_ref().unwrap()).len(), 1);
    }

    #[test]
    fn a_directory_hands_on_its_entries() {
        let t = Token::system();
        let read = |flags| (0, flags, Blob::default().d(1 << 31).0.into_iter().chain(sid(1, &[0])).collect());
        let list = acl(2, &[read(0), read(OBJECT_INHERIT | INHERIT_ONLY), read(CONTAINER_INHERIT | INHERIT_ONLY)]);
        let mut parent = Descriptor { dacl: Some(list), ..Default::default() };
        let of = |p: &Descriptor, kind| {
            let d = complete(Descriptor::default(), kind, kind != "Event", Some(p), &t, 0);
            let list = entries(d.dacl.as_ref().unwrap()).iter().map(|e| (e.1, e.2[..4].try_into().map(u32::from_le_bytes).unwrap())).collect::<Vec<_>>();
            (d.control, list)
        };
        // Only these, in place of what the token says; generic rights stay so where they only wait.
        let wait = CONTAINER_INHERIT | INHERIT_ONLY;
        assert_eq!(of(&parent, "Event"), (0, vec![(0, 0x2_0001)]));
        assert_eq!(of(&parent, "Directory"), (0, vec![(OBJECT_INHERIT | INHERIT_ONLY, 1 << 31), (0, 0x2_0003), (wait, 1 << 31)]));
        parent.control = DACL_INHERITED;
        assert_eq!(of(&parent, "Event"), (DACL_INHERITED, vec![(INHERITED, 0x2_0001)]));
        // A key keeps what it gets and hands on as one entry, if the kind changes nothing of it, and
        // with a label goes the mark of the other list.
        let special = (0, CONTAINER_INHERIT, Blob::default().d(1).0.into_iter().chain(sid(1, &[0])).collect());
        let low = (0x11, CONTAINER_INHERIT, Blob::default().d(1).0.into_iter().chain(sid(16, &[0x1000])).collect());
        let above = Descriptor { dacl: Some(acl(2, &[special])), sacl: Some(acl(2, &[low])), control: SACL_INHERITED, ..Default::default() };
        assert_eq!(of(&above, "Key"), (SACL_INHERITED, vec![(CONTAINER_INHERIT, 1)]));
        let key = complete(Descriptor::default(), "Key", true, Some(&above), &t, 0);
        assert_eq!(entries(key.sacl.as_ref().unwrap())[0].1, CONTAINER_INHERIT | INHERITED);
        // Without any, it is as the token says; what is given counts alone.
        assert_eq!(of(&Descriptor::default(), "Event").1.len(), 2);
        let given = complete(parent.clone(), "Event", false, Some(&parent), &t, 0);
        assert_eq!((given.control, entries(given.dacl.as_ref().unwrap())[0].1), (0, 0));
    }

    #[test]
    fn the_kernels_names_are_for_some() {
        let may = |d: &Descriptor, kind, who: &Token, want| super::super::access::granted(d, who, want, &mapping(kind)).is_ok();
        let user = Token { user: sid(5, &[21, 1, 2, 3, 1001]), ..Token::system() };
        user.state.lock().groups = vec![(sid(1, &[0]), 7)];
        for (path, kind, see, change) in [(r"\", "Directory", 1, 4), (r"\KernelObjects\LowMemoryCondition", "Event", 1, 2), (r"\KnownDlls", "Directory", 1, 4)] {
            let d = of_kernel(path, kind);
            assert!(may(&d, kind, &user, see) && !may(&d, kind, &user, change), "{path}");
        }
        assert!(!may(&of_kernel(r"\Security", "Directory"), "Directory", &user, 1));
    }

    #[test]
    fn protection_has_an_order() {
        // Protected lightly for antimalware and for Windows, protected fully by the system.
        let (malware, windows, system) = (0x31, 0x51, 0x72);
        assert!(dominates(windows, malware) && dominates(system, windows) && dominates(windows, windows) && dominates(0, 0));
        assert!(!dominates(0, malware) && !dominates(malware, windows) && !dominates(windows, system));
    }
}

//! Security descriptors of objects: what they were made with, what they inherit from the
//! directory they are in, and what is asked and set later.
use super::{
    Attributes, Blob, Cx, Handler, reply,
    token::{Sid, Token, effective, read_sid, sid},
};
use crate::{
    ob::{Handle, Tables, tables},
    status::*,
    vm,
};
use std::sync::Arc;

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

/// GENERIC_MAPPING of a kind of object.
fn mapping(kind: &str) -> [u32; 4] {
    match kind {
        "Directory" => [0x2_0003, 0x2_000C, 0x2_0003, 0xF_000F],
        "SymbolicLink" => [0x2_0001, 0x2_0000, 0x2_0001, 0xF_0001],
        "Event" | "Semaphore" | "IoCompletion" | "Timer" => [0x2_0001, 0x2_0002, 0x12_0000, 0x1F_0003],
        "Mutant" => [0x2_0001, 0x2_0000, 0x12_0000, 0x1F_0001],
        "Section" => [0x2_0005, 0x2_0002, 0x2_0008, 0xF_001F],
        "Partition" => [0x2_0001, 0x2_0002, 0x12_0000, 0x1F_0003],
        "ALPC Port" => [0x2_0001, 0x1_0001, 0x2_0000, 0x1F_0001],
        "Key" => [0x2_0019, 0x2_0006, 0x2_0019, 0xF_003F],
        "File" => [0x12_0089, 0x12_0116, 0x12_00A0, 0x1F_01FF],
        _ => [0x2_0000, 0x2_0000, 0x2_0000, 0x1F_FFFF],
    }
}
/// Replaces the generic rights in an entry.
fn map(body: &mut [u8], kind: &str) {
    let Some(m) = body.first_chunk_mut::<4>() else { return };
    let mapped = super::access::specific(u32::from_le_bytes(*m), &mapping(kind));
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
    let mut d = if a.security == 0 { Descriptor::default() } else { unsafe { Descriptor::read(a.security) } };
    let token = effective();
    let s = token.state.lock();
    if d.owner.is_empty() {
        d.owner = s.owner.clone();
    }
    if d.group.is_empty() {
        d.group = s.group.clone();
    }
    match &mut d.dacl {
        Some(l) if !l.is_empty() => {
            let mapped: Vec<_> = entries(l)
                .into_iter()
                .map(|(ace, flags, body)| {
                    let mut b = body.to_vec();
                    if flags & INHERIT_ONLY == 0 {
                        map(&mut b, kind);
                    }
                    (ace, flags, b)
                })
                .collect();
            *l = acl(l[0], &mapped);
        }
        Some(_) => {}
        None => {
            let from = parent.and_then(|p| p.inherited(kind == "Directory", kind, &d.owner, &d.group));
            d.dacl = Some(from.unwrap_or_else(|| s.dacl.clone()));
        }
    }
    *t.security(id) = Some(Arc::new(d));
    Ok(())
}

/// The rights of a copy of a handle. More than the handle has is for the object's descriptor to
/// grant; one without a descriptor restricts nothing.
pub fn widen(t: &mut Tables, from: &Handle, want: u32, token: &Token) -> Result<u32> {
    let map = mapping(t.object(from.id).kind());
    let spelled = super::access::specific(want, &map);
    if spelled & !super::access::specific(from.access, &map) == 0 {
        return Ok(spelled);
    }
    match t.security(from.id) {
        Some(d) => super::access::granted(d, token, want, &map),
        None if want & super::access::MAXIMUM_ALLOWED != 0 => Ok(map[3]),
        None => Ok(spelled),
    }
}

/// Whether a handle is a pseudo-handle of the calling process or thread, whose descriptors
/// nothing depends on.
fn is_pseudo(h: u64) -> bool {
    matches!(h as i64, -1 | -2)
}

fn of(h: u64) -> Result<Arc<Descriptor>> {
    let d = if is_pseudo(h) { None } else {
        let mut t = tables();
        let id = t.find(h)?;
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
        let d = of(cx.a(0))?.write(cx.d(1));
        cx.put(4, d.len() as u32);
        if (cx.d(3) as usize) < d.len() {
            return Err(BUFFER_TOO_SMALL);
        }
        reply(cx.a(2), cx.d(3), 0, &d)
    }),
    ("NtSetSecurityObject", |cx| {
        let (h, info) = (cx.a(0), cx.d(1));
        let new = unsafe { Descriptor::read(cx.a(2)) };
        let mut d = (*of(h)?).clone();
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
        if is_pseudo(h) {
            note!("not kept");
        } else {
            let mut t = tables();
            let id = t.find(h)?;
            *t.security(id) = Some(Arc::new(d));
        }
        Ok(SUCCESS)
    }),
];

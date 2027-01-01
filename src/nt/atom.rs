//! Atoms: numbers for short texts, without regard to case. Numbers below 0xC000 stand for
//! themselves.
use super::{Handler, put};
use crate::{kernel::kernel, lock::Mutex, status::*, vm};
use std::collections::HashMap;

const FIRST: u16 = 0xC000;

struct Atom {
    text: Vec<u16>,
    refs: u32,
    /// Stays for as long as the table does.
    pinned: bool,
}
#[derive(Default)]
struct Atoms {
    all: Vec<Option<Atom>>,
    by_text: HashMap<Vec<u16>, u16>,
}
#[derive(Default)]
pub struct Table(Mutex<Atoms>);

pub enum Name {
    Number(u16),
    Text(Vec<u16>),
}

/// The name behind a pointer that may be a number itself, or text of `len` characters.
pub fn name(p: u64, len: Option<u32>) -> Result<Name> {
    if p < 0x1_0000 {
        return if (1..u64::from(FIRST)).contains(&p) { Ok(Name::Number(p as u16)) } else { Err(INVALID_PARAMETER) };
    }
    let mut text = vec![];
    for i in 0..u64::from(len.unwrap_or(u32::MAX)) {
        match unsafe { vm::read::<u16>(p + 2 * i) } {
            0 => break,
            _ if i == 255 => return Err(INVALID_PARAMETER),
            c => text.push(c),
        }
    }
    if text.is_empty() {
        return Err(OBJECT_NAME_INVALID);
    }
    // "#123" is a number too.
    if text[0] == u16::from(b'#')
        && let Ok(n) = String::from_utf16_lossy(&text[1..]).parse::<u32>()
        && text[1] != u16::from(b'+')
    {
        return if n == 0 || n >= FIRST.into() { Err(INVALID_PARAMETER) } else { Ok(Name::Number(n as u16)) };
    }
    Ok(Name::Text(text))
}

fn fold(text: &[u16]) -> Vec<u16> {
    String::from_utf16_lossy(text).to_uppercase().encode_utf16().collect()
}

impl Atoms {
    fn get(&mut self, a: u16) -> Result<&mut Atom> {
        self.all.get_mut(usize::from(a.wrapping_sub(FIRST))).and_then(Option::as_mut).ok_or(INVALID_HANDLE)
    }
}

impl Table {
    pub fn add(&self, n: Name) -> Result<u16> {
        let text = match n {
            Name::Number(n) => return Ok(n),
            Name::Text(t) => t,
        };
        let mut t = self.0.lock();
        let key = fold(&text);
        if let Some(a) = t.by_text.get(&key).copied() {
            t.get(a)?.refs += 1;
            return Ok(a);
        }
        let i = t.all.iter().position(Option::is_none).unwrap_or(t.all.len());
        if i > usize::from(u16::MAX - FIRST) {
            return Err(NO_MEMORY);
        }
        if i == t.all.len() {
            t.all.push(None);
        }
        t.all[i] = Some(Atom { text, refs: 1, pinned: false });
        let a = FIRST + i as u16;
        t.by_text.insert(key, a);
        Ok(a)
    }
    pub fn find(&self, n: Name) -> Result<u16> {
        match n {
            Name::Number(n) => Ok(n),
            Name::Text(t) => self.0.lock().by_text.get(&fold(&t)).copied().ok_or(OBJECT_NAME_NOT_FOUND),
        }
    }
    pub fn delete(&self, a: u16) -> Result<Status> {
        if a < FIRST {
            return if a == 0 { Err(INVALID_HANDLE) } else { Ok(SUCCESS) };
        }
        let mut t = self.0.lock();
        let e = t.get(a)?;
        if e.pinned {
            // STATUS_WAS_LOCKED
            return Ok(0x4000_0019);
        }
        e.refs -= 1;
        if e.refs == 0 {
            let key = fold(&e.text);
            t.by_text.remove(&key);
            t.all[usize::from(a - FIRST)] = None;
        }
        Ok(SUCCESS)
    }
    pub fn pin(&self, a: u16) -> Result<Status> {
        if a >= FIRST {
            self.0.lock().get(a)?.pinned = true;
        }
        Ok(SUCCESS)
    }
    /// The text of an atom, how often it was added, and whether it stays.
    pub fn query(&self, a: u16) -> Result<(Vec<u16>, u32, bool)> {
        match a {
            0 => Err(INVALID_PARAMETER),
            1..FIRST => Ok((format!("#{a}").encode_utf16().collect(), 1, true)),
            _ => self.0.lock().get(a).map(|e| (e.text.clone(), e.refs, e.pinned)),
        }
    }
}

/// The table for the calling thread: that of its window station, if win32k has one.
fn global() -> &'static Table {
    crate::km::global_atoms().unwrap_or(&kernel().atoms)
}

pub const TABLE: &[(&str, Handler)] = &[
    ("NtAddAtom", |cx| {
        cx.put(2, global().add(name(cx.a(0), Some(cx.d(1) / 2))?)?);
        Ok(SUCCESS)
    }),
    ("NtAddAtomEx", |cx| {
        cx.put(2, global().add(name(cx.a(0), Some(cx.d(1) / 2))?)?);
        Ok(SUCCESS)
    }),
    ("NtFindAtom", |cx| {
        cx.put(2, global().find(name(cx.a(0), Some(cx.d(1) / 2))?)?);
        Ok(SUCCESS)
    }),
    ("NtDeleteAtom", |cx| global().delete(cx.a(0) as u16)),
    ("NtQueryInformationAtom", |cx| {
        let (buf, len, ret) = (cx.a(2), cx.d(3), cx.a(4));
        if cx.d(1) != 0 {
            return Err(INVALID_INFO_CLASS);
        }
        // Uses, flags, length of the name, name.
        let (text, refs, pinned) = global().query(cx.a(0) as u16)?;
        let need = 6 + 2 * text.len() as u32 + 2;
        put(ret, need);
        if len < need {
            return Err(INFO_LENGTH_MISMATCH);
        }
        put(buf, [refs as u16, pinned.into(), 2 * text.len() as u16]);
        for (i, c) in text.iter().chain(&[0]).enumerate() {
            put(buf + 6 + 2 * i as u64, *c);
        }
        Ok(SUCCESS)
    }),
];

//! Security attributes of tokens: named lists of values that only part of the system may set.
//! Who an app is stands there, for example.
use super::Blob;
use crate::{status::*, vm};

/// It does not go to the processes that a process creates.
pub const NOT_INHERITED: u32 = 1;
const CASE_SENSITIVE: u32 = 2;
const UNIQUE: u32 = 0x40;

// Types of values.
const SIGNED: u16 = 1;
const UNSIGNED: u16 = 2;
const TEXT: u16 = 3;
const QUALIFIED: u16 = 4;
const SID: u16 = 5;
const BOOLEAN: u16 = 6;
const BYTES: u16 = 16;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Number(u64),
    Text(Vec<u16>),
    /// A name with a version.
    Qualified(u64, Vec<u16>),
    /// Also SIDs.
    Bytes(Vec<u8>),
}
#[derive(Clone, Debug, PartialEq)]
pub struct Claim {
    pub name: Vec<u16>,
    pub kind: u16,
    pub flags: u32,
    pub values: Vec<Value>,
}

/// What to do with one of those given.
#[derive(Clone, Copy, PartialEq)]
pub enum Change {
    Nothing,
    Add,
    Delete,
    Replace,
}

fn same(a: &[u16], b: &[u16]) -> bool {
    let upper = |s: &[u16]| String::from_utf16_lossy(s).to_uppercase();
    a == b || a.len() == b.len() && upper(a) == upper(b)
}
impl Claim {
    pub fn is(&self, name: &[u16]) -> bool {
        same(&self.name, name)
    }
    fn place(&self, v: &Value) -> Option<usize> {
        let exact = self.flags & CASE_SENSITIVE != 0;
        self.values.iter().position(|w| match (v, w) {
            (Value::Text(a), Value::Text(b)) if !exact => same(a, b),
            (Value::Qualified(n, a), Value::Qualified(m, b)) if !exact => n == m && same(a, b),
            _ => v == w,
        })
    }
    /// What tells a process from all others.
    pub fn of_process(number: u64, luid: u64) -> Claim {
        Claim {
            name: "TSA://ProcUnique".encode_utf16().collect(),
            kind: UNSIGNED,
            flags: NOT_INHERITED | UNIQUE,
            values: vec![Value::Number(number), Value::Number(luid)],
        }
    }
}

fn add(all: &mut Vec<Claim>, new: Claim) -> Result<()> {
    if new.values.is_empty() {
        return Err(INVALID_PARAMETER);
    }
    let i = all.iter().position(|c| c.is(&new.name)).unwrap_or_else(|| {
        all.push(Claim { values: vec![], ..new.clone() });
        all.len() - 1
    });
    let to = &mut all[i];
    if to.kind != new.kind {
        return Err(INVALID_PARAMETER);
    }
    for v in new.values {
        if to.place(&v).is_some() {
            return Err(OBJECT_NAME_COLLISION);
        }
        to.values.push(v);
    }
    Ok(())
}
/// Takes away the values given, or the whole if there are none.
fn delete(all: &mut Vec<Claim>, old: &Claim) -> Result<()> {
    let i = all.iter().position(|c| c.is(&old.name)).ok_or(NOT_FOUND)?;
    for v in &old.values {
        let at = all[i].place(v).ok_or(NOT_FOUND)?;
        all[i].values.remove(at);
    }
    if old.values.is_empty() || all[i].values.is_empty() {
        all.remove(i);
    }
    Ok(())
}
/// The attributes after all changes. If one cannot be made, none is.
pub fn change(all: &[Claim], changes: Vec<(Change, Claim)>) -> Result<Vec<Claim>> {
    let mut to = all.to_vec();
    for (what, claim) in changes {
        match what {
            Change::Nothing => {}
            Change::Add => add(&mut to, claim)?,
            Change::Delete => delete(&mut to, &claim)?,
            Change::Replace => {
                to.retain(|c| !c.is(&claim.name));
                if !claim.values.is_empty() {
                    add(&mut to, claim)?;
                }
            }
        }
    }
    Ok(to)
}

/// A UNICODE_STRING that must not be empty.
fn text(p: u64) -> Result<Vec<u16>> {
    let ((len, most), at): ((u16, u16), u64) = unsafe { (vm::read(p), vm::read(p + 8)) };
    if len == 0 || len > most || at == 0 {
        return Err(INVALID_PARAMETER);
    }
    Ok(unsafe { vm::elements(at, usize::from(len / 2)) })
}
/// The names that somebody asks for.
pub fn names(p: u64, n: u32) -> Result<Vec<Vec<u16>>> {
    (0..u64::from(n)).map(|i| text(p + 16 * i)).collect()
}
/// Reads what class 39 of NtSetInformationToken takes: whether all there are go first, then the
/// attributes and what to do with each.
pub fn read(p: u64) -> Result<(bool, Vec<(Change, Claim)>)> {
    const REPLACE_ALL: u32 = 1;
    const RESERVED: u32 = 0xFF00;
    let (from, operations): (u64, u64) = unsafe { (vm::read(p), vm::read(p + 8)) };
    if operations == 0 {
        return Err(INVALID_PARAMETER);
    }
    let anew = unsafe { vm::read::<u32>(operations) } == REPLACE_ALL;
    if from == 0 {
        return if anew { Ok((true, vec![])) } else { Err(INVALID_PARAMETER) };
    }
    let (version, reserved, n, at): (u16, u16, u32, u64) =
        unsafe { (vm::read(from), vm::read(from + 2), vm::read(from + 4), vm::read(from + 8)) };
    if version != 1 || reserved != 0 || (n == 0) != (at == 0) || n == 0 && !anew {
        return Err(INVALID_PARAMETER);
    }
    let one = |i: u64| {
        let p = at + 40 * i;
        let what = match unsafe { vm::read::<u32>(operations + 4 * i) } {
            // This is for all of them and stands at the first only.
            REPLACE_ALL if i > 0 => return Err(INVALID_PARAMETER),
            _ if anew => Change::Replace,
            0 => Change::Nothing,
            2 => Change::Add,
            3 => Change::Delete,
            4 => Change::Replace,
            _ => return Err(INVALID_PARAMETER),
        };
        let name = text(p)?;
        let (kind, reserved, flags, n, from): (u16, u16, u32, u32, u64) =
            unsafe { (vm::read(p + 16), vm::read(p + 18), vm::read(p + 20), vm::read(p + 24), vm::read(p + 32)) };
        if reserved != 0 || flags & RESERVED != 0 || n != 0 && from == 0 {
            return Err(INVALID_PARAMETER);
        }
        let value = |i: u64| {
            Ok(match kind {
                SIGNED | UNSIGNED | BOOLEAN => Value::Number(unsafe { vm::read(from + 8 * i) }),
                TEXT => Value::Text(text(from + 16 * i)?),
                QUALIFIED => Value::Qualified(unsafe { vm::read(from + 24 * i) }, text(from + 24 * i + 8)?),
                SID | BYTES => {
                    let (at, n): (u64, u32) = unsafe { (vm::read(from + 16 * i), vm::read(from + 16 * i + 8)) };
                    if at == 0 || n == 0 {
                        return Err(INVALID_PARAMETER);
                    }
                    Value::Bytes(unsafe { vm::bytes(at, n as usize) })
                }
                _ => return Err(INVALID_PARAMETER),
            })
        };
        let values = (0..u64::from(n)).map(value).collect::<Result<_>>()?;
        Ok((what, Claim { name, kind, flags, values }))
    };
    Ok((anew, (0..u64::from(n)).map(one).collect::<Result<_>>()?))
}

/// TOKEN_SECURITY_ATTRIBUTES_INFORMATION for `buf`: a head, what each is, and behind that
/// their names and values.
pub fn write(all: &[&Claim], buf: u64) -> Blob {
    const HEAD: usize = 16;
    const EACH: usize = 40;
    let start = HEAD + EACH * all.len();
    let b = Blob::default().w(1).w(0).d(all.len() as u32).q(if all.is_empty() { 0 } else { buf + HEAD as u64 });
    let (mut b, mut tail) = (b, vec![]);
    let at = |tail: &Vec<u8>| buf + (start + tail.len()) as u64;
    let align = |tail: &mut Vec<u8>| tail.resize(tail.len().next_multiple_of(8), 0);
    let wide = |s: &[u16]| s.iter().flat_map(|c| c.to_le_bytes()).collect::<Vec<u8>>();
    for c in all {
        let name = wide(&c.name);
        b = b.w(name.len() as u16).w(name.len() as u16).d(0).q(at(&tail));
        tail.extend(name);
        align(&mut tail);
        b = b.w(c.kind).w(0).d(c.flags).d(c.values.len() as u32).d(0).q(at(&tail));
        let size = match c.kind {
            SIGNED | UNSIGNED | BOOLEAN => 8,
            QUALIFIED => 24,
            _ => 16,
        };
        // The bytes that values point to lie behind the last value.
        let mut list = Blob::default();
        let (mut behind, base) = (vec![], at(&tail) + (size * c.values.len()) as u64);
        for v in &c.values {
            let p = base + behind.len() as u64;
            let string = |b: Blob, s: &[u8]| b.w(s.len() as u16).w(s.len() as u16).d(0).q(p);
            let (l, data) = match v {
                Value::Number(n) => (list.q(*n), vec![]),
                Value::Text(s) => (string(list, &wide(s)), wide(s)),
                Value::Qualified(n, s) => (string(list.q(*n), &wide(s)), wide(s)),
                Value::Bytes(s) => (list.q(p).d(s.len() as u32).d(0), s.clone()),
            };
            list = l;
            behind.extend(data);
            align(&mut behind);
        }
        tail.extend(list.0);
        tail.extend(behind);
    }
    b.0.extend(tail);
    b
}

/// The package and the app in it that a token stands for.
#[derive(Debug, PartialEq)]
pub struct App {
    pub package: Vec<u16>,
    pub app: Vec<u16>,
    /// The GUID that tells several of the same app apart.
    pub dynamic: Option<[u8; 16]>,
    /// Flags and origin of the package.
    pub claim: u64,
    /// Which of the attributes there are: SYSAPPID, PKG, SKUID, LI.
    pub present: u64,
}
/// A GUID from its text in braces.
fn guid(s: &str) -> Option<[u8; 16]> {
    let s = s.strip_prefix('{')?.strip_suffix('}')?;
    let parts: Vec<&str> = s.split('-').collect();
    if !parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12]) {
        return None;
    }
    let n = u128::from_str_radix(&parts.concat(), 16).ok()?;
    let mut b = n.to_be_bytes();
    // The first three parts are numbers.
    b[..4].reverse();
    b[4..6].reverse();
    b[6..8].reverse();
    Some(b)
}
pub fn find<'a>(all: &'a [Claim], name: &[u16]) -> Option<&'a Claim> {
    all.iter().find(|c| c.is(name))
}
pub fn app(all: &[Claim]) -> Option<App> {
    let find = |name: &str| find(all, &name.encode_utf16().collect::<Vec<_>>());
    let text = |v: &Value| if let Value::Text(s) = v { Some(s.clone()) } else { None };
    let id = find("WIN://SYSAPPID")?;
    let claim = find("WIN://PKG");
    let present = [Some(id), claim, find("WP://SKUID"), find("XBOX://LI")];
    Some(App {
        package: text(id.values.first()?)?,
        app: text(id.values.get(1)?)?,
        dynamic: id.values.get(3).and_then(text).and_then(|s| guid(&String::from_utf16_lossy(&s))),
        claim: claim.and_then(|c| c.values.first()).map_or(0, |v| if let Value::Number(n) = v { *n } else { 0 }),
        present: present.iter().enumerate().fold(0, |b, (i, c)| b | u64::from(c.is_some()) << i),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(name: &str, kind: u16, values: Vec<Value>) -> Claim {
        Claim { name: wide(name), kind, flags: 0, values }
    }
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }
    fn words(s: &[&str]) -> Vec<Value> {
        s.iter().map(|s| Value::Text(wide(s))).collect()
    }

    #[test]
    fn changes_are_made_all_or_not_at_all() {
        let old = vec![claim("a", 2, vec![Value::Number(1)]), claim("b", 3, words(&["x", "y"]))];
        let more = |v| (Change::Add, claim("A", 2, vec![Value::Number(v)]));
        assert_eq!(change(&old, vec![more(2)]).unwrap()[0].values, [Value::Number(1), Value::Number(2)]);
        assert_eq!(change(&old, vec![more(2), more(1)]), Err(OBJECT_NAME_COLLISION));
        // Another type, and nothing to add.
        assert_eq!(change(&old, vec![(Change::Add, claim("a", 1, vec![Value::Number(3)]))]), Err(INVALID_PARAMETER));
        assert_eq!(change(&old, vec![(Change::Add, claim("c", 1, vec![]))]), Err(INVALID_PARAMETER));
        // Values go one by one, and the attribute with the last.
        let less = |s: &[&str]| vec![(Change::Delete, claim("b", 3, words(s)))];
        assert_eq!(change(&old, less(&["X"])).unwrap()[1].values, words(&["y"]));
        assert_eq!(change(&old, less(&["x", "y"])).unwrap(), old[..1]);
        assert_eq!(change(&old, less(&[])).unwrap(), old[..1]);
        assert_eq!(change(&old, less(&["z"])), Err(NOT_FOUND));
        let new = claim("b", 1, vec![Value::Number(7)]);
        assert_eq!(change(&old, vec![(Change::Replace, new.clone())]).unwrap(), [old[0].clone(), new]);
    }
    #[test]
    fn what_is_written_reads_the_same() {
        let all = [
            claim("WIN://PKG", 2, vec![Value::Number(0x2_0001)]),
            claim("odd", 3, words(&["abc", "d"])),
            claim("n", 4, vec![Value::Qualified(9, wide("name"))]),
            claim("s", 5, vec![Value::Bytes(vec![1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0])]),
        ];
        let refs: Vec<&Claim> = all.iter().collect();
        let mut room = vec![0u64; 128];
        let at = room.as_mut_ptr() as u64;
        let b = write(&refs, at).0;
        assert!(b.len() <= 1024 && b.len() == write(&refs, 0).0.len());
        unsafe { vm::store(at, &b) };
        let mut operations = [2u32; 4];
        let whole = [at, operations.as_ptr() as u64];
        let (anew, back) = read(whole.as_ptr() as u64).unwrap();
        assert!(!anew && back.iter().all(|c| c.0 == Change::Add));
        assert_eq!(back.into_iter().map(|c| c.1).collect::<Vec<_>>(), all);
        operations[1] = 1;
        let whole = [at, operations.as_ptr() as u64];
        assert!(read(whole.as_ptr() as u64).is_err());
        assert_eq!(write(&[], 0x1000).0, [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
    #[test]
    fn an_app_is_told_by_its_attributes() {
        let id = claim("WIN://SYSAPPID", 3, words(&["P_1_x64__h", "App", "P_h"]));
        let of = |all: &[Claim]| app(all).map(|a| (a.package, a.app, a.claim, a.present));
        assert_eq!(of(&[]), None);
        assert_eq!(of(&[id.clone()]), Some((wide("P_1_x64__h"), wide("App"), 0, 1)));
        let pkg = claim("WIN://PKG", 2, vec![Value::Number(0x30001)]);
        let number = guid("{00112233-4455-6677-8899-AABBCCDDEEFF}").unwrap();
        assert_eq!(number[..9], [0x33, 0x22, 0x11, 0, 0x55, 0x44, 0x77, 0x66, 0x88]);
        assert_eq!(guid("{0011}"), None);
        let both = [id.clone(), pkg.clone()];
        assert_eq!(find(&both, &wide("win://pkg")), Some(&pkg));
        assert_eq!(find(&both[..1], &wide("WIN://PKG")), None);
        assert_eq!(of(&[id, pkg]), Some((wide("P_1_x64__h"), wide("App"), 0x30001, 3)));
    }
}

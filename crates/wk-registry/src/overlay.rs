//! Overlay format (little endian):
//!
//! ```text
//! header  "WKREGOV1", FNV-1a-64 of everything after this field,
//!         u8 has_base, base identity { u32 checksum, u64 timestamp, u32 size, u32 root }
//! key     u32 base cell or NONE, u8 flags, u64 last write, str16 name
//!         [META]     u8 link, bytes class (UTF-16), u8 has_security, bytes security
//!         [VALUES]   u32 n, n * { u32 base cell or NONE; if NONE: str16 name, u32 type, bytes data }
//!         [CHILDREN] u32 n, n * u32 cell of a deleted pristine subkey
//!         u32 n, n * key    (subkeys that are new or contain changes)
//! str16   u16 units, units        bytes   u32 length, bytes
//! ```
//!
//! Only non-volatile keys are written. Referring to pristine cells keeps
//! overlays small and ties them to one exact hive, hence the identity check.

use crate::error::{Error, Result};
use crate::name::Name;
use crate::registry::{
    Child, Key, KeyId, OwnValue, Registry, ValueRef, DIRTY_CHILDREN, DIRTY_META, DIRTY_VALUES,
    NO_CELL,
};
use std::io::Write;
use std::path::Path;

const MAGIC: &[u8; 8] = b"WKREGOV1";
const DIRTY_ALL: u8 = DIRTY_META | DIRTY_VALUES | DIRTY_CHILDREN;

fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

struct Out(Vec<u8>);

impl Out {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn units(&mut self, v: &[u16]) {
        v.iter()
            .for_each(|c| self.0.extend_from_slice(&c.to_le_bytes()));
    }
    fn str16(&mut self, v: &[u16]) -> Result<()> {
        let n = u16::try_from(v.len()).map_err(|_| Error::NameTooLong)?;
        self.0.extend_from_slice(&n.to_le_bytes());
        self.units(v);
        Ok(())
    }
    fn bytes(&mut self, v: &[u8]) {
        self.u32(v.len() as u32);
        self.0.extend_from_slice(v);
    }
    /// Reserves a count to be filled in by `patch`.
    fn hole(&mut self) -> usize {
        self.u32(0);
        self.0.len() - 4
    }
    fn patch(&mut self, at: usize, v: u32) {
        self.0[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
}

struct In<'a>(&'a [u8]);

impl<'a> In<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(Error::Corrupt);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Corrupt)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn units(&mut self, n: usize) -> Result<Vec<u16>> {
        let raw = self.take(n * 2)?;
        Ok(Name::Utf16Le(raw).to_vec())
    }
    fn str16(&mut self) -> Result<Vec<u16>> {
        let n = u16::from_le_bytes(self.array()?);
        self.units(n as usize)
    }
    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()?;
        self.take(n as usize)
    }
}

struct KeyHeader {
    base: u32,
    flags: u8,
    last_write: u64,
    name: Vec<u16>,
}

impl KeyHeader {
    fn read(r: &mut In<'_>) -> Result<KeyHeader> {
        let h = KeyHeader {
            base: r.u32()?,
            flags: r.u8()?,
            last_write: r.u64()?,
            name: r.str16()?,
        };
        if h.flags & !DIRTY_ALL != 0 || (h.base == NO_CELL && h.flags != DIRTY_ALL) {
            return Err(Error::Corrupt);
        }
        Ok(h)
    }
}

fn finish(body: Out) -> Vec<u8> {
    let mut out = Out(Vec::with_capacity(body.0.len() + 16));
    out.0.extend_from_slice(MAGIC);
    out.u64(fnv1a(&body.0));
    out.0.extend_from_slice(&body.0);
    out.0
}

impl Registry {
    /// Serialises all non-volatile modifications to the hive containing `key`,
    /// including those that came from an earlier overlay. Pass the result to
    /// [`Registry::load_hive`] together with the same pristine hive.
    pub fn save_overlay(&self, key: KeyId) -> Result<Vec<u8>> {
        let root = self.hive_root(key)?.0;
        let hive = self.key(root).hive;
        // Built-in keys are all volatile.
        if hive == 0 {
            return Err(Error::InvalidParameter);
        }
        // A parent's index is always lower than its children's.
        let mut needed = vec![false; self.keys.len()];
        for i in (root..self.keys.len() as u32).rev() {
            let k = self.key(i);
            if k.hive != hive || k.deleted || k.volatile {
                continue;
            }
            if k.dirty != 0 || k.base == NO_CELL {
                needed[i as usize] = true;
            }
            if needed[i as usize] && i != root {
                needed[k.parent as usize] = true;
            }
        }
        let mut out = Out(Vec::new());
        let base = self.mounts[hive as usize]
            .as_ref()
            .and_then(|m| m.base.as_ref());
        out.u8(base.is_some() as u8);
        let (checksum, timestamp, size, cell) = base.map_or((0, 0, 0, 0), |b| b.identity());
        out.u32(checksum);
        out.u64(timestamp);
        out.u32(size);
        out.u32(cell);
        self.write_changes(&mut out, self.key(root), &needed)?;
        Ok(finish(out))
    }

    /// Serialises the complete non-volatile subtree at `key`, independent of
    /// any pristine hive. Load it with `load_hive(path, None, Some(bytes))`.
    pub fn save_tree(&self, key: KeyId) -> Result<Vec<u8>> {
        self.key_info(key)?;
        let mut out = Out(vec![0; 21]);
        self.write_full(&mut out, self.key(key.0))?;
        Ok(finish(out))
    }

    fn write_head(&self, out: &mut Out, key: &Key, base: u32, flags: u8) -> Result<()> {
        out.u32(base);
        out.u8(flags);
        out.u64(key.last_write);
        out.str16(&key.name)?;
        if flags & DIRTY_META != 0 {
            out.u8(key.link as u8);
            out.u32(key.class.len() as u32 * 2);
            out.units(&key.class);
            let own = base == NO_CELL || key.security.is_some();
            out.u8(own as u8);
            out.bytes(if own { self.read_security(key)? } else { &[] });
        }
        if flags & DIRTY_VALUES != 0 {
            out.u32(key.values.len() as u32);
            for &v in &key.values {
                match v {
                    ValueRef::Cell(c) if base != NO_CELL => out.u32(c),
                    _ => {
                        let v = self.read_value(key.hive, v)?;
                        out.u32(NO_CELL);
                        out.str16(&v.name)?;
                        out.u32(v.ty);
                        out.bytes(&v.data);
                    }
                }
            }
        }
        Ok(())
    }

    fn write_changes(&self, out: &mut Out, key: &Key, needed: &[bool]) -> Result<()> {
        let flags = if key.base == NO_CELL {
            DIRTY_ALL
        } else {
            key.dirty
        };
        self.write_head(out, key, key.base, flags)?;
        if flags & DIRTY_CHILDREN != 0 {
            let mut deleted = Vec::new();
            if key.base != NO_CELL {
                let mut kept: Vec<u32> = key
                    .children
                    .iter()
                    .map(|&c| match c {
                        Child::Cell(c) => c,
                        Child::Key(i) if self.key(i).hive == key.hive => self.key(i).base,
                        Child::Key(_) => NO_CELL,
                    })
                    .collect();
                kept.sort_unstable();
                let pristine = self.load_key(key.hive, key.base, key.parent, key.depth)?;
                for c in pristine.children {
                    if let Child::Cell(c) = c {
                        if kept.binary_search(&c).is_err() {
                            deleted.push(c);
                        }
                    }
                }
            }
            out.u32(deleted.len() as u32);
            deleted.into_iter().for_each(|c| out.u32(c));
        }
        let hole = out.hole();
        let mut n = 0;
        for &c in &key.children {
            if let Child::Key(i) = c {
                if needed[i as usize] && self.key(i).hive == key.hive {
                    self.write_changes(out, self.key(i), needed)?;
                    n += 1;
                }
            }
        }
        out.patch(hole, n);
        Ok(())
    }

    fn write_full(&self, out: &mut Out, key: &Key) -> Result<()> {
        self.write_head(out, key, NO_CELL, DIRTY_ALL)?;
        out.u32(0);
        let hole = out.hole();
        let mut n = 0;
        for &c in &key.children {
            match c {
                Child::Key(i) => {
                    let child = self.key(i);
                    if child.volatile || child.hive != key.hive {
                        continue;
                    }
                    self.write_full(out, child)?;
                }
                // The parent index is not looked at while writing.
                Child::Cell(c) => {
                    self.write_full(out, &self.load_key(key.hive, c, 0, key.depth + 1)?)?
                }
            }
            n += 1;
        }
        out.patch(hole, n);
        Ok(())
    }

    /// Applies an overlay to a freshly mounted, still pristine hive root. On
    /// error the mount is left half modified and must be discarded.
    pub(crate) fn apply_overlay(&mut self, root: u32, bytes: &[u8]) -> Result<()> {
        let mut r = In(bytes);
        if r.take(8)? != MAGIC || r.u64()? != fnv1a(r.0) {
            return Err(Error::Corrupt);
        }
        let has_base = r.u8()? != 0;
        let identity = (r.u32()?, r.u64()?, r.u32()?, r.u32()?);
        let hive = self.key(root).hive;
        let actual = self.hive(hive).ok().map(|h| h.identity());
        if actual != has_base.then_some(identity) {
            return Err(Error::OverlayMismatch);
        }
        let head = KeyHeader::read(&mut r)?;
        if head.base != self.key(root).base {
            return Err(Error::Corrupt);
        }
        self.apply_key(root, &head, &mut r)?;
        if !r.0.is_empty() {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    // Recursion depth is bounded by the key depth limit in push_key/load_key.
    fn apply_key(&mut self, i: u32, head: &KeyHeader, r: &mut In<'_>) -> Result<()> {
        let at = i as usize;
        let hive = self.keys[at].hive;
        self.keys[at].last_write = head.last_write;
        self.keys[at].dirty = head.flags;
        if head.flags & DIRTY_META != 0 {
            self.keys[at].link = r.u8()? != 0;
            let class_len = r.u32()? as usize;
            self.keys[at].class = r.units(class_len / 2)?;
            let own = r.u8()? != 0;
            let security = r.bytes()?;
            self.keys[at].security = own.then(|| security.to_vec());
        }
        if head.flags & DIRTY_VALUES != 0 {
            self.keys[at].values.clear();
            for _ in 0..r.u32()? {
                let cell = r.u32()?;
                let v = if cell == NO_CELL {
                    let (name, ty) = (r.str16()?, r.u32()?);
                    self.alloc_value(OwnValue {
                        name,
                        ty,
                        data: r.bytes()?.to_vec(),
                    })?
                } else {
                    self.hive(hive)?.value(cell)?;
                    ValueRef::Cell(cell)
                };
                self.keys[at].values.push(v);
            }
        }
        if head.flags & DIRTY_CHILDREN != 0 {
            let mut deleted = Vec::new();
            for _ in 0..r.u32()? {
                deleted.push(r.u32()?);
            }
            deleted.sort_unstable();
            self.keys[at]
                .children
                .retain(|c| !matches!(c, Child::Cell(c) if deleted.binary_search(c).is_ok()));
        }

        // Take out every pristine child that has a record before inserting any,
        // so that renames may swap names.
        let mut pending = Vec::new();
        let count = r.u32()?;
        for _ in 0..count {
            let child_head = KeyHeader::read(r)?;
            let depth = self.keys[at].depth + 1;
            let child = if child_head.base == NO_CELL {
                self.push_key(Key::new(i, hive, depth, child_head.name.clone(), false))?
            } else {
                let find = |c: &Child| *c == Child::Cell(child_head.base);
                let index = self.keys[at]
                    .children
                    .iter()
                    .position(find)
                    .ok_or(Error::Corrupt)?;
                let child = self.materialise(i, index)?;
                self.keys[at].children.remove(index);
                self.keys[child as usize].name = child_head.name.clone();
                child
            };
            self.apply_key(child, &child_head, r)?;
            pending.push(child);
        }
        for child in pending {
            self.attach(i, child).map_err(|_| Error::Corrupt)?;
        }
        Ok(())
    }
}

/// Writes `bytes` to `path` so that a crash leaves either the old or the new
/// contents. The file is readable by its owner only, since overlays of SAM and
/// SECURITY hold credentials.
pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp{}", std::process::id()));
    let tmp = Path::new(&tmp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    // A leftover from a crashed process with the same pid.
    let _ = std::fs::remove_file(tmp);
    let result = options.open(tmp).and_then(|mut f| {
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(tmp, path)
    });
    if result.is_err() {
        let _ = std::fs::remove_file(tmp);
        return result;
    }
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    std::fs::File::open(dir.unwrap_or(Path::new(".")))?.sync_all()
}

//! Lazy, read-only access to a `regf` primary hive file.
//!
//! Nothing is parsed up front except the 4 KiB base block. Every accessor
//! validates the cell it touches, so arbitrary input yields errors, not panics.

use crate::error::{Error, Result};
use crate::name::Name;
use std::borrow::Cow;

/// Offset of a cell relative to the first hive bin.
pub type CellOffset = u32;

pub const KEY_FLAG_SYMLINK: u16 = 0x10;
pub(crate) const KEY_FLAG_COMPRESSED_NAME: u16 = 0x20;
const KEY_FLAG_PREDEFINED_HANDLE: u16 = 0x40;
pub(crate) const VALUE_FLAG_COMPRESSED_NAME: u16 = 1;

pub(crate) const BASE_BLOCK: usize = 4096;
pub(crate) const NO_CELL: u32 = u32::MAX;
pub(crate) const DATA_INLINE: u32 = 0x8000_0000;
pub(crate) const BIG_DATA_SEGMENT: usize = 16344;
pub(crate) const NK_FIXED: usize = 76;
pub(crate) const VK_FIXED: usize = 20;

/// Backing bytes of a hive. A mapped file is passed as `Static`; the mapping
/// must then outlive the registry and must not change underneath it.
pub enum HiveBytes {
    Owned(Vec<u8>),
    Static(&'static [u8]),
}

impl HiveBytes {
    fn get(&self) -> &[u8] {
        match self {
            HiveBytes::Owned(v) => v,
            HiveBytes::Static(s) => s,
        }
    }
}

impl From<Vec<u8>> for HiveBytes {
    fn from(v: Vec<u8>) -> Self {
        HiveBytes::Owned(v)
    }
}

impl From<&'static [u8]> for HiveBytes {
    fn from(s: &'static [u8]) -> Self {
        HiveBytes::Static(s)
    }
}

pub struct Hive {
    bytes: HiveBytes,
    bins_end: usize,
    root: CellOffset,
    timestamp: u64,
    checksum: u32,
    minor: u32,
    dirty: bool,
}

/// Decoded `nk` cell.
#[derive(Clone, Copy, Debug)]
pub struct KeyNode<'a> {
    pub flags: u16,
    /// How a key of a differencing hive changes the one below.
    pub layer: u8,
    pub last_write: u64,
    pub parent: CellOffset,
    pub subkey_count: u32,
    pub value_count: u32,
    /// Class name length in bytes.
    pub class_len: u16,
    pub name: Name<'a>,
    subkey_list: CellOffset,
    value_list: CellOffset,
    security: CellOffset,
    class: CellOffset,
}

/// Decoded `vk` cell.
#[derive(Clone, Copy, Debug)]
pub struct ValueNode<'a> {
    pub name: Name<'a>,
    pub flags: u16,
    pub ty: u32,
    pub data_len: u32,
    inline: Option<[u8; 4]>,
    data: CellOffset,
    cell: &'a [u8],
}

fn u16_at(b: &[u8], off: usize) -> Result<u16> {
    match b.get(off..off + 2) {
        Some(s) => Ok(u16::from_le_bytes([s[0], s[1]])),
        None => Err(Error::Corrupt),
    }
}

fn u32_at(b: &[u8], off: usize) -> Result<u32> {
    match b.get(off..off + 4) {
        Some(s) => Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]])),
        None => Err(Error::Corrupt),
    }
}

fn u64_at(b: &[u8], off: usize) -> Result<u64> {
    Ok(u32_at(b, off)? as u64 | (u32_at(b, off + 4)? as u64) << 32)
}

/// Checksum of a base block, stored at offset 508.
pub fn base_block_checksum(block: &[u8]) -> u32 {
    let sum = block
        .as_chunks::<4>()
        .0
        .iter()
        .take(127)
        .fold(0, |x, c| x ^ u32::from_le_bytes(*c));
    match sum {
        0 => 1,
        u32::MAX => u32::MAX - 1,
        s => s,
    }
}

/// The file of a hive that has only its root, without a descriptor: one bin with one key.
pub fn empty_hive(now: u64) -> Vec<u8> {
    const BIN: usize = 4096;
    const KEY: usize = 88;
    let mut b = vec![0; BASE_BLOCK + BIN];
    fn put(b: &mut [u8], at: usize, bytes: &[u8]) {
        b[at..at + bytes.len()].copy_from_slice(bytes);
    }
    put(&mut b, 0, b"regf");
    put(&mut b, 12, &now.to_le_bytes());
    // Both sequence numbers, the version 1.5, the format, the root and the size of the bins.
    for (at, v) in [(4, 1), (8, 1), (20, 1), (24, 5), (32, 1), (36, 32), (40, BIN as u32), (44, 1)] {
        put(&mut b, at, &u32::to_le_bytes(v));
    }
    let sum = base_block_checksum(&b);
    put(&mut b, 508, &sum.to_le_bytes());
    let bin = &mut b[BASE_BLOCK..];
    put(bin, 0, b"hbin");
    put(bin, 8, &(BIN as u32).to_le_bytes());
    put(bin, 20, &now.to_le_bytes());
    put(bin, 32, &(-(KEY as i32)).to_le_bytes());
    // The rest of the bin is free.
    put(bin, 32 + KEY, &((BIN - 32 - KEY) as u32).to_le_bytes());
    let key = &mut bin[36..];
    put(key, 0, b"nk");
    // The root of a hive, which cannot be deleted.
    put(key, 2, &(0xC | KEY_FLAG_COMPRESSED_NAME).to_le_bytes());
    put(key, 4, &now.to_le_bytes());
    // No parent, lists of subkeys and values, descriptor and class.
    for at in [16, 28, 32, 40, 44, 48] {
        put(key, at, &NO_CELL.to_le_bytes());
    }
    put(key, 72, &4u16.to_le_bytes());
    put(key, NK_FIXED, b"ROOT");
    b
}

impl Hive {
    pub fn new(bytes: impl Into<HiveBytes>) -> Result<Hive> {
        let bytes = bytes.into();
        let b = bytes.get();
        if b.len() < BASE_BLOCK || &b[..4] != b"regf" {
            return Err(Error::NotRegistryFile);
        }
        let (major, minor) = (u32_at(b, 20)?, u32_at(b, 24)?);
        let (file_type, format) = (u32_at(b, 28)?, u32_at(b, 32)?);
        if major != 1 || !(2..=6).contains(&minor) || file_type != 0 || format != 1 {
            return Err(Error::NotRegistryFile);
        }
        let checksum = u32_at(b, 508)?;
        if checksum != base_block_checksum(b) {
            return Err(Error::Corrupt);
        }
        let bins_end = BASE_BLOCK
            .checked_add(u32_at(b, 40)? as usize)
            .filter(|&e| e <= b.len())
            .ok_or(Error::Corrupt)?;
        let hive = Hive {
            root: u32_at(b, 36)?,
            timestamp: u64_at(b, 12)?,
            dirty: u32_at(b, 4)? != u32_at(b, 8)?,
            bins_end,
            checksum,
            minor,
            bytes,
        };
        hive.key(hive.root)?;
        Ok(hive)
    }

    pub fn root(&self) -> CellOffset {
        self.root
    }

    pub fn minor_version(&self) -> u32 {
        self.minor
    }

    /// The hive was not cleanly written; its `.LOG1`/`.LOG2` files hold
    /// changes that this reader does not replay.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// (header checksum, header timestamp, bins size, root cell)
    pub(crate) fn identity(&self) -> (u32, u64, u32, u32) {
        let size = (self.bins_end - BASE_BLOCK) as u32;
        (self.checksum, self.timestamp, size, self.root)
    }

    fn bins(&self) -> &[u8] {
        &self.bytes.get()[BASE_BLOCK..self.bins_end]
    }

    fn cell(&self, off: CellOffset) -> Result<&[u8]> {
        let bins = self.bins();
        let start = off as usize;
        if off == NO_CELL || start % 8 != 0 || start >= bins.len() {
            return Err(Error::Corrupt);
        }
        // Allocated cells store their size negated.
        let size = u32_at(bins, start)? as i32;
        if size > -8 {
            return Err(Error::Corrupt);
        }
        let end = start + size.unsigned_abs() as usize;
        bins.get(start + 4..end).ok_or(Error::Corrupt)
    }

    fn name(bytes: &[u8], compressed: bool) -> Name<'_> {
        if compressed {
            Name::Latin1(bytes)
        } else {
            Name::Utf16Le(bytes)
        }
    }

    pub fn key(&self, off: CellOffset) -> Result<KeyNode<'_>> {
        let c = self.cell(off)?;
        if c.len() < NK_FIXED || &c[..2] != b"nk" {
            return Err(Error::Corrupt);
        }
        let flags = u16_at(c, 2)?;
        let name_len = u16_at(c, 72)? as usize;
        let name = c.get(NK_FIXED..NK_FIXED + name_len).ok_or(Error::Corrupt)?;
        // Predefined-handle keys reuse the value count for the handle.
        let has_values = flags & KEY_FLAG_PREDEFINED_HANDLE == 0;
        Ok(KeyNode {
            flags,
            layer: c[13] & 3,
            last_write: u64_at(c, 4)?,
            parent: u32_at(c, 16)?,
            subkey_count: u32_at(c, 20)?,
            subkey_list: u32_at(c, 28)?,
            value_count: if has_values { u32_at(c, 36)? } else { 0 },
            value_list: u32_at(c, 40)?,
            security: u32_at(c, 44)?,
            class: u32_at(c, 48)?,
            class_len: u16_at(c, 74)?,
            name: Self::name(name, flags & KEY_FLAG_COMPRESSED_NAME != 0),
        })
    }

    /// Cells of the subkeys in stored order. The cells themselves are not
    /// checked; use [`Hive::key`].
    pub fn subkeys(&self, key: &KeyNode<'_>) -> Result<Vec<CellOffset>> {
        let count = key.subkey_count as usize;
        if count == 0 {
            return Ok(Vec::new());
        }
        // Each real subkey needs a cell of its own.
        if count > self.bins().len() / NK_FIXED {
            return Err(Error::Corrupt);
        }
        let mut out = Vec::new();
        let list = self.cell(key.subkey_list)?;
        if list.starts_with(b"ri") {
            for i in 0..u16_at(list, 2)? as usize {
                let leaf = self.cell(u32_at(list, 4 + 4 * i)?)?;
                Self::read_leaf(leaf, count, &mut out)?;
            }
        } else {
            Self::read_leaf(list, count, &mut out)?;
        }
        if out.len() != count {
            return Err(Error::Corrupt);
        }
        Ok(out)
    }

    fn read_leaf(leaf: &[u8], max: usize, out: &mut Vec<CellOffset>) -> Result<()> {
        let stride = match leaf.get(..2) {
            Some(b"lf") | Some(b"lh") => 8,
            Some(b"li") => 4,
            _ => return Err(Error::Corrupt),
        };
        let n = u16_at(leaf, 2)? as usize;
        // An empty leaf is never written and would let an index waste time.
        if n == 0 || out.len() + n > max {
            return Err(Error::Corrupt);
        }
        for i in 0..n {
            out.push(u32_at(leaf, 4 + stride * i)?);
        }
        Ok(())
    }

    /// Cells of the values in stored order. The cells themselves are not
    /// checked; use [`Hive::value`].
    pub fn values(&self, key: &KeyNode<'_>) -> Result<Vec<CellOffset>> {
        if key.value_count == 0 {
            return Ok(Vec::new());
        }
        let list = self.cell(key.value_list)?;
        let count = key.value_count as usize;
        if count > list.len() / 4 {
            return Err(Error::Corrupt);
        }
        (0..count).map(|i| u32_at(list, 4 * i)).collect()
    }

    pub fn value(&self, off: CellOffset) -> Result<ValueNode<'_>> {
        let c = self.cell(off)?;
        if c.len() < VK_FIXED || &c[..2] != b"vk" {
            return Err(Error::Corrupt);
        }
        let name_len = u16_at(c, 2)? as usize;
        let name = c.get(VK_FIXED..VK_FIXED + name_len).ok_or(Error::Corrupt)?;
        let raw_len = u32_at(c, 4)?;
        let data_len = raw_len & !DATA_INLINE;
        let inline = if raw_len & DATA_INLINE != 0 {
            if data_len > 4 {
                return Err(Error::Corrupt);
            }
            Some([c[8], c[9], c[10], c[11]])
        } else {
            None
        };
        if data_len as usize > self.bins().len() {
            return Err(Error::Corrupt);
        }
        Ok(ValueNode {
            name: Self::name(name, u16_at(c, 16)? & VALUE_FLAG_COMPRESSED_NAME != 0),
            flags: u16_at(c, 16)?,
            ty: u32_at(c, 12)?,
            data_len,
            inline,
            data: u32_at(c, 8)?,
            cell: c,
        })
    }

    /// Value data; borrowed unless it is split over several cells.
    pub fn value_data<'a>(&'a self, value: &ValueNode<'a>) -> Result<Cow<'a, [u8]>> {
        let len = value.data_len as usize;
        if len == 0 {
            return Ok(Cow::Borrowed(&[]));
        }
        if value.inline.is_some() {
            return value
                .cell
                .get(8..8 + len)
                .map(Cow::Borrowed)
                .ok_or(Error::Corrupt);
        }
        let cell = self.cell(value.data)?;
        if let Some(d) = cell.get(..len) {
            return Ok(Cow::Borrowed(d));
        }
        if len <= BIG_DATA_SEGMENT || !cell.starts_with(b"db") {
            return Err(Error::Corrupt);
        }
        if u16_at(cell, 2)? as usize != len.div_ceil(BIG_DATA_SEGMENT) {
            return Err(Error::Corrupt);
        }
        let segments = self.cell(u32_at(cell, 4)?)?;
        let mut out = Vec::new();
        while out.len() < len {
            let segment = self.cell(u32_at(segments, out.len() / BIG_DATA_SEGMENT * 4)?)?;
            let want = (len - out.len()).min(BIG_DATA_SEGMENT);
            out.extend_from_slice(segment.get(..want).ok_or(Error::Corrupt)?);
        }
        Ok(Cow::Owned(out))
    }

    pub fn class(&self, key: &KeyNode<'_>) -> Result<Vec<u16>> {
        if key.class_len == 0 || key.class == NO_CELL {
            return Ok(Vec::new());
        }
        let raw = self.cell(key.class)?.get(..key.class_len as usize);
        Ok(Name::Utf16Le(raw.ok_or(Error::Corrupt)?).to_vec())
    }

    /// Self-relative security descriptor; empty when the key has none.
    pub fn security(&self, key: &KeyNode<'_>) -> Result<&[u8]> {
        if key.security == NO_CELL {
            return Ok(&[]);
        }
        let c = self.cell(key.security)?;
        if !c.starts_with(b"sk") {
            return Err(Error::Corrupt);
        }
        let len = u32_at(c, 16)? as usize;
        c.get(20..).and_then(|d| d.get(..len)).ok_or(Error::Corrupt)
    }
}

//! Writes a key with all below it as a `regf` file of its own.

use crate::error::{Error, Result};
use crate::name::upcase;
use crate::regf::{
    base_block_checksum, BASE_BLOCK, BIG_DATA_SEGMENT, DATA_INLINE, KEY_FLAG_COMPRESSED_NAME,
    KEY_FLAG_SYMLINK, NK_FIXED, NO_CELL, VALUE_FLAG_COMPRESSED_NAME, VK_FIXED,
};
use crate::registry::{Child, KeyId, Registry};
use std::collections::HashMap;

const BIN: usize = 4096;
const BIN_HEADER: usize = 32;
/// What a leaf that fills a bin of 4 KiB holds.
const LEAF: usize = 507;
/// A root, which cannot be deleted.
const KEY_FLAGS_ROOT: u16 = 0xC;

/// The bins of a hive. A cell lies in one bin, and a bin has no space that is in no cell.
#[derive(Default)]
struct Bins {
    bytes: Vec<u8>,
    /// Where the free space of the last bin begins.
    free: usize,
}

impl Bins {
    fn close(&mut self) {
        let rest = self.bytes.len() - self.free;
        if rest > 0 {
            put(&mut self.bytes, self.free, &(rest as u32).to_le_bytes());
        }
        self.free = self.bytes.len();
    }

    /// A new cell with room for `len` bytes, which are zero.
    fn cell(&mut self, len: usize) -> Result<u32> {
        let size = (len + 4).next_multiple_of(8);
        if size > self.bytes.len() - self.free {
            self.close();
            let (start, bin) = (self.bytes.len(), (BIN_HEADER + size).next_multiple_of(BIN));
            // Offsets have a bit less than 32 bits.
            if start + bin > i32::MAX as usize {
                return Err(Error::InsufficientResources);
            }
            self.bytes.resize(start + bin, 0);
            put(&mut self.bytes, start, b"hbin");
            put(&mut self.bytes, start + 4, &(start as u32).to_le_bytes());
            put(&mut self.bytes, start + 8, &(bin as u32).to_le_bytes());
            self.free = start + BIN_HEADER;
        }
        let at = self.free;
        put(&mut self.bytes, at, &(-(size as i32)).to_le_bytes());
        self.free += size;
        Ok(at as u32)
    }

    fn put(&mut self, cell: u32, at: usize, bytes: &[u8]) {
        put(&mut self.bytes, cell as usize + 4 + at, bytes);
    }

    fn with(&mut self, bytes: &[u8]) -> Result<u32> {
        let c = self.cell(bytes.len())?;
        self.put(c, 0, bytes);
        Ok(c)
    }

    fn data(&mut self, data: &[u8], split: bool) -> Result<u32> {
        if !split || data.len() <= BIG_DATA_SEGMENT {
            return self.with(data);
        }
        let mut list = Vec::new();
        for part in data.chunks(BIG_DATA_SEGMENT) {
            // All segments are of one size, with four bytes that are not used.
            let c = self.cell(BIG_DATA_SEGMENT + 4)?;
            self.put(c, 0, part);
            list.extend(c.to_le_bytes());
        }
        let count = u16::try_from(list.len() / 4).map_err(|_| Error::InsufficientResources)?;
        let list = self.with(&list)?;
        let mut head = b"db".to_vec();
        head.extend(count.to_le_bytes());
        head.extend(list.to_le_bytes());
        head.extend([0; 4]);
        self.with(&head)
    }
}

fn put(b: &mut [u8], at: usize, bytes: &[u8]) {
    b[at..at + bytes.len()].copy_from_slice(bytes);
}

fn wide(units: &[u16]) -> Vec<u8> {
    units.iter().flat_map(|c| c.to_le_bytes()).collect()
}

/// A name in one byte for each character, if all have room there.
fn stored(name: &[u16]) -> (Vec<u8>, bool) {
    match name.iter().map(|&c| u8::try_from(c)).collect() {
        Ok(narrow) => (narrow, true),
        Err(_) => (wide(name), false),
    }
}

/// What a leaf has next to the offset of a key: the start of the name, or since 1.5 its hash.
fn hint(name: &[u16], latest: bool) -> [u8; 4] {
    if latest {
        let add = |h: u32, &c: &u16| h.wrapping_mul(37).wrapping_add(upcase(c).into());
        return name.iter().fold(0, add).to_le_bytes();
    }
    let mut h = [0; 4];
    if let (narrow, true) = stored(name) {
        h.iter_mut().zip(narrow).for_each(|(h, c)| *h = c);
    }
    h
}

impl Registry {
    /// The file of a hive whose root is `key`, with all keys below that are not volatile. Of
    /// version 1.5, or else 1.3, which older systems know as well.
    pub fn save_hive(&self, key: KeyId, latest: bool, now: u64) -> Result<Vec<u8>> {
        self.key_info(key)?;
        let mut bins = Bins::default();
        // Descriptors, which keys share: their cells and how many keys have each.
        let mut secured: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut descriptors: Vec<(u32, u32)> = Vec::new();
        let name = &self.key(key.0).name;
        let root = bins.cell(NK_FIXED + stored(name).0.len())?;
        let hive = self.key(key.0).hive;
        let mut todo = vec![(Child::Key(key.0), root, NO_CELL, 0)];
        while let Some((from, cell, parent, depth)) = todo.pop() {
            let loaded;
            let k = match from {
                Child::Key(i) => self.key(i),
                Child::Cell(c) => {
                    loaded = self.load_key(hive, c, 0, depth)?;
                    &loaded
                }
            };
            let (name, narrow) = stored(&k.name);
            let mut flags = if narrow { KEY_FLAG_COMPRESSED_NAME } else { 0 };
            flags |= if k.link { KEY_FLAG_SYMLINK } else { 0 };
            flags |= if cell == root { KEY_FLAGS_ROOT } else { 0 };

            let (mut children, mut longest, mut longest_class) = (Vec::new(), 0, 0);
            for &c in &k.children {
                let (name, class) = match c {
                    Child::Key(i) if self.key(i).volatile => continue,
                    Child::Key(i) => (self.key(i).name.clone(), self.key(i).class.len() * 2),
                    Child::Cell(c) => {
                        let n = self.hive(hive)?.key(c)?;
                        (n.name.to_vec(), n.class_len.into())
                    }
                };
                longest = longest.max(name.len() * 2);
                longest_class = longest_class.max(class);
                let to = bins.cell(NK_FIXED + stored(&name).0.len())?;
                children.push((to, hint(&name, latest)));
                todo.push((c, to, cell, depth + 1));
            }
            let mut leaves = Vec::new();
            for part in children.chunks(LEAF) {
                let mut leaf = if latest { *b"lh" } else { *b"lf" }.to_vec();
                leaf.extend((part.len() as u16).to_le_bytes());
                part.iter().for_each(|(c, h)| {
                    leaf.extend(c.to_le_bytes());
                    leaf.extend(h);
                });
                leaves.push(bins.with(&leaf)?);
            }
            let subkeys = match leaves[..] {
                [] => NO_CELL,
                [one] => one,
                _ => {
                    let mut index = b"ri".to_vec();
                    let count = u16::try_from(leaves.len()).map_err(|_| Error::InsufficientResources)?;
                    index.extend(count.to_le_bytes());
                    leaves.iter().for_each(|c| index.extend(c.to_le_bytes()));
                    bins.with(&index)?
                }
            };

            let (mut values, mut longest_value, mut longest_data) = (Vec::new(), 0, 0);
            for &v in &k.values {
                let v = self.read_value(hive, v)?;
                longest_value = longest_value.max(v.name.len() * 2);
                longest_data = longest_data.max(v.data.len());
                let (name, narrow) = stored(&v.name);
                let (mut len, mut data) = (v.data.len() as u32, [0; 4]);
                if v.data.len() <= 4 {
                    len |= DATA_INLINE;
                    put(&mut data, 0, &v.data);
                } else {
                    data = bins.data(&v.data, latest)?.to_le_bytes();
                }
                let c = bins.cell(VK_FIXED + name.len())?;
                bins.put(c, 0, b"vk");
                bins.put(c, 2, &(name.len() as u16).to_le_bytes());
                bins.put(c, 4, &len.to_le_bytes());
                bins.put(c, 8, &data);
                bins.put(c, 12, &v.ty.to_le_bytes());
                bins.put(c, 16, &(if narrow { VALUE_FLAG_COMPRESSED_NAME } else { 0 }).to_le_bytes());
                bins.put(c, VK_FIXED, &name);
                values.extend(c.to_le_bytes());
            }
            let list = if values.is_empty() { NO_CELL } else { bins.with(&values)? };

            let descriptor = self.read_security(k)?;
            let security = if descriptor.is_empty() {
                NO_CELL
            } else if let Some(&i) = secured.get(descriptor) {
                descriptors[i].1 += 1;
                descriptors[i].0
            } else {
                let c = bins.cell(20 + descriptor.len())?;
                bins.put(c, 0, b"sk");
                bins.put(c, 16, &(descriptor.len() as u32).to_le_bytes());
                bins.put(c, 20, descriptor);
                secured.insert(descriptor.to_vec(), descriptors.len());
                descriptors.push((c, 1));
                c
            };
            let class = if k.class.is_empty() { NO_CELL } else { bins.with(&wide(&k.class))? };

            bins.put(cell, 0, b"nk");
            bins.put(cell, 2, &flags.to_le_bytes());
            bins.put(cell, 4, &k.last_write.to_le_bytes());
            for (at, v) in [
                (16, parent),
                (20, children.len() as u32),
                (28, subkeys),
                (32, NO_CELL),
                (36, k.values.len() as u32),
                (40, list),
                (44, security),
                (48, class),
                (52, longest as u32),
                (56, longest_class as u32),
                (60, longest_value as u32),
                (64, longest_data as u32),
            ] {
                bins.put(cell, at, &v.to_le_bytes());
            }
            bins.put(cell, 72, &(name.len() as u16).to_le_bytes());
            bins.put(cell, 74, &(k.class.len() as u16 * 2).to_le_bytes());
            bins.put(cell, NK_FIXED, &name);
        }
        // The descriptors form a ring.
        for (i, &(c, keys)) in descriptors.iter().enumerate() {
            let n = descriptors.len();
            bins.put(c, 4, &descriptors[(i + 1) % n].0.to_le_bytes());
            bins.put(c, 8, &descriptors[(i + n - 1) % n].0.to_le_bytes());
            bins.put(c, 12, &keys.to_le_bytes());
        }
        bins.close();

        let mut file = vec![0; BASE_BLOCK];
        put(&mut file, 0, b"regf");
        put(&mut file, 12, &now.to_le_bytes());
        let (size, minor) = (bins.bytes.len() as u32, if latest { 5 } else { 3 });
        // Both sequence numbers, the version, the format, the root and the size of the bins.
        for (at, v) in [(4, 1), (8, 1), (20, 1), (24, minor), (32, 1), (36, root), (40, size), (44, 1)] {
            put(&mut file, at, &u32::to_le_bytes(v));
        }
        let sum = base_block_checksum(&file);
        put(&mut file, 508, &sum.to_le_bytes());
        // The first bin has the time as well.
        put(&mut bins.bytes, 20, &now.to_le_bytes());
        file.append(&mut bins.bytes);
        Ok(file)
    }
}

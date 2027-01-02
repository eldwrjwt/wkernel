//! Resources of images, and of files mapped as they are on disk.
use super::{Out as _, exports, image, state};
use crate::{kernel, status::*, vm::*, vm};

const DATA_NOT_FOUND: Status = 0xC000_0089;
const TYPE_NOT_FOUND: Status = 0xC000_008A;
const NAME_NOT_FOUND: Status = 0xC000_008B;
const LANG_NOT_FOUND: Status = 0xC000_0204;
/// High bit of an entry: the name is text, or the entry is another directory.
const HIGH: u32 = 0x8000_0000;

type Result<T> = std::result::Result<T, Status>;

/// How much can be read from `addr` on.
fn extent(addr: u64) -> u64 {
    if let Some(d) = image::at(addr) {
        return d.base + u64::from(d.pe.image_size) - addr;
    }
    if addr >= guest_end() {
        let v = state().views.lock();
        return v.range(..=addr).next_back().map_or(0, |(at, v)| (at + v.size()).saturating_sub(addr));
    }
    let vm = kernel::vm();
    let mut end = addr;
    let mut whole = None;
    while let Ok(i) = vm.query(end) {
        let readable = i.state == MEM_COMMIT && i.protect & (PAGE_GUARD | 1) == 0;
        if !readable || *whole.get_or_insert(i.alloc_base) != i.alloc_base {
            break;
        }
        end = i.base + i.size;
    }
    end - addr
}

/// An image, whose contents nobody has checked.
struct Image<'a> {
    bytes: &'a [u8],
    /// Laid out as in the file.
    flat: bool,
    /// Where the sections are described, and how many there are.
    sections: (usize, usize),
    /// Offset of the resources.
    root: usize,
}

impl Image<'_> {
    fn w(&self, at: usize) -> Result<u16> {
        let b = at.checked_add(2).and_then(|e| self.bytes.get(at..e)).ok_or(INVALID_IMAGE_FORMAT)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn d(&self, at: usize) -> Result<u32> {
        Ok(u32::from(self.w(at)?) | u32::from(self.w(at + 2)?) << 16)
    }

    /// Opens what a module handle stands for: its low bits tell of files mapped flat.
    fn open(handle: u64) -> Result<(Self, u64)> {
        let base = handle & !3;
        let n = extent(base) as usize;
        let bytes = unsafe { vm::slice(base, n) };
        let mut i = Image { bytes, flat: handle & 1 != 0, sections: (0, 0), root: 0 };
        let pe = i.d(0x3C)? as usize;
        if i.w(0)? != 0x5A4D || i.d(pe)? != 0x4550 {
            return Err(INVALID_IMAGE_FORMAT);
        }
        let optional = pe + 24;
        let dirs = optional + if i.w(optional)? == 0x20B { 112 } else { 96 };
        i.sections = (optional + usize::from(i.w(pe + 20)?), i.w(pe + 6)?.into());
        // The third directory; the number of them is just before the first.
        let rva = if i.d(dirs - 4)? > 2 { i.d(dirs + 16)? } else { 0 };
        if rva == 0 {
            return Err(DATA_NOT_FOUND);
        }
        i.root = i.place(rva)?;
        Ok((i, base))
    }

    fn place(&self, rva: u32) -> Result<usize> {
        if !self.flat {
            return Ok(rva as usize);
        }
        for s in 0..self.sections.1 {
            let at = self.sections.0 + 40 * s;
            let (start, size, file) = (self.d(at + 12)?, self.d(at + 16)?, self.d(at + 20)?);
            if rva >= start && rva - start < size {
                return Ok(file as usize + (rva - start) as usize);
            }
        }
        Err(INVALID_IMAGE_FORMAT)
    }

    /// What `id`, a number or the address of a text, leads to from the directory at `dir`.
    /// No id takes the first entry.
    fn step(&self, dir: usize, id: u64) -> Result<Option<u32>> {
        let count = usize::from(self.w(dir + 12)?) + usize::from(self.w(dir + 14)?);
        for e in (0..count).map(|n| dir + 16 + 8 * n) {
            let name = self.d(e)?;
            let same = match id {
                0 => true,
                1..0x1_0000 => name == id as u32,
                _ => name & HIGH != 0 && self.is(self.root + (name & !HIGH) as usize, id)?,
            };
            if same {
                return self.d(e + 4).map(Some);
            }
        }
        Ok(None)
    }

    /// Whether the counted text at `at` is the terminated one at `text`.
    fn is(&self, at: usize, text: u64) -> Result<bool> {
        let upper = |c: u16| if (0x61..0x7B).contains(&c) { c - 0x20 } else { c };
        let n = usize::from(self.w(at)?);
        for i in 0..n {
            let c: u16 = unsafe { read(text + 2 * i as u64) };
            if upper(c) != upper(self.w(at + 2 + 2 * i)?) {
                return Ok(false);
            }
        }
        Ok(unsafe { read::<u16>(text + 2 * n as u64) } == 0)
    }

    /// Goes down by the given ids; the result has the high bit if it is a directory.
    fn find(&self, ids: &[u64]) -> Result<u32> {
        let mut at = HIGH;
        for (level, id) in ids.iter().enumerate() {
            if at & HIGH == 0 {
                return Err(DATA_NOT_FOUND);
            }
            let dir = self.root + (at & !HIGH) as usize;
            at = self.step(dir, *id)?.ok_or([TYPE_NOT_FOUND, NAME_NOT_FOUND, LANG_NOT_FOUND][level.min(2)])?;
        }
        Ok(at)
    }
}

fn directory(handle: u64, ids: &[u64]) -> Result<u64> {
    let (i, base) = Image::open(handle)?;
    let at = i.find(ids)?;
    if at & HIGH == 0 {
        return Err(DATA_NOT_FOUND);
    }
    let dir = i.root + (at & !HIGH) as usize;
    // Callers go through its entries.
    let count = usize::from(i.w(dir + 12)?) + usize::from(i.w(dir + 14)?);
    if dir + 16 + 8 * count > i.bytes.len() {
        return Err(INVALID_IMAGE_FORMAT);
    }
    Ok(base + dir as u64)
}

/// Address and size of a resource's contents.
fn contents(handle: u64, ids: [u64; 3]) -> Result<(u64, u64)> {
    let (i, base) = Image::open(handle)?;
    let at = i.find(&ids)?;
    if at & HIGH != 0 {
        return Err(DATA_NOT_FOUND);
    }
    let entry = i.root + at as usize;
    let (rva, size) = (i.d(entry)?, i.d(entry + 4)? as usize);
    let at = i.place(rva)?;
    if at.checked_add(size).is_none_or(|e| e > i.bytes.len()) {
        return Err(INVALID_IMAGE_FORMAT);
    }
    Ok((base + at as u64, size as u64))
}

exports! { TABLE:
    LdrResFindResourceDirectory(handle: u64, kind: u64, name: u64, out: *mut u64, _culture: u64, _n: u64, _flags: u32)
        -> Status {
        let ids = [kind, name];
        let n = ids.iter().position(|i| *i == 0).unwrap_or(2);
        match directory(handle, &ids[..n]) {
            Ok(at) => { if !out.is_null() { unsafe { out.put(at) } } SUCCESS }
            Err(e) => { note!("no directory of resources {kind:#x} in {handle:#x}: {e:#x}"); e }
        }
    }
    LdrResFindResource(handle: u64, kind: u64, name: u64, language: u64, out: *mut u64, size: *mut u64, _culture: u64,
                       _n: u64, _flags: u32) -> Status {
        match contents(handle, [kind, name, language]) {
            Ok((at, n)) => {
                unsafe {
                    if !out.is_null() { out.put(at) }
                    if !size.is_null() { size.put(n) }
                }
                SUCCESS
            }
            Err(e) => { note!("no resource {kind:#x} {name:#x} in {handle:#x}: {e:#x}"); e }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A flat file with one resource: type 8, name 3, language 0x409.
    fn sample() -> Vec<u8> {
        let mut f = vec![0u8; 0x400];
        let mut put = |at: usize, v: u32| f[at..at + 4].copy_from_slice(&v.to_le_bytes());
        put(0, 0x5A4D);
        put(0x3C, 0x40);
        put(0x40, 0x4550);
        put(0x44, 0x1_0000); // one section
        put(0x54, 240);
        put(0x58, 0x20B);
        put(0x58 + 108, 16);
        put(0x58 + 112 + 16, 0x1000);
        let s = 0x58 + 240;
        put(s + 12, 0x1000);
        put(s + 16, 0x200);
        put(s + 20, 0x200);
        for (dir, id, to) in [(0, 8, HIGH | 0x20), (0x20, 3, HIGH | 0x40), (0x40, 0x409, 0x60)] {
            put(0x200 + dir + 12, 0x1_0000);
            put(0x200 + dir + 16, id);
            put(0x200 + dir + 20, to);
        }
        put(0x260, 0x1100);
        put(0x264, 5);
        f
    }

    fn image(bytes: &[u8]) -> Image<'_> {
        Image { bytes, flat: true, sections: (0x58 + 240, 1), root: 0x200 }
    }

    #[test]
    fn finds_by_number() {
        let f = sample();
        let i = image(&f);
        assert_eq!(i.find(&[8]), Ok(HIGH | 0x20));
        assert_eq!(i.find(&[8, 3, 0]), Ok(0x60));
        assert_eq!(i.find(&[9]), Err(TYPE_NOT_FOUND));
        assert_eq!(i.find(&[8, 4]), Err(NAME_NOT_FOUND));
        assert_eq!(i.place(0x1100), Ok(0x300));
    }

    #[test]
    fn stays_within_the_file() {
        let mut f = sample();
        f[0x200 + 20..0x204 + 20].copy_from_slice(&(HIGH | 0x7FFF_FFF0).to_le_bytes());
        assert_eq!(image(&f).find(&[8, 3]), Err(INVALID_IMAGE_FORMAT));
    }
}

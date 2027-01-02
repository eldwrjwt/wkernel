//! PE32+ and PE32 headers: just what the kernel side of image loading needs.
use crate::status::{INVALID_IMAGE_FORMAT, INVALID_IMAGE_NOT_MZ, Result};

const PAGE: usize = crate::vm::PAGE as usize;

#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub rva: u32,
    pub vsize: u32,
    pub raw: u32,
    pub raw_size: u32,
    pub flags: u32,
}

#[derive(Clone, Debug)]
pub struct Pe {
    pub machine: u16,
    /// When it was linked, or a hash of its contents.
    pub stamp: u32,
    pub characteristics: u16,
    pub dll_characteristics: u16,
    pub base: u64,
    pub entry: u32,
    pub image_size: u32,
    pub headers_size: u32,
    pub code_size: u32,
    pub checksum: u32,
    pub subsystem: u16,
    pub subsystem_version: (u16, u16),
    pub os_version: (u16, u16),
    pub stack_reserve: u64,
    pub stack_commit: u64,
    pub loader_flags: u32,
    pub base_field: usize,
    /// PE32, which has a base of 32 bits.
    pub narrow: bool,
    /// The flags in the header of a .NET program or library.
    pub managed: Option<u32>,
    pub dirs: Vec<(u32, u32)>,
    pub sections: Vec<Section>,
    /// What differs from the file, before it is relocated: where, how many bytes, and which.
    pub changes: Vec<(u32, u8, u64)>,
    /// Where there is code for the processor in an image for x64: starts and ends.
    pub native: Vec<(u32, u32)>,
}

pub fn rd<const N: usize>(b: &[u8], off: usize) -> Result<[u8; N]> {
    b.get(off..off.wrapping_add(N))
        .and_then(|s| s.try_into().ok())
        .ok_or(INVALID_IMAGE_FORMAT)
}
pub fn r16(b: &[u8], off: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(rd(b, off)?))
}
pub fn r32(b: &[u8], off: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(rd(b, off)?))
}
pub fn r64(b: &[u8], off: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(rd(b, off)?))
}

impl Pe {
    pub fn parse(b: &[u8]) -> Result<Pe> {
        // Command files are told from broken programs by this.
        if !b.starts_with(b"MZ") {
            return Err(INVALID_IMAGE_NOT_MZ);
        }
        let nt = r32(b, 0x3C)? as usize;
        let opt = nt.checked_add(24).ok_or(INVALID_IMAGE_FORMAT)?;
        let narrow = match r16(b, opt)? {
            _ if r32(b, nt)? != 0x4550 => return Err(INVALID_IMAGE_FORMAT),
            0x10B => true,
            0x20B => false,
            _ => return Err(INVALID_IMAGE_FORMAT),
        };
        // The fields that have the size of a pointer, and with them what comes after.
        let long = |wide, short| if narrow { r32(b, opt + short).map(Into::into) } else { r64(b, opt + wide) };
        let tail = opt + if narrow { 88 } else { 104 };
        let ndirs = r32(b, tail + 4)?.min(16) as usize;
        let dirs: Vec<_> = (0..ndirs)
            .map(|i| Ok((r32(b, tail + 8 + 8 * i)?, r32(b, tail + 12 + 8 * i)?)))
            .collect::<Result<_>>()?;
        let table = opt + r16(b, nt + 20)? as usize;
        let sections: Vec<_> = (0..r16(b, nt + 6)? as usize)
            .map(|i| {
                let s = table + 40 * i;
                let name = rd::<8>(b, s)?;
                Ok(Section {
                    name: String::from_utf8_lossy(&name).trim_end_matches('\0').into(),
                    vsize: r32(b, s + 8)?,
                    rva: r32(b, s + 12)?,
                    raw_size: r32(b, s + 16)?,
                    raw: r32(b, s + 20)?,
                    flags: r32(b, s + 36)?,
                })
            })
            .collect::<Result<_>>()?;
        let header = dirs.get(14).filter(|d| d.1 != 0).and_then(|&(at, _)| {
            let s = sections.iter().find(|s: &&Section| at.checked_sub(s.rva).is_some_and(|n| n < s.raw_size))?;
            r32(b, s.raw as usize + (at - s.rva) as usize + 16).ok()
        });
        Ok(Pe {
            narrow,
            managed: header,
            machine: r16(b, nt + 4)?,
            stamp: r32(b, nt + 8)?,
            characteristics: r16(b, nt + 22)?,
            code_size: r32(b, opt + 4)?,
            entry: r32(b, opt + 16)?,
            base: long(24, 28)?,
            base_field: opt + if narrow { 28 } else { 24 },
            os_version: (r16(b, opt + 40)?, r16(b, opt + 42)?),
            subsystem_version: (r16(b, opt + 48)?, r16(b, opt + 50)?),
            image_size: r32(b, opt + 56)?,
            headers_size: r32(b, opt + 60)?,
            checksum: r32(b, opt + 64)?,
            subsystem: r16(b, opt + 68)?,
            dll_characteristics: r16(b, opt + 70)?,
            stack_reserve: long(72, 72)?,
            stack_commit: long(80, 76)?,
            loader_flags: r32(b, tail)?,
            dirs,
            sections,
            changes: vec![],
            native: vec![],
        })
    }

    /// What the image is in most processes. An image for two processors (ARM64X) can be either in its
    /// file, and has a table of what is different in the other.
    pub fn for_here(self, file: &[u8]) -> Pe {
        if crate::arch::TRANSLATED_MACHINE != Some(self.machine) {
            return self;
        }
        let mut m = self.raw(file);
        let changes = self.differences(&m).unwrap_or_default();
        let other = Pe { changes, ..self.clone() };
        let new = other.change(&mut m).and_then(|_| Pe::parse(&m));
        match new {
            Ok(new) if new.machine == crate::arch::MACHINE => Pe { managed: self.managed, changes: other.changes, ..new },
            _ => self,
        }
    }

    /// What the image is in an x64 process on another processor, and where it has code for
    /// that processor then. None if it is the same in all.
    pub fn for_x64(&self, file: &[u8]) -> Result<Option<Pe>> {
        let mut m = self.raw(file);
        // It is that in its file, and was changed for the others.
        if self.machine == crate::arch::MACHINE && !self.changes.is_empty() {
            let mut pe = Pe::parse(file)?;
            pe.native = pe.native_code(&m)?;
            return Ok(Some(pe));
        }
        let mut pe = self.clone();
        pe.changes = self.differences(&m).unwrap_or_default();
        pe.change(&mut m)?;
        if !pe.changes.is_empty() {
            let new = Pe::parse(&m)?;
            pe = Pe { managed: self.managed, changes: pe.changes, ..new };
        }
        pe.native = pe.native_code(&m).unwrap_or_default();
        Ok((!pe.changes.is_empty() || !pe.native.is_empty()).then_some(pe))
    }

    /// The load configuration: where it is and its size.
    fn load_config(&self, m: &[u8]) -> Result<(usize, usize)> {
        let at = self.dirs.get(10).filter(|d| d.1 != 0 && !self.narrow).ok_or(INVALID_IMAGE_FORMAT)?.0 as usize;
        Ok((at, r32(m, at)? as usize))
    }

    /// The changes for x64 in the table of dynamic relocations, which the load configuration names.
    fn differences(&self, m: &[u8]) -> Result<Vec<(u32, u8, u64)>> {
        const ARM64X: u64 = 6;
        let (config, size) = self.load_config(m)?;
        let mut all = vec![];
        if size < 0xE6 {
            return Ok(all);
        }
        let (at, section) = (r32(m, config + 0xE0)? as usize, r16(m, config + 0xE4)? as usize);
        let Some(s) = section.checked_sub(1).and_then(|i| self.sections.get(i)) else { return Ok(all) };
        let table = s.rva as usize + at;
        if r32(m, table)? != 1 {
            return Ok(all);
        }
        let (mut p, end) = (table + 8, table + 8 + r32(m, table + 4)? as usize);
        while p + 12 <= end {
            let (symbol, len) = (r64(m, p)?, r32(m, p + 8)? as usize);
            p += 12;
            if symbol == ARM64X {
                self.blocks(m, p, p + len, &mut all)?;
            }
            p += len;
        }
        Ok(all)
    }
    /// Blocks of such changes, one for each page. An entry has an offset in the page, what to do, and
    /// how many bytes that concerns; the bytes may follow.
    fn blocks(&self, m: &[u8], mut p: usize, end: usize, all: &mut Vec<(u32, u8, u64)>) -> Result<()> {
        while p + 8 <= end {
            let (page, len) = (r32(m, p)?, r32(m, p + 4)? as usize);
            if len < 8 {
                break;
            }
            let (mut e, stop) = (p + 8, p + len);
            while e + 2 <= stop {
                let v = r16(m, e)?;
                e += 2;
                // Only fills the block up.
                if v == 0 {
                    continue;
                }
                let (at, arg) = (page.saturating_add((v & 0xFFF).into()), v >> 14);
                let size = 1usize << arg;
                all.push(match v >> 12 & 3 {
                    0 => (at, size as u8, 0),
                    1 => {
                        let mut new = [0; 8];
                        new[..size].copy_from_slice(m.get(e..e + size).ok_or(INVALID_IMAGE_FORMAT)?);
                        e += size.next_multiple_of(2);
                        (at, size as u8, u64::from_le_bytes(new))
                    }
                    2 => {
                        let by = u32::from(r16(m, e)?) * if arg & 2 != 0 { 8 } else { 4 };
                        e += 2;
                        let old = r32(m, at as usize)?;
                        (at, 4, if arg & 1 != 0 { old.wrapping_sub(by) } else { old.wrapping_add(by) }.into())
                    }
                    _ => return Err(INVALID_IMAGE_FORMAT),
                });
            }
            p += len;
        }
        Ok(())
    }

    /// Where the description of an image with code of two kinds is.
    fn hybrid(&self, m: &[u8]) -> Result<usize> {
        let (config, size) = self.load_config(m)?;
        let at = if size < 0xD0 { 0 } else { r64(m, config + 0xC8)? };
        at.checked_sub(self.base).filter(|_| at != 0).map(|a| a as usize).ok_or(INVALID_IMAGE_FORMAT)
    }
    fn native_code(&self, m: &[u8]) -> Result<Vec<(u32, u32)>> {
        const KIND: u32 = 3;
        const ARM64EC: u32 = 1;
        let d = self.hybrid(m)?;
        let (map, n) = (r32(m, d + 4)? as usize, r32(m, d + 8)? as usize);
        let all: Vec<_> = (0..n).map(|i| Ok((r32(m, map + 8 * i)?, r32(m, map + 8 * i + 4)?))).collect::<Result<_>>()?;
        let here = all.iter().filter(|c| c.0 & KIND == ARM64EC).map(|c| (c.0 & !KIND, (c.0 & !KIND).saturating_add(c.1)));
        Ok(here.filter(|c| c.1 <= self.image_size).collect())
    }
    /// The exports of such an image with the addresses of the code for the processor, where there is
    /// some: what it exports to x64 is code of that kind that leads there.
    pub fn native_exports(&self, m: &[u8]) -> Result<Vec<(String, u32)>> {
        let d = self.hybrid(m)?;
        let (table, n) = (r32(m, d + 16)? as usize, r32(m, d + 52)? as usize);
        let to: std::collections::HashMap<_, _> = (0..n).map(|i| Ok((r32(m, table + 8 * i)?, r32(m, table + 8 * i + 4)?))).collect::<Result<_>>()?;
        Ok(self.exports(m)?.into_iter().map(|(name, at)| (name, *to.get(&at).unwrap_or(&at))).collect())
    }

    /// Whether it is .NET code without a word for a processor, in a file for 32 bits that may run
    /// with any number of them. The loader and the runtime make the rest of it in the process.
    pub fn any_cpu(&self) -> bool {
        const IL_ONLY: u32 = 1;
        const NEEDS_32_BITS: u32 = 2;
        self.narrow && self.managed.is_some_and(|f| f & (IL_ONLY | NEEDS_32_BITS) == IL_ONLY)
    }

    /// Whether there can be a process of this program.
    pub fn runs(&self) -> bool {
        self.machine == crate::arch::MACHINE || self.any_cpu()
    }

    /// The image as it lies in memory at `base`, relocated.
    pub fn layout(&self, file: &[u8], base: u64) -> Result<Vec<u8>> {
        let mut m = self.raw(file);
        self.relocate(&mut m, base)?;
        Ok(m)
    }
    /// The same with nothing changed.
    fn raw(&self, file: &[u8]) -> Vec<u8> {
        let mut m = vec![0u8; self.image_size as usize];
        for (rva, raw, len) in self.parts(file.len()) {
            m[rva..rva + len].copy_from_slice(&file[raw..raw + len]);
        }
        m
    }

    /// What of a file of this length goes where: offsets in the image and in the file, and
    /// lengths. The first is for the headers, then there is one for each section.
    pub fn parts(&self, file: usize) -> Vec<(usize, usize, usize)> {
        let sections = self.sections.iter().map(|s| (s.rva, s.raw, if s.vsize == 0 { s.raw_size } else { s.raw_size.min(s.vsize) }));
        let all = [(0, 0, self.headers_size)].into_iter().chain(sections);
        all.map(|(rva, raw, len)| {
            let (rva, raw) = ((rva as usize).min(self.image_size as usize), (raw as usize).min(file));
            // Raw data past the end of the file or of the image is not an error to Windows.
            let room = (file - raw).min(self.image_size as usize - rva);
            (rva, raw, (len as usize).min(room))
        })
        .collect()
    }

    /// Puts in what differs from the file. Which pages have changed.
    fn change(&self, m: &mut [u8]) -> Result<Vec<usize>> {
        for &(at, n, v) in &self.changes {
            let (at, n) = (at as usize, usize::from(n));
            m.get_mut(at..at + n).ok_or(INVALID_IMAGE_FORMAT)?.copy_from_slice(&v.to_le_bytes()[..n]);
        }
        Ok(self.changes.iter().flat_map(|c| [c.0 as usize / PAGE, (c.0 as usize + usize::from(c.1) - 1) / PAGE]).collect())
    }

    /// Makes an image laid out in memory one for `base`. Which pages have changed, by number,
    /// some of them more than once.
    pub fn relocate(&self, m: &mut [u8], base: u64) -> Result<Vec<usize>> {
        let delta = base.wrapping_sub(self.base);
        let mut changed = self.change(m)?;
        if delta == 0 {
            return Ok(changed);
        }
        let field = if self.narrow { 4 } else { 8 };
        m[self.base_field..self.base_field + field].copy_from_slice(&base.to_le_bytes()[..field]);
        changed.push(self.base_field / PAGE);
        let Some(&(rva, size)) = self.dirs.get(5).filter(|d| d.1 != 0) else {
            // IMAGE_FILE_RELOCS_STRIPPED
            return if self.characteristics & 1 != 0 { Err(INVALID_IMAGE_FORMAT) } else { Ok(changed) };
        };
        let (mut p, end) = (rva as usize, rva as usize + size as usize);
        while p + 8 <= end {
            let page = r32(m, p)? as usize;
            let len = r32(m, p + 4)? as usize;
            if len < 8 {
                break;
            }
            // The last one may reach into the next page.
            changed.extend([page / PAGE, page / PAGE + 1]);
            for e in (p + 8..p + len).step_by(2) {
                let v = r16(m, e)?;
                let at = page + (v & 0xFFF) as usize;
                match v >> 12 {
                    0 => {}
                    3 => {
                        let x = r32(m, at)?.wrapping_add(delta as u32);
                        m[at..at + 4].copy_from_slice(&x.to_le_bytes());
                    }
                    10 => {
                        let x = r64(m, at)?.wrapping_add(delta);
                        m[at..at + 8].copy_from_slice(&x.to_le_bytes());
                    }
                    _ => return Err(INVALID_IMAGE_FORMAT),
                }
            }
            p += len;
        }
        Ok(changed)
    }

    /// Where the resources begin in an image, and how much of their section follows. Of other
    /// sections there may be some that nobody can read.
    pub fn resources(&self) -> Option<(u32, u32)> {
        let root = self.dirs.get(2).filter(|d| d.1 != 0)?.0;
        let left = |s: &Section| root.checked_sub(s.rva).and_then(|n| s.vsize.max(s.raw_size).checked_sub(n));
        let left = self.sections.iter().filter_map(left).find(|n| *n != 0)?;
        Some((root, left.min(self.image_size.checked_sub(root)?)))
    }
    /// Where a resource of an image laid out in memory lies, and its size, in the first language
    /// that it is there in. Type and name are numbers, and `m` is what `resources` tells of.
    pub fn resource(&self, m: &[u8], kind: u32, name: u32) -> Option<(u32, u32)> {
        let root = self.dirs.get(2).filter(|d| d.1 != 0)?.0;
        // The entries with names come before those with numbers.
        let entry = |dir: u32, id: Option<u32>| {
            let dir = dir as usize;
            let count = usize::from(r16(m, dir + 12).ok()?) + usize::from(r16(m, dir + 14).ok()?);
            let mut entries = (0..count).map_while(|i| Some((r32(m, dir + 16 + 8 * i).ok()?, r32(m, dir + 20 + 8 * i).ok()?)));
            entries.find(|e| id.is_none_or(|id| id == e.0)).map(|e| e.1)
        };
        const DIRECTORY: u32 = 1 << 31;
        let names = entry(0, Some(kind))?;
        let languages = entry(names & !DIRECTORY, Some(name))?;
        let data = entry(languages & !DIRECTORY, None)? as usize;
        let (at, size) = (r32(m, data).ok()?, r32(m, data + 4).ok()?);
        m.get(at.checked_sub(root)? as usize..)?.get(..size as usize).map(|_| (at, size))
    }

    /// Named exports of an image laid out in memory.
    pub fn exports(&self, m: &[u8]) -> Result<Vec<(String, u32)>> {
        let Some(&(rva, _)) = self.dirs.first().filter(|d| d.1 != 0) else {
            return Ok(vec![]);
        };
        let d = rva as usize;
        let (funcs, names, ords) =
            (r32(m, d + 28)? as usize, r32(m, d + 32)? as usize, r32(m, d + 36)? as usize);
        (0..r32(m, d + 24)? as usize)
            .map(|i| {
                let n = r32(m, names + 4 * i)? as usize;
                let s = m.get(n..).ok_or(INVALID_IMAGE_FORMAT)?;
                let len = s.iter().position(|&c| c == 0).ok_or(INVALID_IMAGE_FORMAT)?;
                let ord = r16(m, ords + 2 * i)? as usize;
                Ok((String::from_utf8_lossy(&s[..len]).into(), r32(m, funcs + 4 * ord)?))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> Pe {
        Pe {
            machine: 0,
            stamp: 0,
            characteristics: 0,
            dll_characteristics: 0,
            base: 0,
            entry: 0,
            image_size: 0,
            headers_size: 0,
            code_size: 0,
            checksum: 0,
            subsystem: 0,
            subsystem_version: (0, 0),
            os_version: (0, 0),
            stack_reserve: 0,
            stack_commit: 0,
            loader_flags: 0,
            base_field: 0,
            narrow: false,
            managed: None,
            dirs: vec![],
            sections: vec![],
            changes: vec![],
            native: vec![],
        }
    }

    #[test]
    fn another_image_for_x64() {
        // A page with the load configuration, one with the table of changes, one that they are for.
        let mut m = vec![0u8; 0x3000];
        let mut put = |at: usize, b: &[u8]| m[at..at + b.len()].copy_from_slice(b);
        let words = |w: &[u32]| w.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
        put(0, &words(&[0x140]));
        put(0xC8, &0x1_0000_0200u64.to_le_bytes());
        put(0xE0, &words(&[0x10, 1]));
        // Code of all three kinds, and some that would be behind the end.
        put(0x200, &words(&[2, 0x300, 4]));
        put(0x300, &words(&[0x1000, 0x100, 0x1101, 0x80, 0x1202, 0x100, 0x2FF1, 0x100]));
        // One table for something else, then the one that counts: bytes to clear, others to put in,
        // and an offset to add to and to take from. Its block is filled up.
        put(0x1010, &words(&[1, 12 + 4 + 12 + 32, 3, 0, 4, 9, 6, 0, 32, 0x2000, 32]));
        let entries = [0x8010u16, 0x5021, 0xBBAA, 0xD030, 1, 2, 3, 4, 0x2040, 2, 0xE044, 3];
        put(0x103C, &entries.iter().flat_map(|e| e.to_le_bytes()).collect::<Vec<u8>>());
        put(0x2040, &words(&[100, 100]));
        let section = Section { name: String::new(), rva: 0x1000, vsize: 0x1000, raw: 0, raw_size: 0, flags: 0 };
        let mut pe = Pe { base: 0x1_0000_0000, image_size: 0x3000, dirs: vec![(0, 0); 16], sections: vec![section], ..empty() };
        assert!(pe.differences(&m).is_err());
        pe.dirs[10] = (0, 0x140);
        let all = vec![(0x2010, 4, 0), (0x2021, 2, 0xBBAA), (0x2030, 8, 0x4_0003_0002_0001), (0x2040, 4, 108), (0x2044, 4, 76)];
        assert_eq!(pe.differences(&m), Ok(all.clone()));
        assert_eq!(pe.native_code(&m), Ok(vec![(0x1100, 0x1180)]));
        m[0x2010..0x2018].fill(7);
        pe.changes = all;
        assert_eq!(pe.change(&mut m), Ok(vec![2; 10]));
        assert_eq!(m[0x2010..0x2018], [0, 0, 0, 0, 7, 7, 7, 7]);
        assert_eq!(m[0x2020..0x2024], [0, 0xAA, 0xBB, 0]);
        assert_eq!((r64(&m, 0x2030), r32(&m, 0x2040), r32(&m, 0x2044)), (Ok(0x4_0003_0002_0001), Ok(108), Ok(76)));
        // Outside of the image nothing is changed.
        pe.changes = vec![(0x2FFE, 4, 0)];
        assert!(pe.change(&mut m).is_err());
    }

    #[test]
    fn finds_a_resource() {
        let words = |w: &[u32]| w.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
        let dir = |id: u32, to: u32| [0, 0, 0, 1 << 16, id, to];
        // Of type 24 there is number 1, in English.
        let tree = [&dir(24, 0x8000_0018)[..], &dir(1, 0x8000_0030), &dir(0x409, 0x48), &[0x58, 4, 0, 0, 7]].concat();
        let mut m = words(&tree);
        let pe = |root, size| Pe { dirs: vec![(0, 0), (0, 0), (root, size)], ..empty() };
        assert_eq!(pe(0, 0x58).resource(&m, 24, 1), Some((0x58, 4)));
        assert_eq!(pe(0, 0x58).resource(&m, 24, 2), None);
        assert_eq!(pe(0, 0x58).resource(&m, 3, 1), None);
        assert_eq!(pe(0, 0).resource(&m, 24, 1), None);
        // What points outside of the image is not there.
        assert_eq!(pe(u32::MAX, 8).resource(&m, 24, 1), None);
        // They are looked for in their own section, of which there is no more than the image has.
        let section = |rva, vsize| Section { name: String::new(), rva, vsize, raw: 0, raw_size: 0, flags: 0 };
        let pe_in = |root, size| Pe { image_size: 0x4000, sections: vec![section(0x1000, 0x100), section(0x2000, size)], ..pe(root, 0x58) };
        assert_eq!(pe_in(0x2010, 0x1000).resources(), Some((0x2010, 0xFF0)));
        assert_eq!(pe_in(0x2010, 0x9000).resources(), Some((0x2010, 0x1FF0)));
        assert_eq!(pe_in(0x3000, 0x1000).resources(), None);
        assert_eq!(pe_in(0x1F00, 0x1000).resources(), None);
        m.truncate(0x5A);
        assert_eq!(pe(0, 0x58).resource(&m, 24, 1), None);
    }

    #[test]
    fn reads_a_program_for_32_bits() {
        let mut f = vec![0u8; 0x1000];
        let mut put = |at: usize, b: &[u8]| f[at..at + b.len()].copy_from_slice(b);
        put(0, b"MZ");
        put(0x3C, &[0x40]);
        put(0x40, b"PE");
        put(0x44, &[0x4C, 1, 1]);
        put(0x54, &[0xE0]);
        put(0x58, &[0x0B, 1]);
        put(0x58 + 28, &0x40_0000u32.to_le_bytes());
        put(0x58 + 56, &0x3000u32.to_le_bytes());
        put(0x58 + 72, &[0x10_0000u32.to_le_bytes(), 0x1000u32.to_le_bytes()].concat());
        put(0x58 + 92, &[16]);
        put(0x58 + 96 + 5 * 8, &[0x2000u32.to_le_bytes(), 10u32.to_le_bytes()].concat());
        put(0x58 + 96 + 14 * 8, &[0x2020u32.to_le_bytes(), 72u32.to_le_bytes()].concat());
        put(0x138 + 8, &[0x1000u32, 0x2000, 0x200, 0x400].map(u32::to_le_bytes).concat());
        // One relocation, and the flags of the .NET header.
        put(0x400, &[0, 0x20, 0, 0, 10, 0, 0, 0, 0x40, 0x30]);
        put(0x420 + 16, &[1]);
        put(0x440, &[0x40_2000u32, 7].map(u32::to_le_bytes).concat());
        let pe = Pe::parse(&f).unwrap();
        assert_eq!((pe.base, pe.stack_reserve, pe.stack_commit, pe.managed), (0x40_0000, 0x10_0000, 0x1000, Some(1)));
        assert!(pe.any_cpu());
        let m = pe.layout(&f, 0x7000_0000).unwrap();
        // What comes after the two addresses is as it was.
        assert_eq!([0x58 + 28, 0x58 + 32, 0x2040, 0x2044].map(|at| r32(&m, at).unwrap()), [0x7000_0000, 0, 0x7000_2000, 7]);
        f[0x430] = 3;
        assert!(!Pe::parse(&f).unwrap().any_cpu());
        assert_eq!(Pe::parse(b"@exit").err(), Some(INVALID_IMAGE_NOT_MZ));
        assert_eq!(Pe::parse(b"MZ").err(), Some(INVALID_IMAGE_FORMAT));
    }
}

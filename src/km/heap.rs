//! Heaps in memory that drivers provide: win32k has one for each desktop, in a section that
//! its clients can read. All there is to know of a heap is in the heap itself, so that every
//! process that maps it can use it.
//!
//! Blocks lie one after another, each with a header that leads to both neighbours. Free ones
//! are also in a list for the power of two their size reaches.
use super::{ex::Rw, exports};

const MAGIC: u32 = 0x5048_4B57;
const UNIT: u32 = 16;
const LISTS: usize = 28;
/// HEAP_ZERO_MEMORY
const ZERO: u32 = 8;

#[repr(C)]
struct Heap {
    lock: u64,
    magic: u32,
    size: u32,
    /// `ZERO` if every block shall be.
    flags: u32,
    /// Offset of the first free block of each list, or 0.
    free: [u32; LISTS],
}

#[repr(C)]
struct Block {
    /// With the header.
    size: u32,
    /// Size of the block before this one.
    before: u32,
    /// What was asked for, or `FREE`.
    used: u32,
    magic: u32,
    /// Neighbours in the list, if it is free.
    next: u32,
    prev: u32,
}
const HEADER: u32 = 16;
const FREE: u32 = u32::MAX;

fn list(size: u32) -> usize {
    (31 - size.leading_zeros()) as usize
}

impl Heap {
    fn at(base: u64) -> Option<&'static mut Heap> {
        let h = unsafe { &mut *(base as *mut Heap) };
        (h.magic == MAGIC).then_some(h)
    }
    /// A block, which is not part of the header; the lock keeps others away.
    fn block(&self, off: u32) -> &'static mut Block {
        unsafe { &mut *((&raw const *self as u64 + u64::from(off)) as *mut Block) }
    }
    fn link(&mut self, off: u32) {
        let b = self.block(off);
        let first = &mut self.free[list(b.size)];
        let next = std::mem::replace(first, off);
        (b.used, b.next, b.prev) = (FREE, next, 0);
        if next != 0 {
            self.block(next).prev = off;
        }
    }
    fn unlink(&mut self, off: u32) {
        let (size, next, prev) = {
            let b = self.block(off);
            (b.size, b.next, b.prev)
        };
        if prev == 0 {
            self.free[list(size)] = next;
        } else {
            self.block(prev).next = next;
        }
        if next != 0 {
            self.block(next).prev = prev;
        }
    }
    /// Sets the size of a block, and tells the one after it.
    fn resize(&mut self, off: u32, size: u32) {
        self.block(off).size = size;
        if off + size < self.size {
            self.block(off + size).before = size;
        }
    }

    fn take(&mut self, len: u64) -> Option<u32> {
        let size = u32::try_from(len.next_multiple_of(UNIT.into())).ok()?.max(UNIT).checked_add(HEADER)?;
        for l in list(size)..LISTS {
            let mut off = self.free[l];
            while off != 0 {
                let b = self.block(off);
                if b.size >= size {
                    let rest = b.size - size;
                    self.unlink(off);
                    if rest >= HEADER + UNIT {
                        self.resize(off, size);
                        let r = self.block(off + size);
                        (r.before, r.magic) = (size, MAGIC);
                        self.resize(off + size, rest);
                        self.link(off + size);
                    }
                    self.block(off).used = len as u32;
                    return Some(off);
                }
                off = b.next;
            }
        }
        None
    }

    fn give(&mut self, mut off: u32) {
        // If it joins the one before it, this is what is left of it, for who frees it again.
        self.block(off).used = FREE;
        let mut size = self.block(off).size;
        let after = off + size;
        if after < self.size && self.block(after).used == FREE {
            self.unlink(after);
            size += self.block(after).size;
        }
        let before = self.block(off).before;
        if before != 0 && self.block(off - before).used == FREE {
            off -= before;
            self.unlink(off);
            size += before;
        }
        self.resize(off, size);
        self.link(off);
    }

    /// The block of an address that was given out.
    fn find(&self, base: u64, p: u64) -> Option<u32> {
        let off = u32::try_from(p.checked_sub(base)?).ok()?.checked_sub(HEADER)?;
        let b = (off >= FIRST && off < self.size).then(|| self.block(off))?;
        (b.magic == MAGIC && b.used != FREE).then_some(off)
    }
}
const FIRST: u32 = (size_of::<Heap>() as u32).next_multiple_of(UNIT);

fn with<T>(base: u64, f: impl FnOnce(&mut Heap) -> T) -> Option<T> {
    let h = Heap::at(base)?;
    // The lock is the first field.
    let lock = Rw::at(base);
    lock.lock(true);
    let r = f(h);
    lock.unlock(true);
    Some(r)
}

exports! { TABLE:
    RtlCreateHeap(flags: u32, base: u64, reserve: u64, _commit: u64, _lock: u64, _parameters: u64) -> u64 {
        if base == 0 || !(0x1000..=1 << 30).contains(&reserve) {
            gap!("a driver wants a heap of {reserve:#x} bytes at {base:#x}");
            return 0;
        }
        let size = reserve as u32 & !(UNIT - 1);
        let h = unsafe {
            std::ptr::write_bytes(base as *mut Heap, 0, 1);
            &mut *(base as *mut Heap)
        };
        (h.magic, h.size, h.flags) = (MAGIC, size, flags & ZERO);
        let b = h.block(FIRST);
        (b.before, b.magic) = (0, MAGIC);
        h.resize(FIRST, size - FIRST);
        h.link(FIRST);
        base
    }
    RtlDestroyHeap(base: u64) -> u64 {
        match Heap::at(base) { Some(h) => { h.magic = 0; 0 } None => base }
    }
    RtlAllocateHeap(base: u64, flags: u32, len: u64) -> u64 {
        let Some((Some(off), all)) = with(base, |h| (h.take(len), h.flags)) else { return 0 };
        let p = base + u64::from(off + HEADER);
        if (flags | all) & ZERO != 0 { unsafe { std::ptr::write_bytes(p as *mut u8, 0, len as usize) } }
        p
    }
    RtlFreeHeap(base: u64, _flags: u32, p: u64) -> u8 {
        if p == 0 { return 1 }
        with(base, |h| h.find(base, p).map(|off| h.give(off)).is_some()).unwrap_or(false).into()
    }
    RtlSizeHeap(base: u64, _flags: u32, p: u64) -> u64 {
        with(base, |h| h.find(base, p).map(|off| h.block(off).used.into())).flatten().unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_do_not_overlap_and_join_again() {
        let mut memory = vec![0u128; 0x1_0000 / 16];
        let base = memory.as_mut_ptr() as u64;
        assert_eq!(RtlCreateHeap(0, base, 0x1_0000, 0, 0, 0), base);
        let mut live: Vec<(u64, u64, u8)> = vec![];
        let mut seed = 1u32;
        for i in 0..20_000u32 {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            let r = u64::from(seed >> 8);
            if r % 3 != 0 || live.is_empty() {
                let n = r / 3 % 700;
                let p = RtlAllocateHeap(base, 8, n);
                if p == 0 {
                    continue;
                }
                assert!(p % 16 == 0 && p + n <= base + 0x1_0000);
                let s = unsafe { std::slice::from_raw_parts_mut(p as *mut u8, n as usize) };
                assert!(s.iter().all(|b| *b == 0));
                s.fill(i as u8);
                live.push((p, n, i as u8));
            } else {
                let (p, n, b) = live.swap_remove(r as usize / 3 % live.len());
                assert_eq!(RtlSizeHeap(base, 0, p), n);
                assert!(unsafe { std::slice::from_raw_parts(p as *const u8, n as usize) }.iter().all(|x| *x == b));
                assert_eq!(RtlFreeHeap(base, 0, p), 1);
                assert_eq!(RtlFreeHeap(base, 0, p), 0);
            }
        }
        live.drain(..).for_each(|(p, ..)| assert_eq!(RtlFreeHeap(base, 0, p), 1));
        assert_ne!(RtlAllocateHeap(base, 0, 0xFE00), 0);
    }
}

//! The kernel's heap is memory shared by all guest processes, at one address: every Rust
//! collection the kernel keeps is visible to all of them. It is one contiguous range, so a
//! memory protection key can cover it.
//!
//! Consequence: after a fork both processes see the same heap, but each has its own copy of
//! the statics that point into it. Anything mutable therefore lives in `kernel()`, never in
//! a static that was filled before the fork.
//!
//! It has several parts, so that threads seldom wait for each other. Each part has chunks of
//! the range, and a block goes back to the part it came from, whoever frees it. There are no
//! caches of threads or processes, as what one of them has is lost when it is killed.
use crate::{
    libc,
    arch, large,
    lock::{self, RawLock},
};
use std::{
    alloc::{GlobalAlloc, Layout},
    ptr::null_mut,
    sync::atomic::{AtomicPtr, AtomicU8, AtomicU64, Ordering::*},
};

/// Above the guest, and not far: some address spaces have 39 bits.
fn base() -> usize {
    crate::vm::guest_end() as usize + 0x20_0000_0000
}
const SIZE: usize = 16 << 30;
const CLASSES: usize = 80;
/// Freed blocks from this size on give their pages back.
const LARGE: usize = large::SIZE;

const CHUNK: usize = 1 << 20;
const PARTS: usize = 32;

/// Alone in its cache lines.
#[repr(C, align(128))]
struct Part {
    lock: RawLock,
    /// What is left of its newest chunk.
    next: AtomicU64,
    end: AtomicU64,
    free: [AtomicPtr<Node>; CLASSES],
}
#[repr(C)]
struct Head {
    /// Where the chunks end that are in use, and where those of large blocks begin: these come from
    /// the other end, as a large page that gives back a part of itself is large no more.
    next: AtomicU64,
    last: AtomicU64,
    parts: [Part; PARTS],
    /// Which part each chunk belongs to.
    owners: [AtomicU8; SIZE / CHUNK],
}
struct Node(*mut Node);

pub struct Heap;
#[global_allocator]
static HEAP: Heap = Heap;

static MAPPED: AtomicU64 = AtomicU64::new(0);

fn head() -> &'static Head {
    let p = base() as *mut Head;
    if MAPPED.load(Acquire) == 0 {
        // The first allocation is made before there is a second thread.
        unsafe {
            let m = libc::mmap(
                p.cast(),
                SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE | libc::MAP_FIXED_NOREPLACE,
                -1,
                0,
            );
            if m != p.cast() {
                libc::abort();
            }
            large::shared(base());
            (*p).last.store((base() + SIZE) as u64, Relaxed);
            (*p).next.store((base() + size_of::<Head>()).next_multiple_of(CHUNK) as u64, Relaxed);
        }
        MAPPED.store(1, Release);
    }
    unsafe { &*p }
}

/// Lets guest code neither read nor write the heap, if the processor can do that cheaply.
/// To be called before there are other processes.
pub fn protect() -> bool {
    arch::protect((&raw const *head()).cast_mut().cast(), SIZE)
}

/// The class and block size: powers of two and the halfway steps between them.
fn class(l: Layout) -> (usize, usize) {
    let n = l.size().max(l.align()).max(16);
    let up = n.next_power_of_two();
    let k = up.trailing_zeros() as usize;
    let half = up / 4 * 3;
    if n <= half && l.align() <= 16 && half >= 48 { (2 * k - 1, half) } else { (2 * k, up) }
}

impl Head {
    fn owner(&self, p: *mut u8) -> &Part {
        &self.parts[self.owners[(p as usize - base()) / CHUNK].load(Relaxed) as usize]
    }

    /// Room that was never used, a whole number of chunks; 0 if there is none.
    fn chunks(&self, size: usize, part: usize) -> u64 {
        let large = size >= LARGE;
        let size = size.next_multiple_of(if large { large::SIZE } else { CHUNK }) as u64;
        // Both ends move first and look at the other one then, so that they cannot pass each other.
        let (at, room) = if large {
            let at = self.last.fetch_sub(size, SeqCst) - size;
            (at, at >= self.next.load(SeqCst))
        } else {
            let at = self.next.fetch_add(size, SeqCst);
            (at, at + size <= self.last.load(SeqCst))
        };
        if !room {
            if large { self.last.fetch_add(size, SeqCst) } else { self.next.fetch_sub(size, SeqCst) };
            return 0;
        }
        for c in (at - base() as u64) / CHUNK as u64..(at + size - base() as u64) / CHUNK as u64 {
            self.owners[c as usize].store(part as u8, Relaxed);
        }
        if !large && (at as usize).is_multiple_of(large::SIZE) {
            large::shared(at as usize);
        }
        at
    }

    /// Takes the lock of a part, if possible of one that nobody is using.
    fn part(&self) -> usize {
        let first = lock::host_tid() as usize % PARTS;
        let free = (0..4).map(|i| (first + i) % PARTS).find(|i| self.parts[*i].lock.try_lock());
        free.unwrap_or_else(|| {
            self.parts[first].lock.lock();
            first
        })
    }
}

impl Heap {
    unsafe fn block(&self, l: Layout) -> *mut u8 {
        let (c, size) = class(l);
        let h = head();
        if c >= CLASSES {
            return null_mut();
        }
        let i = h.part();
        let part = &h.parts[i];
        let n = part.free[c].load(Relaxed);
        let p = if !n.is_null() {
            part.free[c].store(unsafe { (*n).0 }, Relaxed);
            n as u64
        } else if size > CHUNK / 4 {
            h.chunks(size, i)
        } else {
            let align = (1u64 << size.trailing_zeros()).min(4096);
            let mut at = part.next.load(Relaxed).next_multiple_of(align);
            if at + size as u64 > part.end.load(Relaxed) {
                at = h.chunks(CHUNK, i);
                part.end.store(if at == 0 { 0 } else { at + CHUNK as u64 }, Relaxed);
            }
            part.next.store(if at == 0 { 0 } else { at + size as u64 }, Relaxed);
            at
        };
        part.lock.unlock();
        p as *mut u8
    }
}

unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { self.block(l) };
        // Most of what is this large is a file that is read into it.
        if class(l).1 >= LARGE && !p.is_null() {
            (0..l.size() / large::SIZE).for_each(|i| large::shared(p as usize + i * large::SIZE));
        }
        p
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p = unsafe { self.block(l) };
        if !p.is_null() {
            // The pages of large blocks are as new; only the first word may have been used.
            let used = if class(l).1 >= LARGE { size_of::<Node>() } else { l.size() };
            unsafe { p.write_bytes(0, used) };
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let (c, size) = class(l);
        if size >= LARGE && unsafe { libc::madvise(p.cast(), size, libc::MADV_REMOVE) } != 0 {
            unsafe { p.write_bytes(0, size) };
        }
        let part = head().owner(p);
        let n = p as *mut Node;
        part.lock.lock();
        unsafe { n.write(Node(part.free[c].load(Relaxed))) };
        part.free[c].store(n, Relaxed);
        part.lock.unlock();
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        let to = unsafe { Layout::from_size_align_unchecked(size, l.align()) };
        if class(l).0 == class(to).0 {
            return p;
        }
        unsafe {
            let q = self.alloc(to);
            if !q.is_null() {
                std::ptr::copy_nonoverlapping(p, q, size.min(l.size()));
                self.dealloc(p, l);
            }
            q
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_go_back_to_where_they_came_from() {
        let l = Layout::from_size_align(3000, 8).unwrap();
        let of = |p: usize| head().owners[(p - base()) / CHUNK].load(Relaxed);
        let all: Vec<usize> = (0..2000).map(|_| unsafe { HEAP.alloc(l) } as usize).collect();
        let parts: Vec<u8> = all.iter().map(|p| of(*p)).collect();
        for (i, p) in all.iter().enumerate() {
            unsafe { (*p as *mut u8).write_bytes(i as u8, 3000) };
        }
        let (a, b) = (all.clone(), parts.clone());
        let other = std::thread::spawn(move || {
            for (i, p) in a.iter().enumerate() {
                let p = *p as *mut u8;
                assert!((0..3000).all(|n| unsafe { *p.add(n) } == i as u8));
                unsafe { HEAP.dealloc(p, l) };
            }
            a.iter().zip(b).all(|(p, part)| of(*p) == part)
        });
        assert!(other.join().unwrap());
    }

    #[test]
    fn zeroed_blocks_are_zero() {
        for size in [100, 5000, CHUNK / 2, CHUNK, LARGE, 3 * LARGE] {
            let l = Layout::from_size_align(size, 16).unwrap();
            for _ in 0..4 {
                unsafe {
                    let p = HEAP.alloc_zeroed(l);
                    assert!(std::slice::from_raw_parts(p, size).iter().all(|b| *b == 0));
                    p.write_bytes(0xAA, size);
                    HEAP.dealloc(p, l);
                }
            }
        }
    }

    #[test]
    fn large_blocks_are_apart_from_the_others() {
        let of = |size| unsafe { HEAP.alloc(Layout::from_size_align(size, 16).unwrap()) } as u64;
        let (small, large) = (of(CHUNK), of(LARGE));
        assert!(small < head().next.load(Relaxed) && large >= head().last.load(Relaxed));
    }

    /// A process that is killed while it has the locks does not stop the others.
    #[test]
    fn a_killed_process_leaves_the_heap_usable() {
        let child = unsafe { libc::fork() };
        if child == 0 {
            lock::forget_tid();
            head().parts.iter().for_each(|p| p.lock.lock());
            unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
        }
        unsafe { libc::waitpid(child, null_mut(), 0) };
        for _ in 0..PARTS {
            std::thread::spawn(|| drop(vec![1u8; 100])).join().unwrap();
        }
    }
}

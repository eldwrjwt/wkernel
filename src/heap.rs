//! The kernel's heap is memory shared by all guest processes, at one address: every Rust
//! collection the kernel keeps is visible to all of them. It is one contiguous range, so a
//! memory protection key can cover it.
//!
//! Consequence: after a fork both processes see the same heap, but each has its own copy of
//! the statics that point into it. Anything mutable therefore lives in `kernel()`, never in
//! a static that was filled before the fork.
use crate::{arch, lock::RawLock};
use std::{
    alloc::{GlobalAlloc, Layout},
    ptr::null_mut,
    sync::atomic::{AtomicPtr, AtomicU64, Ordering::*},
};

/// Above the guest and inside a 39-bit address space.
const BASE: usize = 0x60_0000_0000;
const SIZE: usize = 16 << 30;
const CLASSES: usize = 80;
/// Freed blocks from this size on give their pages back.
const LARGE: usize = 1 << 18;

#[repr(C)]
struct Head {
    lock: RawLock,
    next: AtomicU64,
    free: [AtomicPtr<Node>; CLASSES],
}
struct Node(*mut Node);

pub struct Heap;
#[global_allocator]
static HEAP: Heap = Heap;

static MAPPED: AtomicU64 = AtomicU64::new(0);

fn head() -> &'static Head {
    let p = BASE as *mut Head;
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
            (*p).next.store((BASE + 4096) as u64, Relaxed);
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

unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let (c, size) = class(l);
        let h = head();
        if c >= CLASSES {
            return null_mut();
        }
        h.lock.lock();
        let n = h.free[c].load(Relaxed);
        let p = if n.is_null() {
            let align = (1u64 << size.trailing_zeros()).min(4096);
            let at = (h.next.load(Relaxed) + align - 1) & !(align - 1);
            if at + size as u64 > (BASE + SIZE) as u64 {
                0
            } else {
                h.next.store(at + size as u64, Relaxed);
                at
            }
        } else {
            h.free[c].store(unsafe { (*n).0 }, Relaxed);
            n as u64
        };
        h.lock.unlock();
        p as *mut u8
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let (c, size) = class(l);
        if size >= LARGE {
            unsafe { libc::madvise(p.cast(), size, libc::MADV_REMOVE) };
        }
        let h = head();
        let n = p as *mut Node;
        h.lock.lock();
        unsafe { n.write(Node(h.free[c].load(Relaxed))) };
        h.free[c].store(n, Relaxed);
        h.lock.unlock();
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

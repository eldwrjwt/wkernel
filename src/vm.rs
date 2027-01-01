//! The guest address space of this process: NT's reserve/commit model over mmap.
use crate::status::*;
use std::{
    collections::BTreeMap,
    sync::Arc,
    mem::{ManuallyDrop, MaybeUninit},
    ops::Range,
};

/// Guest addresses are below this, host ones above. It fits the 39-bit address spaces of
/// many Android kernels, and seccomp can test it with the high word of the pc alone.
pub const GUEST_END: u64 = 1 << 38;
pub const PAGE: u64 = 0x1000;
/// Whether the host's pages are the guest's. Programs protect and map single pages of 4 KiB, and
/// bigger ones cannot be divided.
pub fn check_host(page: u64) -> std::result::Result<(), String> {
    if page == PAGE {
        return Ok(());
    }
    Err(format!("this host has pages of {} KiB, and Windows needs a kernel with pages of {} KiB", page / 1024, PAGE / 1024))
}
/// Allocation granularity.
pub const GRAIN: u64 = 0x1_0000;
const LOWEST: u64 = GRAIN;
/// Where addresses are looked for when the guest has no wish.
const SEARCH: u64 = 0x2_0000_0000;

pub const PAGE_NOACCESS: u32 = 1;
pub const PAGE_READONLY: u32 = 2;
pub const PAGE_READWRITE: u32 = 4;
pub const PAGE_WRITECOPY: u32 = 8;
pub const PAGE_EXECUTE: u32 = 0x10;
pub const PAGE_EXECUTE_READ: u32 = 0x20;
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
pub const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
pub const PAGE_GUARD: u32 = 0x100;

pub const MEM_COMMIT: u32 = 0x1000;
pub const MEM_RESERVE: u32 = 0x2000;
pub const MEM_FREE: u32 = 0x1_0000;
pub const MEM_PRIVATE: u32 = 0x2_0000;
pub const MEM_MAPPED: u32 = 0x4_0000;
pub const MEM_WRITE_WATCH: u32 = 0x20_0000;
pub const MEM_IMAGE: u32 = 0x100_0000;

pub struct Region {
    pub size: u64,
    pub protect: u32,
    pub kind: u32,
    /// The protection of each page; 0 is reserved only.
    pages: Vec<u32>,
    /// NT path of the mapped file.
    pub file: Option<String>,
    /// What has to exist as long as there is a view: an image, whose file stays as it is, or
    /// the one who writes to a file.
    holds: Option<Arc<dyn std::any::Any + Send + Sync>>,
    /// For memory whose writes are watched, whether each page was written to. As long as it was
    /// not, the host lets nobody write there, and the first who does marks it.
    written: Option<Vec<bool>>,
}

impl Region {
    /// What it keeps, if that is of this kind.
    pub fn held<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.holds.clone()?.downcast().ok()
    }
}

pub struct Info {
    pub base: u64,
    pub alloc_base: u64,
    pub alloc_protect: u32,
    pub size: u64,
    pub state: u32,
    pub protect: u32,
    pub kind: u32,
}

#[derive(Default)]
pub struct Vm {
    regions: BTreeMap<u64, Region>,
    /// Where images are that are still as in their files, until the process first runs.
    pub fresh: Vec<u64>,
}

pub fn align_up(v: u64, a: u64) -> u64 {
    v.wrapping_add(a - 1) & !(a - 1)
}

fn host_prot(p: u32) -> Result<i32> {
    use libc::{PROT_EXEC as X, PROT_NONE, PROT_READ as R, PROT_WRITE as W};
    if p & PAGE_GUARD != 0 {
        return Ok(PROT_NONE);
    }
    Ok(match p & 0xFF {
        0 | PAGE_NOACCESS => PROT_NONE,
        PAGE_READONLY => R,
        PAGE_READWRITE | PAGE_WRITECOPY => R | W,
        PAGE_EXECUTE | PAGE_EXECUTE_READ => R | X,
        PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY => R | W | X,
        _ => return Err(INVALID_PAGE_PROTECTION),
    })
}

fn host_map(addr: u64, size: u64) -> Result<()> {
    let p = unsafe {
        libc::mmap(
            addr as *mut _,
            size as usize,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE | libc::MAP_FIXED_NOREPLACE,
            -1,
            0,
        )
    };
    if p as u64 == addr {
        return Ok(());
    }
    if p != libc::MAP_FAILED {
        unsafe { libc::munmap(p, size as usize) };
    }
    Err(CONFLICTING_ADDRESSES)
}

fn writable(p: u32) -> bool {
    matches!(p, PAGE_READWRITE | PAGE_EXECUTE_READWRITE)
}
/// The numbers of pages that follow one another, as ranges.
fn runs(all: impl Iterator<Item = usize>) -> Vec<Range<usize>> {
    let mut runs: Vec<Range<usize>> = vec![];
    for i in all {
        match runs.last_mut() {
            Some(r) if r.end == i => r.end += 1,
            _ => runs.push(i..i + 1),
        }
    }
    runs
}

fn host_protect(addr: u64, size: u64, p: u32) -> Result<()> {
    match unsafe { libc::mprotect(addr as *mut _, size as usize, host_prot(p)?) } {
        0 => Ok(()),
        _ => Err(NO_MEMORY),
    }
}

/// Maps a page a second time, which the host only does for shared memory. In two steps: when the host
/// refuses, it may have cleared the place it was told already, and another thread gets that.
fn twice(page: u64, to: u64) -> bool {
    let (n, fixed) = (PAGE as usize, libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED);
    unsafe {
        let new = libc::mremap(page as *mut _, 0, n, libc::MREMAP_MAYMOVE);
        if new == libc::MAP_FAILED {
            return false;
        }
        let done = libc::mremap(new, n, n, fixed, to as *mut libc::c_void) as u64 == to;
        if !done {
            libc::munmap(new, n);
        }
        done
    }
}
pub fn drop_view(at: u64, size: u64) {
    let start = at & !(PAGE - 1);
    unsafe { libc::munmap(start as *mut _, (align_up(at + size, PAGE) - start) as usize) };
}

impl Vm {
    fn find(&self, addr: u64) -> Option<(u64, &Region)> {
        let (&b, r) = self.regions.range(..=addr).next_back()?;
        (addr < b + r.size).then_some((b, r))
    }

    fn find_mut(&mut self, addr: u64) -> Option<(u64, &mut Region)> {
        let (&b, r) = self.regions.range_mut(..=addr).next_back()?;
        (addr < b + r.size).then_some((b, r))
    }

    fn is_free(&self, addr: u64, size: u64) -> bool {
        self.regions.range(..addr + size).next_back().is_none_or(|(b, r)| b + r.size <= addr)
    }

    /// Reserves address space. `limit` is the highest address the range may touch.
    pub fn reserve(
        &mut self,
        addr: u64,
        size: u64,
        protect: u32,
        kind: u32,
        limit: u64,
        align: u64,
    ) -> Result<u64> {
        host_prot(protect)?;
        let limit = limit.min(GUEST_END - 1);
        let (base, size) = if addr != 0 {
            let b = addr & !(GRAIN - 1);
            (b, align_up(addr.checked_add(size).ok_or(INVALID_PARAMETER)?, PAGE) - b)
        } else {
            (0, align_up(size, PAGE))
        };
        if size == 0 || size > GUEST_END {
            return Err(INVALID_PARAMETER);
        }
        let base = if addr != 0 {
            if base < LOWEST || base + size > GUEST_END {
                return Err(INVALID_PARAMETER);
            }
            if !self.is_free(base, size) {
                return Err(CONFLICTING_ADDRESSES);
            }
            host_map(base, size)?;
            base
        } else {
            let align = align.max(GRAIN);
            let mut at = align_up(if limit < SEARCH { LOWEST } else { SEARCH }, align);
            loop {
                if at + size - 1 > limit {
                    return Err(NO_MEMORY);
                }
                if let Some((&b, r)) =
                    self.regions.range(..at + size).next_back().filter(|(b, r)| **b + r.size > at)
                {
                    at = align_up(b + r.size, align);
                } else if host_map(at, size).is_ok() {
                    break at;
                } else {
                    at += align;
                }
            }
        };
        let pages = vec![0; (size / PAGE) as usize];
        self.regions.insert(base, Region { size, protect, kind, pages, file: None, holds: None, written: None });
        Ok(base)
    }
    /// Has writes to a new region watched.
    pub fn watch(&mut self, base: u64) {
        if let Some(r) = self.regions.get_mut(&base) {
            r.written = Some(vec![!can_force(); r.pages.len()]);
        }
    }

    pub fn alloc(&mut self, addr: u64, size: u64, protect: u32) -> Result<u64> {
        let b = self.reserve(addr, size, protect, MEM_PRIVATE, u64::MAX, 0)?;
        self.commit(b, align_up(size, PAGE), protect)?;
        Ok(b)
    }

    /// Tells the host the protection of pages of a region at `base`.
    fn apply(r: &Region, base: u64, pages: &Range<usize>, protect: u32) -> Result<()> {
        let at = |p: &Range<usize>| (base + p.start as u64 * PAGE, p.len() as u64 * PAGE);
        let (addr, size) = at(pages);
        let Some(w) = r.written.as_ref().filter(|_| writable(protect)) else {
            return host_protect(addr, size, protect);
        };
        host_protect(addr, size, if protect == PAGE_READWRITE { PAGE_READONLY } else { PAGE_EXECUTE_READ })?;
        runs(pages.clone().filter(|i| w[*i])).iter().try_for_each(|p| host_protect(at(p).0, at(p).1, protect))
    }

    /// The region that wholly contains the range, and the range as page indexes.
    fn span(&mut self, addr: u64, size: u64) -> Result<(&mut Region, std::ops::Range<usize>)> {
        let end = addr.checked_add(size).ok_or(INVALID_PARAMETER)?;
        let (b, r) = self.find_mut(addr).ok_or(MEMORY_NOT_ALLOCATED)?;
        if end > b + r.size {
            return Err(CONFLICTING_ADDRESSES);
        }
        Ok((r, ((addr - b) / PAGE) as usize..((align_up(end, PAGE) - b) / PAGE) as usize))
    }

    /// Commits whole pages; both ends must be page aligned.
    pub fn commit(&mut self, addr: u64, size: u64, protect: u32) -> Result<()> {
        let (r, pages) = self.span(addr, size)?;
        Self::apply(r, addr - pages.start as u64 * PAGE, &pages, protect)?;
        r.pages[pages].fill(protect);
        Ok(())
    }

    pub fn protect(&mut self, addr: u64, size: u64, protect: u32) -> Result<u32> {
        let (r, pages) = self.span(addr, size)?;
        if r.pages[pages.clone()].contains(&0) {
            return Err(NOT_COMMITTED);
        }
        let writes = matches!(protect & 0xFF, PAGE_READWRITE | PAGE_EXECUTE_READWRITE);
        let viewed = matches!(r.protect & 0xFF, PAGE_READONLY | PAGE_EXECUTE | PAGE_EXECUTE_READ);
        if writes && viewed && r.kind == MEM_MAPPED {
            return Err(INVALID_PAGE_PROTECTION);
        }
        Self::apply(r, addr - pages.start as u64 * PAGE, &pages, protect)?;
        let old = r.pages[pages.start];
        r.pages[pages].fill(protect);
        Ok(old)
    }

    pub fn decommit(&mut self, addr: u64, size: u64) -> Result<(u64, u64)> {
        let size = if size == 0 {
            let (b, r) = self.find(addr).ok_or(MEMORY_NOT_ALLOCATED)?;
            b + r.size - addr
        } else {
            size
        };
        let (r, pages) = self.span(addr, size)?;
        r.pages[pages.clone()].fill(0);
        if let Some(w) = &mut r.written {
            w[pages].fill(false);
        }
        unsafe {
            let p = libc::mmap(
                addr as *mut _,
                size as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE | libc::MAP_FIXED,
                -1,
                0,
            );
            assert_ne!(p, libc::MAP_FAILED);
        }
        Ok((addr, size))
    }

    /// Releases a region, or a part of it, which splits it.
    pub fn release(&mut self, addr: u64, size: u64) -> Result<(u64, u64)> {
        let (b, r) = self.find(addr).ok_or(MEMORY_NOT_ALLOCATED)?;
        let size = if size == 0 {
            if b != addr {
                return Err(INVALID_PARAMETER);
            }
            r.size
        } else {
            size
        };
        if addr + size > b + r.size {
            return Err(CONFLICTING_ADDRESSES);
        }
        let mut r = self.regions.remove(&b).unwrap();
        unsafe { libc::munmap(addr as *mut _, size as usize) };
        let (first, end) = (((addr - b) / PAGE) as usize, ((addr + size - b) / PAGE) as usize);
        let tail = r.pages.split_off(end);
        r.pages.truncate(first);
        let after = r.written.as_mut().map(|w| w.split_off(end));
        let before = r.written.take().map(|mut w| {
            w.truncate(first);
            w
        });
        let part = |pages: Vec<u32>, file, written| Region {
            size: pages.len() as u64 * PAGE,
            protect: r.protect,
            kind: r.kind,
            pages,
            file,
            holds: r.holds.clone(),
            written,
        };
        if !tail.is_empty() {
            self.regions.insert(addr + size, part(tail, r.file.clone(), after));
        }
        if !r.pages.is_empty() {
            let pages = std::mem::take(&mut r.pages);
            self.regions.insert(b, part(pages, r.file.clone(), before));
        }
        Ok((addr, size))
    }

    /// Puts a mapping of a host file over a reserved region.
    pub fn map_file(&mut self, base: u64, size: u64, fd: i32, off: u64, protect: u32) -> Result<()> {
        // A view that is read-only may be made copy-on-write later, but never writable. Until
        // it is written to, a private mapping shows the file as it is.
        let private = !matches!(protect & 0xFF, PAGE_READWRITE | PAGE_EXECUTE_READWRITE);
        let flags = if private { libc::MAP_PRIVATE } else { libc::MAP_SHARED };
        let (r, pages) = self.span(base, size)?;
        let prot = host_prot(protect)?;
        let p = unsafe {
            libc::mmap(base as *mut _, size as usize, prot, flags | libc::MAP_FIXED, fd, off as i64)
        };
        if p == libc::MAP_FAILED {
            return Err(from_errno(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)));
        }
        r.pages[pages].fill(protect);
        Ok(())
    }

    pub fn set_file(&mut self, base: u64, path: String) {
        if let Some(r) = self.regions.get_mut(&base) {
            r.file = Some(path);
        }
    }
    pub fn hold(&mut self, base: u64, what: Arc<dyn std::any::Any + Send + Sync>) {
        if let Some(r) = self.regions.get_mut(&base) {
            r.holds = Some(what);
        }
    }

    pub fn region(&self, addr: u64) -> Option<(u64, &Region)> {
        self.find(addr)
    }

    /// Like NtQueryVirtualMemory(MemoryBasicInformation).
    pub fn query(&self, addr: u64) -> Result<Info> {
        if addr >= GUEST_END {
            return Err(INVALID_PARAMETER);
        }
        let addr = addr & !(PAGE - 1);
        let Some((b, r)) = self.find(addr) else {
            let end = self.regions.range(addr..).next().map_or(GUEST_END, |(b, _)| *b);
            return Ok(Info {
                base: addr,
                alloc_base: 0,
                alloc_protect: 0,
                size: end - addr,
                state: MEM_FREE,
                protect: PAGE_NOACCESS,
                kind: 0,
            });
        };
        let i = ((addr - b) / PAGE) as usize;
        let p = r.pages[i];
        let n = r.pages[i..].iter().take_while(|q| **q == p).count() as u64;
        Ok(Info {
            base: addr,
            alloc_base: b,
            alloc_protect: r.protect,
            size: n * PAGE,
            state: if p == 0 { MEM_RESERVE } else { MEM_COMMIT },
            protect: p,
            kind: r.kind,
        })
    }

    /// Notes that a page is written to whose writes are watched, and lets that be done. False if
    /// this is not why it could not be.
    pub fn wrote(&mut self, addr: u64) -> bool {
        let Ok((r, pages)) = self.span(addr & !(PAGE - 1), PAGE) else { return false };
        let (i, base) = (pages.start, (addr & !(PAGE - 1)) - pages.start as u64 * PAGE);
        let protect = r.pages[i];
        let Some(w) = r.written.as_mut().filter(|_| writable(protect)) else { return false };
        w[i] = true;
        if Self::apply(r, base, &pages, protect).is_ok() {
            return true;
        }
        // The host has too many pieces. Then all count as written, which is one piece again.
        r.written.iter_mut().for_each(|w| w.fill(true));
        let all: Vec<_> = (0..r.pages.len()).collect();
        all.chunk_by(|a, b| r.pages[*a] == r.pages[*b])
            .filter(|c| writable(r.pages[c[0]]))
            .all(|c| Self::apply(r, base, &(c[0]..c[0] + c.len()), r.pages[c[0]]).is_ok())
    }
    /// Notes a write that is done without the page's protection. False if the guest could not
    /// do it either.
    pub fn mark(&mut self, addr: u64) -> bool {
        let Ok((r, pages)) = self.span(addr & !(PAGE - 1), PAGE) else { return false };
        r.written.iter_mut().for_each(|w| w[pages.start] = true);
        writable(r.pages[pages.start])
    }
    /// What may be executed: addresses and lengths.
    pub fn code(&self) -> Vec<(u64, u64)> {
        let runs = |(base, r): (&u64, &Region)| {
            let (base, all) = (*base, (0..r.pages.len()).collect::<Vec<_>>());
            // The bits of PAGE_EXECUTE and the others that allow it; a guarded page is not there yet.
            let code = all.chunk_by(|a, b| r.pages[*a] == r.pages[*b]).filter(|c| r.pages[c[0]] & 0xE0 != 0 && r.pages[c[0]] & PAGE_GUARD == 0);
            code.map(|c| (base + c[0] as u64 * PAGE, c.len() as u64 * PAGE)).collect::<Vec<_>>()
        };
        self.regions.iter().flat_map(runs).collect()
    }
    /// Whether writes to an address are watched.
    pub fn is_watched(&self, addr: u64) -> bool {
        self.find(addr).is_some_and(|(_, r)| r.written.is_some())
    }
    /// The pages of a range that were written to, no more than `most`. With `reset` they are
    /// not any more.
    pub fn written(&mut self, addr: u64, size: u64, most: usize, reset: bool) -> Result<Vec<u64>> {
        let (r, pages) = self.span(addr, size)?;
        let base = (addr & !(PAGE - 1)) - pages.start as u64 * PAGE;
        let w = r.written.as_mut().ok_or(INVALID_PARAMETER)?;
        let found: Vec<_> = pages.filter(|i| w[*i]).take(most).collect();
        if reset && can_force() {
            // What is written until the host refuses it is part of what is reported.
            found.iter().for_each(|i| w[*i] = false);
            for run in runs(found.iter().copied().filter(|i| writable(r.pages[*i]))) {
                for p in run.collect::<Vec<_>>().chunk_by(|a, b| r.pages[*a] == r.pages[*b]) {
                    Self::apply(r, base, &(p[0]..p[0] + p.len()), r.pages[p[0]])?;
                }
            }
        }
        Ok(found.into_iter().map(|i| base + i as u64 * PAGE).collect())
    }

    /// Whether the guest may write all of a range.
    pub fn may_write(&self, addr: u64, size: u64) -> bool {
        let Some(end) = addr.checked_add(size) else { return false };
        let mut at = addr & !(PAGE - 1);
        while at < end {
            match self.query(at) {
                Ok(i) if i.protect & 0xCC != 0 && i.protect & PAGE_GUARD == 0 => at += i.size,
                _ => return false,
            }
        }
        true
    }

    /// A second place for memory of the guest's where the kernel can write to it although the guest
    /// cannot. Files and other processes do not see that: the guest gets its own copy of a page
    /// first. Its protection stays. To be given back with `drop_view`.
    pub fn view(&mut self, addr: u64, size: u64) -> Option<u64> {
        let (start, end) = (addr & !(PAGE - 1), align_up(addr.checked_add(size)?, PAGE));
        let len = (end - start) as usize;
        let none = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE;
        let to = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_NONE, none, -1, 0) };
        if to == libc::MAP_FAILED {
            return None;
        }
        let done = (start..end).step_by(PAGE as usize).all(|p| {
            let to = to as u64 + (p - start);
            // What is written to a view of a file would be in the file.
            let own = self.query(p).is_ok_and(|i| i.kind != MEM_MAPPED);
            own && (twice(p, to) || self.own(p) && twice(p, to))
        });
        if done && unsafe { libc::mprotect(to, len, libc::PROT_READ | libc::PROT_WRITE) } == 0 {
            return Some(to as u64 + addr % PAGE);
        }
        unsafe { libc::munmap(to, len) };
        None
    }
    /// Replaces a page by a copy that only this process has, but that can be mapped twice. Only for
    /// pages that the guest cannot write to, as a write in between would be lost.
    fn own(&mut self, page: u64) -> bool {
        let Ok(i) = self.query(page) else { return false };
        if i.state != MEM_COMMIT || i.protect & 0xCD != 0 || i.protect & PAGE_GUARD != 0 {
            return false;
        }
        let Ok(prot) = host_prot(i.protect) else { return false };
        let (n, rw) = (PAGE as usize, libc::PROT_READ | libc::PROT_WRITE);
        unsafe {
            let new = libc::mmap(std::ptr::null_mut(), n, rw, libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1, 0);
            if new == libc::MAP_FAILED {
                return false;
            }
            std::ptr::copy_nonoverlapping(page as *const u8, new.cast(), n);
            crate::arch::flush_code(new as u64, PAGE);
            // In one step: other threads may be running what is there.
            let fixed = libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED;
            if libc::mprotect(new, n, prot) != 0 || libc::mremap(new, n, n, fixed, page) == libc::MAP_FAILED {
                libc::munmap(new, n);
                return false;
            }
        }
        true
    }

    /// Clears the guard bit of a page that was touched; false if it had none.
    pub fn take_guard(&mut self, addr: u64) -> bool {
        let page = addr & !(PAGE - 1);
        let Ok((r, pages)) = self.span(page, PAGE) else { return false };
        let p = r.pages[pages.start];
        if p & PAGE_GUARD == 0 {
            return false;
        }
        r.pages[pages.start] = p & !PAGE_GUARD;
        host_protect(page, PAGE, p & !PAGE_GUARD).is_ok()
    }
}

/// Whether the kernel can write to memory that the host protects, as debuggers do: for others, what
/// is watched could only be written by the process itself. Some hosts refuse that. All pages that
/// are watched always count as written there, which costs who asks time and loses nothing.
fn can_force() -> bool {
    use std::os::unix::fs::FileExt;
    static CAN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CAN.get_or_init(|| unsafe {
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        let m = libc::mmap(std::ptr::null_mut(), PAGE as usize, libc::PROT_READ, flags, -1, 0);
        let mem = std::fs::File::options().write(true).open("/proc/self/mem");
        let can = m != libc::MAP_FAILED && mem.is_ok_and(|f| f.write_all_at(&[1], m as u64).is_ok());
        libc::munmap(m, PAGE as usize);
        if !can {
            gap!("this host lets nobody write to protected memory: all of a program's watched pages count as written");
        }
        can
    })
}

unsafe extern "C-unwind" {
    fn wk_get1(at: u64) -> u8;
    fn wk_get2(at: u64) -> u16;
    fn wk_get4(at: u64) -> u32;
    fn wk_get8(at: u64) -> u64;
    fn wk_put1(at: u64, v: u8);
    fn wk_put2(at: u64, v: u16);
    fn wk_put4(at: u64, v: u32);
    fn wk_put8(at: u64, v: u64);
    fn wk_swap8(at: u64, v: u64) -> u64;
    fn wk_touch(at: u64);
    fn wk_copy(to: u64, from: u64, n: usize);
    fn wk_fill(at: u64, n: usize);
}

// The functions from here on may be given any address: if nothing is there, or not for that kind
// of access, the system call they are part of ends with an error (see `guard`). They are unsafe
// because the address may be one of the kernel's own.

/// # Safety
/// Whatever is there may be read.
#[inline]
pub unsafe fn read<T: Copy>(addr: u64) -> T {
    let mut v = MaybeUninit::<T>::uninit();
    let to = v.as_mut_ptr();
    unsafe {
        match size_of::<T>() {
            1 => to.cast::<u8>().write_unaligned(wk_get1(addr)),
            2 => to.cast::<u16>().write_unaligned(wk_get2(addr)),
            4 => to.cast::<u32>().write_unaligned(wk_get4(addr)),
            8 => to.cast::<u64>().write_unaligned(wk_get8(addr)),
            n => wk_copy(to as u64, addr, n),
        }
        v.assume_init()
    }
}

/// # Safety
/// Whatever is there may be overwritten.
#[inline]
pub unsafe fn write<T>(addr: u64, v: T) {
    let v = ManuallyDrop::new(v);
    let from = &raw const v;
    unsafe {
        match size_of::<T>() {
            1 => wk_put1(addr, from.cast::<u8>().read_unaligned()),
            2 => wk_put2(addr, from.cast::<u16>().read_unaligned()),
            4 => wk_put4(addr, from.cast::<u32>().read_unaligned()),
            8 => wk_put8(addr, from.cast::<u64>().read_unaligned()),
            n => wk_copy(addr, from as u64, n),
        }
    }
}

/// Exchanges a value with no other thread coming in between.
/// # Safety
/// Whatever is there may be overwritten.
pub unsafe fn swap(addr: u64, v: u64) -> u64 {
    unsafe { wk_swap8(addr, v) }
}

/// Copies between places that do not overlap.
/// # Safety
/// As for `read` and `write`.
pub unsafe fn copy(to: u64, from: u64, n: usize) {
    unsafe { wk_copy(to, from, n) }
}

/// # Safety
/// Whatever is there may be overwritten.
pub unsafe fn store<T: Copy>(to: u64, data: &[T]) {
    unsafe { wk_copy(to, data.as_ptr() as u64, size_of_val(data)) }
}

/// Writes zeroes.
/// # Safety
/// Whatever is there may be overwritten.
pub unsafe fn fill(at: u64, n: usize) {
    unsafe { wk_fill(at, n) }
}

/// One address in every page of a range.
fn pages(at: u64, n: usize) -> impl Iterator<Item = u64> {
    let end = at.saturating_add(n as u64);
    std::iter::successors((n != 0).then_some(at), |p| (p & !(PAGE - 1)).checked_add(PAGE)).take_while(move |p| *p < end)
}

/// What is in the guest's memory, without a copy. It is there when this returns; a program that
/// takes it away in the middle of a call ends itself.
/// # Safety
/// As for `read`; and nobody relies on the contents staying the same.
pub unsafe fn slice<'a>(at: u64, n: usize) -> &'a [u8] {
    pages(at, n).for_each(|p| unsafe { _ = wk_get1(p) });
    if n == 0 { &[] } else { unsafe { std::slice::from_raw_parts(at as *const u8, n) } }
}

/// Fails now if a range cannot be written.
/// # Safety
/// None of it is a device's.
pub unsafe fn probe(at: u64, n: usize) {
    pages(at, n).for_each(|p| unsafe { wk_touch(p) });
}

/// A copy of what is in memory.
/// # Safety
/// As for `read`.
pub unsafe fn bytes(at: u64, n: usize) -> Vec<u8> {
    unsafe { elements(at, n) }
}
/// The same for what does not consist of bytes.
/// # Safety
/// As for `read`.
pub unsafe fn elements<T: Copy>(at: u64, n: usize) -> Vec<T> {
    unsafe {
        let size = n.saturating_mul(size_of::<T>());
        if size > PAGE as usize {
            // A length that is nonsense should not take memory first.
            wk_get1(at.saturating_add(size as u64 - 1));
        }
        let mut v = Vec::with_capacity(n);
        wk_copy(v.as_mut_ptr() as u64, at, size);
        v.set_len(n);
        v
    }
}

/// A structure of ours in a driver's memory. A null pointer, or one into such a structure, is the
/// driver's exception; for more this is not the place, as locks are used all the time.
#[inline]
pub fn part<T>(p: u64) -> *mut T {
    if p < 0x1_0000 {
        missing(p);
    }
    p as *mut T
}
#[cold]
fn missing(p: u64) -> ! {
    crate::guard::refused(ACCESS_VIOLATION, 0, p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::{fd::AsRawFd, unix::fs::FileExt};

    /// The kernel writes to code of an image: the process sees it, nobody else does.
    #[test]
    fn the_kernel_writes_where_the_guest_cannot() {
        let fd = unsafe { libc::memfd_create(c"image".as_ptr(), 0) };
        let file = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd) };
        file.write_all_at(&[0x90; 3 * PAGE as usize], 0).unwrap();
        let mut vm = Vm::default();
        let size = 3 * PAGE;
        let maps = [0; 2].map(|_| {
            let b = vm.reserve(0, size, PAGE_EXECUTE_WRITECOPY, MEM_IMAGE, u64::MAX, 0).unwrap();
            vm.map_file(b, size, file.as_raw_fd(), 0, PAGE_EXECUTE_READ).unwrap();
            b
        });
        let b = maps[0];
        let at = b + PAGE - 2;
        assert!(!vm.may_write(at, 4));
        let to = vm.view(at, 4).unwrap();
        assert!(to >= GUEST_END && to % PAGE == at % PAGE);
        let (all, view) = unsafe { (std::slice::from_raw_parts(b as *const u8, size as usize), to as *mut [u8; 4]) };
        assert!(all.iter().all(|c| *c == 0x90));
        unsafe { view.write_volatile([1, 2, 3, 4]) };
        assert_eq!(all[PAGE as usize - 3..][..6], [0x90, 1, 2, 3, 4, 0x90]);
        // The file and who else has it are as before.
        let mut there = [0; 3 * PAGE as usize];
        file.read_exact_at(&mut there, 0).unwrap();
        assert!(there.iter().all(|c| *c == 0x90));
        assert_eq!(unsafe { ((maps[1] + PAGE - 2) as *const [u8; 4]).read() }, [0x90; 4]);
        // The guest's protection is, too; the next view is of the same memory.
        assert_eq!(vm.query(b).unwrap().protect, PAGE_EXECUTE_READ);
        let again = vm.view(at, 4).unwrap();
        unsafe { (again as *mut u8).write_volatile(9) };
        assert_eq!(unsafe { view.read_volatile() }, [9, 2, 3, 4]);
        drop_view(again, 4);
        // It outlives the guest's memory, as locked pages do.
        vm.release(b, 0).unwrap();
        assert_eq!(unsafe { view.read_volatile() }, [9, 2, 3, 4]);
        drop_view(to, 4);
        // No view of what is not there, or of a file that is mapped as such.
        assert!(vm.view(b, 4).is_none());
        let d = vm.reserve(0, PAGE, PAGE_READONLY, MEM_MAPPED, u64::MAX, 0).unwrap();
        vm.map_file(d, PAGE, file.as_raw_fd(), 0, PAGE_READONLY).unwrap();
        assert!(vm.view(d, 4).is_none());
        // Nor if it could be written to once.
        vm.map_file(d, PAGE, file.as_raw_fd(), 0, PAGE_READWRITE).unwrap();
        vm.protect(d, PAGE, PAGE_READONLY).unwrap();
        assert!(vm.view(d, 4).is_none());
        vm.release(d, 0).unwrap();
        vm.release(maps[1], 0).unwrap();
    }

    /// Who maps memory of its own meanwhile keeps it.
    #[test]
    fn a_view_takes_no_place_of_others() {
        let done = std::sync::atomic::AtomicBool::new(false);
        let (pages, rw) = (PAGE as usize, libc::PROT_READ | libc::PROT_WRITE);
        std::thread::scope(|s| {
            for mark in 1..=3u8 {
                let done = &done;
                s.spawn(move || {
                    while !done.load(std::sync::atomic::Ordering::Relaxed) {
                        unsafe {
                            let p = libc::mmap(std::ptr::null_mut(), pages, rw, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) as *mut u8;
                            p.write_volatile(mark);
                            std::thread::yield_now();
                            assert_eq!(p.read_volatile(), mark);
                            libc::munmap(p.cast(), pages);
                        }
                    }
                });
            }
            let mut vm = Vm::default();
            let ok = (0..3000).all(|_| {
                let b = vm.alloc(0, PAGE, PAGE_READONLY).unwrap();
                let to = vm.view(b, PAGE);
                to.inspect(|to| drop_view(*to, PAGE));
                vm.release(b, 0).unwrap();
                to.is_some()
            });
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            assert!(ok);
        });
    }
}

//! The guest address space of this process: NT's reserve/commit model over mmap.
use crate::libc;
use crate::status::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::*},
    },
    mem::{ManuallyDrop, MaybeUninit},
    ops::Range,
};

/// Guest addresses are below this, those of the kernel and the host above; seccomp can test it
/// with the high word of the pc alone. Programs reserve terabytes and look for places all over the
/// address space.
#[cfg(target_arch = "x86_64")]
pub const GUEST_END: u64 = WIDE;
#[cfg(target_arch = "x86_64")]
pub const fn guest_end() -> u64 {
    GUEST_END
}
/// On ARM64 it is as much only if the host has 47 bits for addresses or more, as most servers with 48.
/// Many Android kernels have 39: then programs get half of that, and some want more, as Chromium for
/// ARM64. It is the same with WKERNEL_39_BITS in the host's environment, to try that out.
#[cfg(target_arch = "aarch64")]
pub fn guest_end() -> u64 {
    static END: AtomicU64 = AtomicU64::new(0);
    match END.load(Relaxed) {
        0 => {
            // The heap asks first, before `main`.
            let narrow = !unsafe { libc::getenv(c"WKERNEL_39_BITS".as_ptr()) }.is_null();
            let end = end_below(if narrow { (1 << 39) - 1 } else { unsafe { libc::getauxval(libc::AT_RANDOM) } });
            END.store(end, Relaxed);
            end
        }
        end => end,
    }
}
const WIDE: u64 = 1 << 46;
/// Where guest addresses end on a host that has put something at `top`, close below the end of its own:
/// half of those that the host has are the guest's.
#[cfg(any(target_arch = "aarch64", test))]
fn end_below(top: u64) -> u64 {
    WIDE.min(1 << top.ilog2())
}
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
/// Whether new code may be called through pointers, for a check that is not done here. NT notes it
/// elsewhere too: who asks about a page is not told of it.
const PAGE_TARGETS_INVALID: u32 = 0x4000_0000;

pub const MEM_COMMIT: u32 = 0x1000;
pub const MEM_RESERVE: u32 = 0x2000;
/// With MEM_RESERVE: as a placeholder, and in the place of one.
pub const MEM_RESERVE_PLACEHOLDER: u32 = 0x4_0000;
pub const MEM_REPLACE_PLACEHOLDER: u32 = 0x4000;
/// With MEM_RELEASE, or when a view goes.
pub const MEM_COALESCE_PLACEHOLDERS: u32 = 1;
pub const MEM_PRESERVE_PLACEHOLDER: u32 = 2;
pub const MEM_FREE: u32 = 0x1_0000;
pub const MEM_PRIVATE: u32 = 0x2_0000;
pub const MEM_MAPPED: u32 = 0x4_0000;
pub const MEM_TOP_DOWN: u32 = 0x10_0000;
pub const MEM_WRITE_WATCH: u32 = 0x20_0000;
pub const MEM_IMAGE: u32 = 0x100_0000;

pub struct Region {
    pub size: u64,
    pub protect: u32,
    pub kind: u32,
    /// The protection of each page; 0 is reserved only.
    pages: Pages,
    /// NT path of the mapped file.
    pub file: Option<String>,
    /// What has to exist as long as there is a view: an image, whose file stays as it is, or
    /// the one who writes to a file.
    holds: Option<Arc<dyn std::any::Any + Send + Sync>>,
    /// For memory whose writes are watched, whether each page was written to. As long as it was
    /// not, the host lets nobody write there, and the first who does marks it.
    written: Option<Vec<bool>>,
    /// For a view that shows what becomes of its file, where in the file address 0 would be.
    shows: Option<u64>,
    /// Of an image, which files are mapped where: addresses, the descriptor, and where in the file address
    /// 0 would be. The last one counts. `holds` keeps the descriptors open.
    from: Vec<(Range<u64>, i32, u64)>,
    placeholder: Placeholder,
}

/// Programs reserve a place first and put memory or views in parts of it later.
#[derive(Clone, Copy, PartialEq)]
enum Placeholder {
    No,
    Empty,
    /// It was one, and can be one again.
    Filled,
}

/// A number for each page, kept once for pages that follow one another and have the same.
struct Pages {
    len: usize,
    /// By the first page of each run.
    runs: BTreeMap<usize, u32>,
}

impl Pages {
    fn new(len: usize) -> Pages {
        Pages { len, runs: [(0, 0)].into() }
    }
    fn get(&self, page: usize) -> u32 {
        self.runs.range(..=page).next_back().map_or(0, |r| *r.1)
    }
    /// The runs of a range that is not empty, cut off at its ends.
    fn runs(&self, all: Range<usize>) -> impl Iterator<Item = (Range<usize>, u32)> {
        let first = self.runs.range(..=all.start).next_back().map_or(0, |r| *r.0);
        let starts = self.runs.range(first..all.end);
        let ends = starts.clone().skip(1).map(|r| *r.0).chain([all.end]);
        starts.zip(ends).map(move |((s, v), e)| ((*s).max(all.start)..e, *v))
    }
    fn fill(&mut self, all: Range<usize>, v: u32) {
        if all.is_empty() {
            return;
        }
        let after = (all.end < self.len).then(|| self.get(all.end));
        let before = all.start.checked_sub(1).map(|p| self.get(p));
        let old: Vec<_> = self.runs.range(all.start..=all.end).map(|r| *r.0).collect();
        old.iter().for_each(|k| _ = self.runs.remove(k));
        if before != Some(v) {
            self.runs.insert(all.start, v);
        }
        if let Some(a) = after.filter(|a| *a != v) {
            self.runs.insert(all.end, a);
        }
    }
    /// How many pages of a range are committed.
    fn committed(&self, all: Range<usize>) -> usize {
        self.runs(all).filter(|r| r.1 != 0).map(|r| r.0.len()).sum()
    }
    /// A part on its own.
    fn part(&self, all: Range<usize>) -> Pages {
        Pages { len: all.len(), runs: self.runs(all.clone()).map(|(r, v)| (r.start - all.start, v)).collect() }
    }
}

impl Region {
    /// What its process is charged for of these pages, in bytes.
    fn charge(&self, pages: Range<usize>) -> u64 {
        if self.kind == MEM_PRIVATE { self.pages.committed(pages) as u64 * PAGE } else { 0 }
    }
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
    /// There is a 32-bit program: addresses are looked for from the lowest.
    low: bool,
    /// Where the bitmap is of pages with code for the processor, in a process whose program is
    /// translated.
    pub native_code: u64,
    pub sizes: Sizes,
    pub payer: crate::nt::quota::Payer,
    /// The translator wants to know who writes to code. Here are the pages where that was let be
    /// done since; the host lets nobody write to the others.
    pub open_code: Option<BTreeSet<u64>>,
}

/// How much address space and memory a process has, and the most it ever had, in bytes.
#[derive(Default, Clone, Copy, Debug, PartialEq)]
pub struct Sizes {
    pub space: u64,
    pub most_space: u64,
    /// Committed memory of its own.
    pub charged: u64,
    pub most_charged: u64,
    /// Views of files and of shared memory.
    pub views: u64,
}
impl Sizes {
    fn add(&mut self, kind: u32, size: u64) {
        self.space += size;
        self.most_space = self.most_space.max(self.space);
        if kind == MEM_MAPPED {
            self.views += size;
        }
    }
    fn remove(&mut self, kind: u32, size: u64) {
        self.space -= size;
        if kind == MEM_MAPPED {
            self.views -= size;
        }
    }
    fn charge(&mut self, size: u64) {
        self.charged += size;
        self.most_charged = self.most_charged.max(self.charged);
    }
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
/// Whether what is written to a view with this protection goes to the file.
pub fn writes_through(p: u32) -> bool {
    writable(p & 0xFF)
}
fn changes_code(p: u32) -> bool {
    matches!(p, PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)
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

fn runs_code(protect: u32) -> bool {
    host_prot(protect).is_ok_and(|p| p & libc::PROT_EXEC != 0)
}
/// Whether there is somebody in this process who needs `Vm::waited_to_write`.
pub static COPIES: AtomicBool = AtomicBool::new(false);
/// Whether the host has just refused to let changed pages of a file run.
fn refuses_changed_code() -> bool {
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EACCES)
}
/// Whether what a process changes there is its own: a copy of memory that others see would part them.
fn is_own(r: &Region) -> bool {
    r.kind == MEM_IMAGE || r.shows.is_none()
}
/// Whether to do as if it would: with WKERNEL_NO_EXECMOD in the host's environment, to try that out.
fn no_execmod() -> bool {
    static SET: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SET.get_or_init(|| !unsafe { libc::getenv(c"WKERNEL_NO_EXECMOD".as_ptr()) }.is_null())
}
/// Replaces pages by a copy in one step, as other threads may be reading what is there.
///
/// # Safety
/// The pages can be read, and nobody writes to them.
unsafe fn copied(at: *mut libc::c_void, size: usize, prot: i32) -> *mut libc::c_void {
    unsafe {
        let (rw, flags) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS);
        let new = libc::mmap(std::ptr::null_mut(), size, rw, flags, -1, 0);
        if new == libc::MAP_FAILED {
            return new;
        }
        std::ptr::copy_nonoverlapping(at.cast::<u8>(), new.cast(), size);
        crate::arch::flush_code(new as u64, size as u64);
        let fixed = libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED;
        let done = if libc::mprotect(new, size, prot) == 0 { libc::mremap(new, size, size, fixed, at) } else { libc::MAP_FAILED };
        if done == libc::MAP_FAILED {
            libc::munmap(new, size);
        }
        done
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
    /// Makes this the address space of a 32-bit program.
    pub fn set_low(&mut self) {
        self.low = true;
    }
    /// Tells the translator, if there is one, whether these pages have code for the processor.
    pub fn set_native(&self, addr: u64, size: u64, native: bool) {
        if self.native_code == 0 {
            return;
        }
        let (mut page, end) = (addr / PAGE, (addr + size).div_ceil(PAGE));
        while page < end {
            let (first, n) = (page % 64, (64 - page % 64).min(end - page));
            let bits = u64::MAX >> (64 - n) << first;
            let word = unsafe { &*((self.native_code + page / 64 * 8) as *const AtomicU64) };
            // What is as it should be is not written to: most of the bitmap never gets memory.
            if native {
                word.fetch_or(bits, AcqRel);
            } else if word.load(Acquire) & bits != 0 {
                word.fetch_and(!bits, AcqRel);
            }
            page += n;
        }
    }
    /// The same the other way round.
    pub fn is_native(&self, addr: u64) -> bool {
        let bit = addr / PAGE;
        self.native_code != 0 && addr < guest_end() && unsafe { read::<u64>(self.native_code + bit / 64 * 8) } >> (bit % 64) & 1 != 0
    }
    /// The highest address for what the kernel makes for the program itself.
    pub fn highest(&self) -> u64 {
        if self.low { u32::MAX.into() } else { guest_end() - 1 }
    }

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

    /// Forgets all but the most that there was, as the process is gone.
    pub fn end(&mut self) {
        let Sizes { most_space, most_charged, charged, .. } = self.sizes;
        self.payer.leave(charged);
        *self = Vm { sizes: Sizes { most_space, most_charged, ..Sizes::default() }, ..Vm::default() };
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
        let protect = protect & !PAGE_TARGETS_INVALID;
        host_prot(protect)?;
        let limit = limit.min(guest_end() - 1);
        let (base, size) = if addr != 0 {
            let b = addr & !(GRAIN - 1);
            (b, align_up(addr.checked_add(size).ok_or(INVALID_PARAMETER)?, PAGE) - b)
        } else {
            (0, align_up(size, PAGE))
        };
        if size == 0 || size > guest_end() {
            return Err(INVALID_PARAMETER);
        }
        let base = if addr != 0 {
            if base < LOWEST || base + size > guest_end() {
                return Err(INVALID_PARAMETER);
            }
            if !self.is_free(base, size) {
                return Err(CONFLICTING_ADDRESSES);
            }
            host_map(base, size)?;
            base
        } else {
            let align = align.max(GRAIN);
            let mut at = align_up(if self.low || limit < SEARCH { LOWEST } else { SEARCH }, align);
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
        let pages = Pages::new((size / PAGE) as usize);
        self.sizes.add(kind, size);
        self.regions.insert(base, Region { size, protect, kind, pages, file: None, holds: None, written: None, shows: None, from: vec![], placeholder: Placeholder::No });
        Ok(base)
    }
    /// The highest free place for a range up to `limit`. Somebody may still have to be asked for it.
    pub fn highest_free(&self, size: u64, limit: u64, align: u64) -> Result<u64> {
        let (size, align) = (align_up(size, PAGE), align.max(GRAIN));
        let mut end = limit.min(guest_end() - 1) + 1;
        loop {
            let at = end.checked_sub(size).ok_or(NO_MEMORY)? & !(align - 1);
            if at < LOWEST {
                return Err(NO_MEMORY);
            }
            match self.regions.range(..at + size).next_back().filter(|(b, r)| **b + r.size > at) {
                Some((&b, _)) => end = b,
                None => return Ok(at),
            }
        }
    }
    /// Has writes to a new region watched.
    pub fn watch(&mut self, base: u64) {
        if let Some(r) = self.regions.get_mut(&base) {
            r.written = Some(vec![!can_force(); r.pages.len]);
        }
    }

    pub fn alloc(&mut self, addr: u64, size: u64, protect: u32) -> Result<u64> {
        let b = self.reserve(addr, size, protect, MEM_PRIVATE, self.highest(), 0)?;
        self.commit(b, align_up(size, PAGE), protect).inspect_err(|_| _ = self.release(b, 0))?;
        Ok(b)
    }

    /// Tells the host the protection of pages of a region at `base`.
    fn apply(r: &Region, base: u64, pages: &Range<usize>, protect: u32) -> Result<()> {
        let at = |p: &Range<usize>| (base + p.start as u64 * PAGE, p.len() as u64 * PAGE);
        let (addr, size) = at(pages);
        let Some(w) = r.written.as_ref().filter(|_| writable(protect)) else {
            if r.kind == MEM_IMAGE && runs_code(protect) && no_execmod() {
                return Self::copy_changed(r, base, pages, protect);
            }
            return match host_protect(addr, size, protect) {
                Err(_) if refuses_changed_code() && runs_code(protect) && is_own(r) => Self::copy_changed(r, base, pages, protect),
                done => done,
            };
        };
        host_protect(addr, size, if protect == PAGE_READWRITE { PAGE_READONLY } else { PAGE_EXECUTE_READ })?;
        runs(pages.clone().filter(|i| w[*i])).iter().try_for_each(|p| host_protect(at(p).0, at(p).1, protect))
    }
    /// The same where the host lets no page run that comes from a file and was changed, as SELinux can
    /// (execmod). It lets other memory run, so changed pages are replaced by copies. Those that are as in
    /// their file are mapped from there again: all of a mapping counts as changed.
    #[cold]
    fn copy_changed(r: &Region, base: u64, pages: &Range<usize>, protect: u32) -> Result<()> {
        COPIES.store(true, Relaxed);
        let (n, prot) = (PAGE as usize, host_prot(protect)?);
        let place = |p: &Range<usize>| (base + p.start as u64 * PAGE, p.len() as u64 * PAGE);
        for (run, old) in r.pages.runs(pages.clone()) {
            let (addr, size) = place(&run);
            if runs_code(old) && old & PAGE_GUARD == 0 {
                host_protect(addr, size, protect)?;
                continue;
            }
            // Nobody writes meanwhile. Who tries waits for the lock that we have; see `waited_to_write`.
            host_protect(addr, size, PAGE_READONLY)?;
            let source = |i: usize| {
                let at = base + i as u64 * PAGE;
                let (_, fd, off) = r.from.iter().rev().find(|f| f.0.contains(&at))?;
                let (mut file, off) = ([0u8; PAGE as usize], at.wrapping_add(*off));
                let got = unsafe { libc::pread(*fd, file.as_mut_ptr().cast(), n, off as i64) };
                (got > 0 && file == *unsafe { &*(at as *const [u8; PAGE as usize]) }).then_some((*fd, off))
            };
            let mut parts: Vec<(Range<usize>, Option<(i32, u64)>)> = vec![];
            for i in run {
                let from = source(i);
                match parts.last_mut() {
                    Some((p, None)) if from.is_none() => p.end += 1,
                    Some((p, Some((fd, off)))) if from == Some((*fd, *off + p.len() as u64 * PAGE)) => p.end += 1,
                    _ => parts.push((i..i + 1, from)),
                }
            }
            for (p, from) in parts {
                let (at, size) = (place(&p).0 as *mut libc::c_void, place(&p).1 as usize);
                let done = unsafe {
                    match from {
                        Some((fd, off)) => libc::mmap(at, size, prot, libc::MAP_PRIVATE | libc::MAP_FIXED, fd, off as i64),
                        None => copied(at, size, prot),
                    }
                };
                if done == libc::MAP_FAILED {
                    return Err(NO_MEMORY);
                }
            }
        }
        Ok(())
    }
    /// Whether a write that the host refused is allowed after all, as somebody was in `copy_changed`.
    pub fn waited_to_write(&self, addr: u64) -> bool {
        let allowed = |p: u32| p & PAGE_GUARD == 0 && (writable(p & 0xFF) || matches!(p & 0xFF, PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY));
        let noticed = |p: u32| self.open_code.is_some() && changes_code(p);
        self.find(addr).is_some_and(|(b, r)| {
            let p = r.pages.get(((addr - b) / PAGE) as usize);
            r.written.is_none() && allowed(p) && !noticed(p)
        })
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

    /// Whether the guest may change how memory is there: not where the kernel itself reads and writes.
    fn is_changeable(&self, addr: u64, size: u64) -> Result<()> {
        let fixed = self.find(self.native_code).filter(|_| self.native_code != 0);
        if fixed.is_some_and(|(b, r)| addr < b + r.size && addr.saturating_add(size) > b) { Err(INVALID_PAGE_PROTECTION) } else { Ok(()) }
    }

    /// Commits whole pages; both ends must be page aligned.
    pub fn commit(&mut self, addr: u64, size: u64, protect: u32) -> Result<()> {
        let protect = protect & !PAGE_TARGETS_INVALID;
        self.is_changeable(addr, size)?;
        let (r, pages) = self.span(addr, size)?;
        let more = if r.kind == MEM_PRIVATE { pages.len() as u64 * PAGE - r.charge(pages) } else { 0 };
        self.payer.charge(self.sizes.charged, more)?;
        let (r, pages) = self.span(addr, size)?;
        if let Err(e) = Self::apply(r, addr - pages.start as u64 * PAGE, &pages, protect) {
            self.payer.give_back(more);
            return Err(e);
        }
        r.pages.fill(pages, protect);
        self.sizes.charge(more);
        self.close_code(addr, size);
        Ok(())
    }

    /// Whether the protection of all these pages is such a one. What is not committed has 0.
    pub fn all_pages(&self, addr: u64, size: u64, is: impl Fn(u32) -> bool) -> bool {
        let Some((base, r)) = self.find(addr).filter(|(b, r)| addr + size <= b + r.size) else { return true };
        let first = ((addr - base) / PAGE) as usize;
        r.pages.runs(first..first + (size / PAGE) as usize).all(|(_, p)| is(p))
    }

    pub fn protect(&mut self, addr: u64, size: u64, protect: u32) -> Result<u32> {
        let protect = protect & !PAGE_TARGETS_INVALID;
        self.is_changeable(addr, size)?;
        let (r, pages) = self.span(addr, size)?;
        if r.pages.runs(pages.clone()).any(|p| p.1 == 0) {
            return Err(NOT_COMMITTED);
        }
        let writes = matches!(protect & 0xFF, PAGE_READWRITE | PAGE_EXECUTE_READWRITE);
        if matches!(protect & 0xFF, PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY) {
            r.shows = None;
        }
        let viewed = matches!(r.protect & 0xFF, PAGE_READONLY | PAGE_EXECUTE | PAGE_EXECUTE_READ);
        if writes && viewed && r.kind == MEM_MAPPED {
            return Err(INVALID_PAGE_PROTECTION);
        }
        Self::apply(r, addr - pages.start as u64 * PAGE, &pages, protect)?;
        let old = r.pages.get(pages.start);
        r.pages.fill(pages, protect);
        self.close_code(addr, size);
        Ok(old)
    }

    pub fn decommit(&mut self, addr: u64, size: u64) -> Result<(u64, u64)> {
        let size = if size == 0 {
            let (b, r) = self.find(addr).ok_or(MEMORY_NOT_ALLOCATED)?;
            b + r.size - addr
        } else {
            size
        };
        self.is_changeable(addr, size)?;
        let (r, pages) = self.span(addr, size)?;
        let less = r.charge(pages.clone());
        r.pages.fill(pages.clone(), 0);
        if let Some(w) = &mut r.written {
            w[pages].fill(false);
        }
        self.sizes.charged -= less;
        self.payer.give_back(less);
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
        if size == 0 && b != addr {
            return Err(INVALID_PARAMETER);
        }
        let size = if size == 0 { r.size } else { size };
        self.cut(addr, size)?;
        self.set_native(addr, size, false);
        unsafe { libc::munmap(addr as *mut _, size as usize) };
        Ok((addr, size))
    }

    /// Takes a part out of a region, whose rest stays. The memory is as before.
    fn cut(&mut self, addr: u64, size: u64) -> Result<Region> {
        self.is_changeable(addr, size)?;
        let (b, r) = self.find(addr).ok_or(MEMORY_NOT_ALLOCATED)?;
        if addr + size > b + r.size {
            return Err(CONFLICTING_ADDRESSES);
        }
        let r = self.regions.remove(&b).unwrap();
        let (first, end, all) = (((addr - b) / PAGE) as usize, ((addr + size - b) / PAGE) as usize, r.pages.len);
        let part = |p: Range<usize>| Region {
            size: p.len() as u64 * PAGE,
            protect: r.protect,
            kind: r.kind,
            pages: r.pages.part(p.clone()),
            file: r.file.clone(),
            holds: r.holds.clone(),
            written: r.written.as_ref().map(|w| w[p].to_vec()),
            shows: r.shows,
            from: r.from.clone(),
            placeholder: r.placeholder,
        };
        if end < all {
            self.regions.insert(addr + size, part(end..all));
        }
        if first > 0 {
            self.regions.insert(b, part(0..first));
        }
        self.sizes.remove(r.kind, size);
        let less = r.charge(first..end);
        self.sizes.charged -= less;
        self.payer.give_back(less);
        Ok(part(first..end))
    }

    /// Makes a new region a placeholder: it keeps its place until something is put there.
    pub fn hold_place(&mut self, base: u64) {
        if let Some(r) = self.regions.get_mut(&base) {
            r.placeholder = Placeholder::Empty;
        }
    }
    /// Turns a placeholder, all of it, into a reserved region of another kind.
    pub fn replace(&mut self, base: u64, size: u64, protect: u32, kind: u32) -> Result<()> {
        let protect = protect & !PAGE_TARGETS_INVALID;
        host_prot(protect)?;
        let r = self.regions.get_mut(&base).filter(|r| r.size == size && r.placeholder == Placeholder::Empty);
        let r = r.ok_or(CONFLICTING_ADDRESSES)?;
        self.sizes.remove(r.kind, size);
        self.sizes.add(kind, size);
        (r.protect, r.kind, r.placeholder) = (protect, kind, Placeholder::Filled);
        Ok(())
    }
    /// The opposite: what is in a part of a region goes, and a placeholder stays there. Also
    /// divides placeholders.
    pub fn empty(&mut self, addr: u64, size: u64) -> Result<(u64, u64)> {
        let (b, r) = self.find(addr).ok_or(MEMORY_NOT_ALLOCATED)?;
        let size = if size == 0 { b + r.size - addr } else { size };
        if r.placeholder == Placeholder::No || addr + size > b + r.size || r.kind != MEM_PRIVATE && (addr, size) != (b, r.size) {
            return Err(CONFLICTING_ADDRESSES);
        }
        if r.placeholder == Placeholder::Filled {
            self.decommit(addr, size)?;
        }
        self.cut(addr, size)?;
        self.set_native(addr, size, false);
        let pages = Pages::new((size / PAGE) as usize);
        let placeholder = Placeholder::Empty;
        self.sizes.add(MEM_PRIVATE, size);
        self.regions.insert(addr, Region { size, protect: PAGE_NOACCESS, kind: MEM_PRIVATE, pages, file: None, holds: None, written: None, shows: None, from: vec![], placeholder });
        Ok((addr, size))
    }
    /// Makes one placeholder of those that a range consists of.
    pub fn join(&mut self, addr: u64, size: u64) -> Result<(u64, u64)> {
        let parts: Vec<_> = self.regions.range(addr..addr + size).map(|(b, r)| (*b, r.size, r.placeholder)).collect();
        let end = parts.iter().try_fold(addr, |at, p| (p.0 == at && p.2 == Placeholder::Empty).then_some(at + p.1));
        if parts.len() < 2 || end != Some(addr + size) {
            return Err(CONFLICTING_ADDRESSES);
        }
        parts[1..].iter().for_each(|p| _ = self.regions.remove(&p.0));
        let r = self.regions.get_mut(&addr).unwrap();
        (r.size, r.pages) = (size, Pages::new((size / PAGE) as usize));
        Ok((addr, size))
    }

    /// Puts a mapping of a host file over a reserved region.
    pub fn map_file(&mut self, base: u64, size: u64, fd: i32, off: u64, protect: u32) -> Result<()> {
        // A view that is read-only may be made copy-on-write later, but never writable. Until
        // it is written to, a private mapping shows the file as it is.
        let private = !writes_through(protect);
        let flags = if private { libc::MAP_PRIVATE } else { libc::MAP_SHARED };
        let (r, pages) = self.span(base, size)?;
        let prot = host_prot(protect)?;
        let p = unsafe {
            libc::mmap(base as *mut _, size as usize, prot, flags | libc::MAP_FIXED, fd, off as i64)
        };
        if p == libc::MAP_FAILED {
            return Err(from_errno(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)));
        }
        r.pages.fill(pages, protect);
        if r.kind == MEM_IMAGE && private {
            r.from.push((base..base + size, fd, off.wrapping_sub(base)));
        }
        r.shows = (!matches!(protect & 0xFF, PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY)).then(|| off.wrapping_sub(base));
        Ok(())
    }

    /// Has views show another file, those that are for what `is` knows. Nobody finds a page
    /// missing meanwhile. Where pages can be written to without changing the file, what there is stays.
    pub fn follow<T: 'static>(&mut self, fd: i32, is: impl Fn(&T) -> bool) -> Result<()> {
        let views = self.regions.iter().filter(|(_, r)| r.holds.as_ref().and_then(|h| h.downcast_ref()).is_some_and(&is));
        for (base, r, shows) in views.filter_map(|(b, r)| Some((*b, r, r.shows?))) {
            let flags = libc::MAP_FIXED | if writes_through(r.protect) { libc::MAP_SHARED } else { libc::MAP_PRIVATE };
            for (pages, protect) in r.pages.runs(0..r.pages.len) {
                let (at, size) = (base + pages.start as u64 * PAGE, pages.len() * PAGE as usize);
                let off = at.wrapping_add(shows) as i64;
                if unsafe { libc::mmap(at as *mut _, size, host_prot(protect)?, flags, fd, off) } == libc::MAP_FAILED {
                    return Err(host_error());
                }
            }
        }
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
        if addr >= guest_end() {
            return Err(INVALID_PARAMETER);
        }
        let addr = addr & !(PAGE - 1);
        let Some((b, r)) = self.find(addr) else {
            let end = self.regions.range(addr..).next().map_or(guest_end(), |(b, _)| *b);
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
        let (run, p) = r.pages.runs(i..r.pages.len).next().expect("a page of the region");
        Ok(Info {
            base: addr,
            alloc_base: b,
            alloc_protect: r.protect,
            size: run.len() as u64 * PAGE,
            state: if p == 0 { MEM_RESERVE } else { MEM_COMMIT },
            protect: p,
            kind: r.kind,
        })
    }

    /// From here on writes to code of a translated program are noticed.
    pub fn notice_code(&mut self) {
        if self.open_code.is_none() {
            self.open_code = Some(BTreeSet::new());
            let all: Vec<_> = self.regions.iter().map(|(b, r)| (*b, r.size)).collect();
            all.iter().for_each(|(b, size)| self.close_code(*b, *size));
        }
    }
    /// Has the next write to code there noticed, if writes to it are.
    pub fn close_code(&mut self, addr: u64, size: u64) {
        if self.open_code.is_none() {
            return;
        }
        let pages = addr & !(PAGE - 1)..align_up(addr.saturating_add(size), PAGE);
        let Some((base, r)) = self.find(addr).filter(|(_, r)| r.written.is_none()) else { return };
        let of = ((pages.start - base) / PAGE) as usize..((pages.end.min(base + r.size) - base) / PAGE) as usize;
        let code: Vec<_> = r.pages.runs(of).filter(|p| changes_code(p.1)).map(|(p, _)| (base + p.start as u64 * PAGE, p.len() as u64 * PAGE)).collect();
        for (at, size) in code {
            // What the translator makes itself is no news to it.
            for run in runs((at / PAGE..(at + size) / PAGE).filter(|p| !self.is_native(p * PAGE)).map(|p| p as usize)) {
                let _ = host_protect(run.start as u64 * PAGE, run.len() as u64 * PAGE, PAGE_EXECUTE_READ);
            }
        }
        self.open_code.iter_mut().for_each(|o| _ = o.extract_if(pages.clone(), |_| true).count());
    }
    /// The same for a page that somebody has written to since.
    pub fn close_open_code(&mut self, addr: u64, size: u64) {
        let pages = addr & !(PAGE - 1)..addr.saturating_add(size);
        let open: Vec<u64> = self.open_code.iter().flat_map(|o| o.range(pages.clone())).copied().collect();
        open.into_iter().for_each(|p| self.close_code(p, PAGE));
    }
    /// Whether a write was refused to have it noticed. If so and `allowed`, it can be done now, as
    /// can others to that page.
    pub fn writes_code(&mut self, addr: u64, allowed: bool) -> bool {
        let page = addr & !(PAGE - 1);
        let code = self.open_code.is_some() && self.query(page).is_ok_and(|i| i.state == MEM_COMMIT && changes_code(i.protect));
        if !code || !allowed {
            return code;
        }
        self.open_code.iter_mut().for_each(|o| _ = o.insert(page));
        note!("code at {page:#x} is open");
        host_protect(page, PAGE, PAGE_EXECUTE_READWRITE).is_ok()
    }

    /// Whether a write would be refused for that.
    pub fn notices(&mut self, addr: u64) -> bool {
        let page = addr & !(PAGE - 1);
        self.open_code.as_ref().is_some_and(|o| !o.contains(&page)) && self.writes_code(addr, false)
    }

    /// Notes that a page is written to whose writes are watched, and lets that be done. False if
    /// this is not why it could not be.
    pub fn wrote(&mut self, addr: u64) -> bool {
        let Ok((r, pages)) = self.span(addr & !(PAGE - 1), PAGE) else { return false };
        let (i, base) = (pages.start, (addr & !(PAGE - 1)) - pages.start as u64 * PAGE);
        let protect = r.pages.get(i);
        let Some(w) = r.written.as_mut().filter(|_| writable(protect)) else { return false };
        w[i] = true;
        if Self::apply(r, base, &pages, protect).is_ok() {
            return true;
        }
        // The host has too many pieces. Then all count as written, which is one piece again.
        r.written.iter_mut().for_each(|w| w.fill(true));
        r.pages.runs(0..r.pages.len).filter(|p| writable(p.1)).all(|(p, protect)| Self::apply(r, base, &p, protect).is_ok())
    }
    /// Notes a write that is done without the page's protection. False if the guest could not
    /// do it either.
    pub fn mark(&mut self, addr: u64) -> bool {
        let Ok((r, pages)) = self.span(addr & !(PAGE - 1), PAGE) else { return false };
        r.written.iter_mut().for_each(|w| w[pages.start] = true);
        writable(r.pages.get(pages.start))
    }
    /// What may be executed: addresses and lengths.
    pub fn code(&self) -> Vec<(u64, u64)> {
        let runs = |(base, r): (&u64, &Region)| {
            let base = *base;
            // The bits of PAGE_EXECUTE and the others that allow it; a guarded page is not there yet.
            let code = r.pages.runs(0..r.pages.len).filter(|p| p.1 & 0xE0 != 0 && p.1 & PAGE_GUARD == 0);
            code.map(|(p, _)| (base + p.start as u64 * PAGE, p.len() as u64 * PAGE)).collect::<Vec<_>>()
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
            for (p, protect) in runs(found.iter().copied()).into_iter().flat_map(|run| r.pages.runs(run)).filter(|p| writable(p.1)) {
                Self::apply(r, base, &p, protect)?;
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
            let own = self.query(p).is_ok_and(|i| i.state == MEM_COMMIT && i.kind != MEM_MAPPED);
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
        let p = r.pages.get(pages.start);
        if p & PAGE_GUARD == 0 {
            return false;
        }
        let done = match host_protect(page, PAGE, p & !PAGE_GUARD) {
            Err(_) if refuses_changed_code() && runs_code(p & !PAGE_GUARD) && is_own(r) => {
                Self::copy_changed(r, page - pages.start as u64 * PAGE, &pages, p & !PAGE_GUARD)
            }
            done => done,
        };
        r.pages.fill(pages, p & !PAGE_GUARD);
        done.is_ok()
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

    #[test]
    fn changed_code_runs_as_a_copy_where_the_host_wants_that() {
        let file = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(libc::memfd_create(c"image".as_ptr(), 0)) };
        for i in 0..5 {
            file.write_all_at(&[i + 1; PAGE as usize], i as u64 * PAGE).unwrap();
        }
        let (mut vm, n) = (Vm::default(), 4 * PAGE);
        let b = vm.reserve(0, n, PAGE_EXECUTE_WRITECOPY, MEM_IMAGE, guest_end() - 1, 0).unwrap();
        vm.map_file(b, n, file.as_raw_fd(), PAGE, PAGE_EXECUTE_READ).unwrap();
        vm.protect(b + PAGE, 3 * PAGE, PAGE_READWRITE).unwrap();
        unsafe { write(b + 2 * PAGE + 8, 7u8) };
        assert!(vm.waited_to_write(b + PAGE) && !vm.waited_to_write(b));
        let (r, pages) = vm.span(b, n).unwrap();
        Vm::copy_changed(r, b, &pages, PAGE_EXECUTE_READ).unwrap();
        let all = || unsafe { [read::<u8>(b), read(b + PAGE), read(b + 2 * PAGE), read(b + 2 * PAGE + 8), read(b + 3 * PAGE)] };
        assert_eq!(all(), [2, 3, 4, 7, 5]);
        // The others still show the file.
        file.write_all_at(&[9; 4 * PAGE as usize], PAGE).unwrap();
        assert_eq!(all(), [9, 9, 4, 7, 9]);
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        assert!(maps.contains(&format!("{:x}-{:x} r-xp 00000000 00:00 0", b + 2 * PAGE, b + 3 * PAGE)), "{maps}");
        vm.release(b, 0).unwrap();
    }

    #[test]
    fn half_of_the_hosts_addresses() {
        // The host puts its stack up to 16 GB below the end.
        for (bits, end) in [(39, 38), (42, 41), (47, 46), (48, 46), (52, 46)] {
            for below in [1, 16 << 30] {
                assert_eq!(end_below((1 << bits) - below), 1 << end, "{bits} bits");
            }
        }
    }

    #[test]
    fn from_the_top_down() {
        let mut vm = Vm::default();
        let limit = 0x7FFE_FFFF;
        let at = vm.highest_free(0x1_2000, limit, 0).unwrap();
        assert_eq!(at, 0x7FFD_0000);
        assert_eq!(vm.reserve(at, 0x1_2000, PAGE_READWRITE, MEM_PRIVATE, u64::MAX, 0), Ok(at));
        // Right below, where it begins at a multiple of the granularity.
        assert_eq!(vm.highest_free(PAGE, limit, 0), Ok(0x7FFC_0000));
        assert_eq!(vm.highest_free(PAGE, limit, 0x100_0000), Ok(0x7F00_0000));
        assert_eq!(vm.highest_free(limit, limit, 0), Err(NO_MEMORY));
        vm.release(at, 0).unwrap();
    }

    #[test]
    fn pages_with_native_code() {
        let map = [0u64; 4];
        let mut vm = Vm { native_code: map.as_ptr() as u64, ..Vm::default() };
        let pages = |vm: &Vm| (0..256).filter(|p| vm.is_native(p * PAGE)).collect::<Vec<_>>();
        // Over two words, and a part of a page is one.
        vm.set_native(62 * PAGE + 8, 68 * PAGE, true);
        assert_eq!(pages(&vm), (62..131).collect::<Vec<_>>());
        vm.set_native(63 * PAGE, 65 * PAGE, false);
        assert_eq!(pages(&vm), [62, 128, 129, 130]);
        vm.set_native(0, 256 * PAGE, false);
        assert_eq!(pages(&vm), []);
        assert!(!vm.is_native(guest_end()));
        // Without a translator nobody asks, and nothing is written.
        vm.native_code = 0;
        vm.set_native(0, PAGE, true);
    }

    #[test]
    fn pages_as_runs() {
        // Against one number for each, with changes that touch, cover and split runs.
        let (mut p, mut plain, mut x) = (Pages::new(40), [0u32; 40], 7usize);
        for _ in 0..2000 {
            x = x.wrapping_mul(0x5DEECE66D).wrapping_add(11);
            let (a, n, v) = ((x >> 8) % 40, (x >> 16) % 12, (x >> 24) as u32 % 3);
            let all = a..(a + n).min(40);
            p.fill(all.clone(), v);
            plain[all].fill(v);
            assert!((0..40).all(|i| p.get(i) == plain[i]));
            assert_eq!(p.runs.len(), plain.chunk_by(|a, b| a == b).count());
            let (i, j) = (a.min(39), (a + n + 1).min(40));
            assert!(p.runs(i..j).flat_map(|(r, v)| r.map(move |k| (k, v))).eq((i..j).map(|k| (k, plain[k]))));
            assert!((0..j - i).all(|k| p.part(i..j).get(k) == plain[i + k]));
        }
    }

    #[test]
    fn placeholders_are_divided_filled_and_joined() {
        let mut vm = Vm::default();
        let b = vm.reserve(0, 8 * PAGE, PAGE_NOACCESS, MEM_PRIVATE, u64::MAX, 0).unwrap();
        assert_eq!(vm.empty(b, PAGE), Err(CONFLICTING_ADDRESSES));
        vm.hold_place(b);
        vm.empty(b + 2 * PAGE, 3 * PAGE).unwrap();
        // Only all of one can be filled.
        assert_eq!(vm.replace(b + 2 * PAGE, 2 * PAGE, PAGE_READWRITE, MEM_PRIVATE), Err(CONFLICTING_ADDRESSES));
        vm.replace(b + 2 * PAGE, 3 * PAGE, PAGE_READWRITE, MEM_PRIVATE).unwrap();
        vm.commit(b + 2 * PAGE, 3 * PAGE, PAGE_READWRITE).unwrap();
        unsafe { write(b + 3 * PAGE, 7u64) };
        assert_eq!(vm.join(b, 8 * PAGE), Err(CONFLICTING_ADDRESSES));
        vm.empty(b + 2 * PAGE, 3 * PAGE).unwrap();
        vm.join(b, 8 * PAGE).unwrap();
        vm.replace(b, 8 * PAGE, PAGE_READWRITE, MEM_PRIVATE).unwrap();
        vm.commit(b, 8 * PAGE, PAGE_READWRITE).unwrap();
        assert_eq!(unsafe { read::<u64>(b + 3 * PAGE) }, 0);
        vm.release(b, 0).unwrap();
    }

    #[test]
    fn what_a_process_is_charged_for() {
        let mut vm = Vm::default();
        let b = vm.reserve(0, 64 * PAGE, PAGE_READWRITE, MEM_PRIVATE, guest_end(), 0).unwrap();
        vm.commit(b, 8 * PAGE, PAGE_READWRITE).unwrap();
        vm.commit(b + 4 * PAGE, 8 * PAGE, PAGE_READONLY).unwrap();
        assert_eq!((vm.sizes.space, vm.sizes.charged), (64 * PAGE, 12 * PAGE));
        vm.decommit(b + 2 * PAGE, 4 * PAGE).unwrap();
        assert_eq!(vm.sizes.charged, 8 * PAGE);
        // A part from the middle, with two pages that are not committed.
        vm.release(b + 4 * PAGE, 6 * PAGE).unwrap();
        assert_eq!((vm.sizes.space, vm.sizes.charged), (58 * PAGE, 4 * PAGE));
        let v = vm.reserve(0, 4 * PAGE, PAGE_READONLY, MEM_MAPPED, guest_end(), 0).unwrap();
        vm.commit(v, 4 * PAGE, PAGE_READONLY).unwrap();
        assert_eq!((vm.sizes.views, vm.sizes.charged), (4 * PAGE, 4 * PAGE));
        for at in [v, b, b + 10 * PAGE] {
            vm.release(at, 0).unwrap();
        }
        assert_eq!(vm.sizes, Sizes { most_space: 64 * PAGE, most_charged: 12 * PAGE, ..Sizes::default() });
    }

    #[test]
    fn a_terabyte_costs_nothing() {
        let (mut vm, size) = (Vm::default(), guest_end() / 64);
        let b = vm.reserve(0, size, PAGE_NOACCESS, MEM_PRIVATE, u64::MAX, 0).unwrap();
        vm.commit(b + size / 2, 3 * PAGE, PAGE_READWRITE).unwrap();
        let i = vm.query(b + size / 2 + PAGE).unwrap();
        assert_eq!((i.size, i.state), (2 * PAGE, MEM_COMMIT));
        assert_eq!(vm.query(b).unwrap().size, size / 2);
        vm.release(b, size / 2).unwrap();
        assert_eq!(vm.query(b + size / 2).unwrap().size, 3 * PAGE);
        vm.release(b + size / 2, 0).unwrap();
    }

    #[test]
    fn targets_of_calls_are_no_protection() {
        let (mut vm, code) = (Vm::default(), PAGE_EXECUTE_READWRITE | PAGE_TARGETS_INVALID);
        let b = vm.alloc(0, 2 * PAGE, code).unwrap();
        let i = vm.query(b).unwrap();
        assert_eq!((i.alloc_protect, i.protect), (PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_READWRITE));
        assert_eq!(vm.protect(b, PAGE, PAGE_EXECUTE_READ | PAGE_TARGETS_INVALID).unwrap(), PAGE_EXECUTE_READWRITE);
        assert_eq!(vm.query(b).unwrap().protect, PAGE_EXECUTE_READ);
        vm.release(b, 0).unwrap();
    }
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
        assert!(to >= guest_end() && to % PAGE == at % PAGE);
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
    fn views_follow_to_another_file() {
        let file = |text: &[u8]| {
            let f = std::fs::File::from(crate::nt::section::memfd(4 * PAGE).unwrap());
            (0..4).for_each(|i| f.write_all_at(text, i * PAGE).unwrap());
            f.write_all_at(b"end", 3 * PAGE).unwrap();
            f
        };
        let (old, new, mut vm) = (file(b"old"), file(b"new"), Vm::default());
        let mut view = |protect, kept: &'static str| {
            let at = vm.reserve(0, 3 * PAGE, protect, MEM_MAPPED, u64::MAX, 0).unwrap();
            vm.map_file(at, 3 * PAGE, old.as_raw_fd(), PAGE, protect).unwrap();
            vm.hold(at, Arc::new(kept));
            at
        };
        let [a, copied, other] = [(PAGE_READONLY, "this"), (PAGE_WRITECOPY, "this"), (PAGE_READONLY, "other")].map(|(p, k)| view(p, k));
        vm.protect(a + PAGE, PAGE, PAGE_NOACCESS).unwrap();
        vm.follow(new.as_raw_fd(), |k: &&str| *k == "this").unwrap();
        let text = |at: u64| unsafe { read::<[u8; 3]>(at) };
        assert_eq!([a, a + 2 * PAGE, copied, other].map(text), [*b"new", *b"end", *b"old", *b"old"]);
        assert_eq!(vm.query(a + PAGE).unwrap().protect, PAGE_NOACCESS);
        vm.protect(a + PAGE, PAGE, PAGE_READONLY).unwrap();
        assert_eq!(text(a + PAGE), *b"new");
        [a, copied, other].iter().for_each(|v| _ = vm.release(*v, 0).unwrap());
    }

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

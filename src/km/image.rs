//! Drivers of Windows in the kernel's address space. They are loaded before the first guest
//! process is made and lie on shared memory, so that all processes see one instance.
//!
//! The Windows kernel itself is loaded too, but only as a library: every function it exports
//! is replaced, by ours or by one that reports that there is none, except for those that
//! compute something from their arguments alone.
use crate::{arch, fs, log, pe::*, status::*, vm::PAGE};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering::*},
    },
};

/// Above the guest, below the heap.
const BASE: u64 = crate::vm::GUEST_END + 0x10_0000_0000;
const SIZE: u64 = 0x1000_0000;
const STUBS: u64 = 0x20_0000;
/// Views that drivers map; see `mm`.
pub const VIEWS: std::ops::Range<u64> = BASE + SIZE..crate::vm::GUEST_END + 0x1F_0000_0000;

const KERNEL: &str = "ntoskrnl.exe";
const FILES: &[&str] = &[
    KERNEL,
    r"drivers\watchdog.sys",
    r"drivers\hidparse.sys",
    r"drivers\msrpc.sys",
    "symcryptk.dll",
    r"drivers\cng.sys",
    r"drivers\CEA.sys",
    r"drivers\pdc.sys",
    r"drivers\ahcache.sys",
    r"drivers\dxgkrnl.sys",
    "win32k.sys",
    "win32kbase.sys",
    "win32kfull.sys",
    "win32kbase_rs.sys",
    "cdd.dll",
    r"drivers\dxgmms2.sys",
    r"DriverStore\FileRepository\basicdisplay.inf\BasicDisplay.sys",
    r"DriverStore\FileRepository\basicrender.inf\BasicRender.sys",
];

/// The part of licensing that is not in the kernel's image.
const CLIPSP: &str = r"drivers\ClipSp.sys";
/// The pool tag by which the kernel's functions for licences are known.
const LICENCE: [u8; 4] = *b"SLS ";

pub struct Driver {
    /// In lower case, without the directory.
    pub name: String,
    pub base: u64,
    pub pe: Pe,
    exports: HashMap<String, u32>,
    ordinals: Vec<u32>,
    /// Code that has to do with licences, of which nothing is changed.
    licence: Vec<(u32, u32)>,
}

static DRIVERS: OnceLock<Vec<Driver>> = OnceLock::new();
/// Names of the functions that do not exist, by number of the stub.
static MISSING: OnceLock<Vec<String>> = OnceLock::new();
/// How often each of them was called.
static TOLD: [std::sync::atomic::AtomicU32; 4096] = [const { std::sync::atomic::AtomicU32::new(0) }; 4096];
/// Files that have the functions of API sets, by the set's name without its last number.
static HOSTS: OnceLock<HashMap<String, String>> = OnceLock::new();
static NEXT_STUB: AtomicU64 = AtomicU64::new(BASE);

pub fn drivers() -> &'static [Driver] {
    DRIVERS.get().map_or(&[], |d| d)
}
pub fn find(name: &str) -> Option<&'static Driver> {
    let name = name.rsplit('\\').next()?.to_lowercase();
    let name = if name == "hal.dll" { KERNEL } else { &name };
    drivers().iter().find(|d| d.name == name)
}
/// The driver an address belongs to.
pub fn at(addr: u64) -> Option<&'static Driver> {
    if !(BASE..BASE + SIZE).contains(&addr) {
        return None;
    }
    drivers().iter().find(|d| (d.base..d.base + u64::from(d.pe.image_size)).contains(&addr))
}
pub fn export(driver: &str, name: &str) -> Option<u64> {
    let d = find(driver)?;
    Some(d.base + u64::from(*d.exports.get(name)?))
}

impl Driver {
    fn memory(&self) -> &'static mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.base as *mut u8, self.pe.image_size as usize) }
    }
    pub(super) fn bytes(&self) -> &'static [u8] {
        unsafe { std::slice::from_raw_parts(self.base as *const u8, self.pe.image_size as usize) }
    }
    pub(super) fn export_rva(&self, name: &str) -> Option<u32> {
        self.exports.get(name).copied()
    }
    pub fn is_code(&self, rva: u32) -> bool {
        self.pe.sections.iter().any(|s| s.flags & 0x2000_0000 != 0 && (s.rva..s.rva + s.vsize).contains(&rva))
    }
    /// The entry of the function table for an address.
    pub fn function(&self, pc: u64) -> Option<u64> {
        arch::function(self.base, *self.pe.dirs.get(3)?, (pc - self.base) as u32)
    }
    pub fn symbol(&self, addr: u64) -> String {
        let rva = (addr - self.base) as u32;
        let best = self.exports.iter().filter(|e| *e.1 <= rva).max_by_key(|e| e.1);
        let near = best.map_or(String::new(), |(n, r)| format!(" {n}+{:#x}", rva - r));
        format!("{}+{rva:#x}{near}", self.name)
    }
}

/// Puts code where drivers can call it.
fn stub(code: &[u8]) -> u64 {
    let at = NEXT_STUB.fetch_add((code.len() as u64 + 15) & !15, Relaxed);
    assert!(at + 64 < BASE + STUBS, "no room for stubs");
    unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), at as *mut u8, code.len()) };
    arch::flush_code(at, code.len() as u64);
    at
}
/// Where to go from a driver's code for `to`, which may be too far away for a short jump.
fn near(to: u64) -> u64 {
    if (BASE..BASE + SIZE).contains(&to) { to } else { stub(&arch::jump(to)) }
}
/// What drivers are to call to get to a function of ours.
pub fn callable(f: *const ()) -> u64 {
    static STUBS: crate::lock::Mutex<BTreeMap<u64, u64>> = crate::lock::Mutex::new(BTreeMap::new());
    let f = f as u64;
    let Some(code) = arch::export_stub(f) else { return f };
    *STUBS.lock().entry(f).or_insert_with(|| stub(&code))
}

extern "C" fn missing(c: &mut arch::Context) -> u64 {
    let name = MISSING.get().and_then(|m| m.get(c.number() as usize)).map_or("?", |n| n);
    // The recorder of trace messages is left out on purpose.
    if name.starts_with("wpprecorder") {
        return 0;
    }
    let times = TOLD[c.number() as usize % TOLD.len()].fetch_add(1, Relaxed);
    if times > 2 {
        return 0;
    }
    let a = c.args();
    gap!("{name}({a:x?}) is not implemented, called from {}", crate::boot::symbol(c.pc()));
    if log::trace() {
        super::trace_from(c.clone());
    }
    0
}

/// Where a file is. Directories of driver packages have more in their names than we know.
fn locate(file: &str) -> Result<std::path::PathBuf> {
    let whole = |f: &str| fs::resolve(&format!(r"\??\C:\Windows\System32\{f}"));
    let Some((package, name)) = file.rsplit_once('\\').filter(|p| p.0.ends_with(".inf")) else { return whole(file) };
    let (parent, package) = package.rsplit_once('\\').unwrap_or_default();
    let dirs = std::fs::read_dir(whole(parent)?).map_err(|_| OBJECT_PATH_NOT_FOUND)?;
    let mut found = dirs.flatten().map(|d| d.file_name().to_string_lossy().into_owned());
    let dir = found.find(|n| n.to_lowercase().starts_with(&format!("{package}_"))).ok_or(OBJECT_NAME_NOT_FOUND)?;
    whole(&format!(r"{parent}\{dir}\{name}"))
}

fn load(file: &str, base: u64) -> Result<Driver> {
    let host = locate(file)?;
    let data = std::fs::read(host).map_err(|_| OBJECT_NAME_NOT_FOUND)?;
    let pe = Pe::parse(&data)?;
    if pe.machine != arch::MACHINE {
        return Err(INVALID_IMAGE_FORMAT);
    }
    let mut image = pe.layout(&data, base)?;
    let licence = match file {
        CLIPSP => vec![(0, pe.image_size)],
        KERNEL => licences(&pe, &image),
        _ => vec![],
    };
    share_data(&pe, &mut image, &licence);
    let d = Driver {
        name: file.rsplit('\\').next().unwrap().to_lowercase(),
        base,
        exports: pe.exports(&image)?.into_iter().collect(),
        ordinals: ordinals(&pe, &image)?,
        licence,
        pe,
    };
    d.memory().copy_from_slice(&image);
    // The cookie that guards stack frames must not have its initial value.
    if let Some(&(rva, _)) = d.pe.dirs.get(10).filter(|c| c.1 >= 0x60) {
        let cookie = r64(&image, rva as usize + 0x58)?;
        if cookie != 0 {
            let v = (crate::kernel::uptime() ^ base).wrapping_mul(0x9E37_79B9_7F4A_7C15) & 0xFFFF_FFFF_FFFF;
            unsafe { crate::vm::write(cookie, v | 1) };
        }
    }
    Ok(d)
}

/// Where the functions are that have to do with licences. One may be in several parts.
fn licences(pe: &Pe, m: &[u8]) -> Vec<(u32, u32)> {
    let all = arch::functions(m, pe.dirs.get(3).copied().unwrap_or_default());
    let tagged = |f: &&arch::Part| places(&m[f.start as usize..f.end as usize], &LICENCE).next().is_some();
    let of: HashSet<u32> = all.iter().filter(tagged).map(|f| f.function).collect();
    all.iter().filter(|f| of.contains(&f.function)).map(|f| (f.start, f.end)).collect()
}

/// KUSER_SHARED_DATA is also at an address that no process of the host can have. Code that
/// uses it has the address in its instructions; it gets the guest's. So it is with the end
/// of what belongs to user mode. Functions that have to do with licences are not to be changed;
/// `seh::fault` carries out their reads.
fn share_data(pe: &Pe, m: &mut [u8], licence: &[(u32, u32)]) {
    for s in pe.sections.iter().filter(|s| s.flags & 0x2000_0000 != 0) {
        let end = (s.rva as usize + s.vsize as usize).min(m.len());
        if let Some(code) = m.get_mut(s.rva as usize..end) {
            lower(code, |at| licence.iter().any(|l| (l.0..l.1).contains(&(s.rva + at as u32))));
        }
    }
}
/// Puts the guest's addresses into code, except where it is not to be changed.
fn lower(code: &mut [u8], fixed: impl Fn(usize) -> bool) {
    // The upper halves of both are rare, and quick to find.
    let halves = [[0x80, 0xF7, 0xFF, 0xFF], [0xFF, 0x7F, 0, 0]];
    let mut all: Vec<usize> = halves.iter().flat_map(|h| places(code, h)).filter_map(|at| at.checked_sub(4)).collect();
    all.sort_unstable();
    let mut free = 0;
    for at in all.into_iter().filter(|at| !fixed(*at)) {
        if at < free {
            continue;
        }
        let v = match code[at..at + 8] {
            [a, b @ ..0x10, 0, 0, 0x80, ..] => crate::boot::SHARED_DATA + u64::from(u16::from_le_bytes([a, b])),
            [0, 0, 0xFF, 0xFF, 0xFF, ..] => crate::vm::GUEST_END,
            [0xFF, 0xFF, 0xFE, 0xFF, 0xFF, ..] => crate::vm::GUEST_END - 1,
            _ => continue,
        };
        code[at..at + 8].copy_from_slice(&v.to_le_bytes());
        free = at + 8;
    }
    arch::lower_immediates(code, fixed);
}
/// Where these bytes are.
fn places<'a>(m: &'a [u8], what: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    let mut from = 0;
    std::iter::from_fn(move || {
        let rest = m.get(from..)?;
        let p = unsafe { libc::memmem(rest.as_ptr().cast(), rest.len(), what.as_ptr().cast(), what.len()) };
        if p.is_null() {
            return None;
        }
        let at = from + (p as usize - rest.as_ptr() as usize);
        from = at + 1;
        Some(at)
    })
}

fn ordinals(pe: &Pe, m: &[u8]) -> Result<Vec<u32>> {
    let Some(&(rva, _)) = pe.dirs.first().filter(|d| d.1 != 0) else { return Ok(vec![]) };
    let d = rva as usize;
    let (first, n, funcs) = (r32(m, d + 16)?, r32(m, d + 20)?, r32(m, d + 28)? as usize);
    let mut v = vec![0; first as usize];
    for i in 0..n as usize {
        v.push(r32(m, funcs + 4 * i)?);
    }
    Ok(v)
}

fn text(m: &[u8], rva: usize) -> Result<String> {
    let s = m.get(rva..).ok_or(INVALID_IMAGE_FORMAT)?;
    let len = s.iter().position(|c| *c == 0).ok_or(INVALID_IMAGE_FORMAT)?;
    Ok(String::from_utf8_lossy(&s[..len]).into())
}

/// The file that stands behind a virtual one.
pub fn api_host(set: &str) -> Option<String> {
    let set = set.to_lowercase();
    let set = set.trim_end_matches(".dll").rsplit_once('-')?.0;
    HOSTS.get_or_init(|| hosts().unwrap_or_default()).get(set).cloned()
}
fn hosts() -> Result<HashMap<String, String>> {
    let s = crate::boot::api_sets()?;
    let word = |at: usize| r32(&s, at).map(|v| v as usize);
    let text = |at: usize, len: usize| -> Result<String> {
        let b = s.get(at..at + len).ok_or(INVALID_IMAGE_FORMAT)?;
        let w: Vec<u16> = b.as_chunks().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        Ok(String::from_utf16_lossy(&w).to_lowercase())
    };
    let mut all = HashMap::new();
    for i in 0..word(12)? {
        // Flags, name and its length, length of what counts, values and their number.
        let e = word(16)? + 24 * i;
        let (name, values) = (text(word(e + 4)?, word(e + 12)?)?, word(e + 16)?);
        if word(e + 20)? != 0 {
            let host = text(word(values + 12)?, word(values + 16)?)?;
            if !host.is_empty() {
                all.insert(name, host);
            }
        }
    }
    Ok(all)
}

struct Linker<'a> {
    all: &'a [Driver],
    missing: Vec<String>,
    stubs: HashMap<String, u64>,
    ours: HashMap<&'static str, u64>,
}

impl Linker<'_> {
    fn none(&mut self, what: String) -> u64 {
        if let Some(at) = self.stubs.get(&what) {
            return *at;
        }
        if self.missing.len() >= TOLD.len() {
            gap!("more functions are missing than expected");
        }
        let at = stub(&arch::numbered_stub(self.missing.len() as u32, missing));
        self.missing.push(what.clone());
        self.stubs.insert(what, at);
        at
    }
    /// The address of what another image exports, by name or `#ordinal`.
    fn resolve(&mut self, module: &str, name: &str) -> u64 {
        let module = module.to_lowercase();
        if module == "cng.sys" && let Some(f) = super::rtl::CNG.iter().find(|f| f.0 == name) {
            return callable(f.1.0);
        }
        // It only hands on what it is asked, to the driver that does the work.
        if module == "ksecdd.sys" && name.starts_with("BCrypt") {
            return self.resolve("cng.sys", name);
        }
        if module == "fltmgr.sys" && let Some(f) = self.ours.get(name) {
            return *f;
        }
        let host = if module.starts_with("ext-ms-") { api_host(&module) } else { None };
        let file = if module == "hal.dll" { KERNEL } else { host.as_deref().unwrap_or(&module) };
        let Some(d) = self.all.iter().find(|d| d.name == file) else {
            // A set of functions without a host on this edition, which drivers call all the same.
            if module.starts_with("ext-ms-win-ntos-") && let Some(f) = self.ours.get(name) {
                return *f;
            }
            return self.none(format!("{module}!{name}"));
        };
        if file == KERNEL && let Some(f) = self.ours.get(name) {
            return *f;
        }
        let rva = match name.strip_prefix('#') {
            Some(n) => n.parse().ok().and_then(|n: usize| d.ordinals.get(n)),
            None => d.exports.get(name),
        };
        let Some(&rva) = rva.filter(|r| **r != 0) else { return self.none(format!("{module}!{name}")) };
        let (dir, size) = d.pe.dirs[0];
        if (dir..dir + size).contains(&rva) {
            let to = text(d.memory(), rva as usize).unwrap_or_default();
            let (m, n) = to.rsplit_once('.').unwrap_or_default();
            let known = [".sys", ".exe", ".dll"].map(|e| format!("{}{e}", m.to_lowercase()));
            let m = known.iter().find(|k| self.all.iter().any(|d| d.name == **k)).cloned();
            return match m {
                Some(m) => self.resolve(&m, n),
                None => self.none(to.clone()),
            };
        }
        d.base + u64::from(rva)
    }
    fn link(&mut self, d: &Driver) -> Result<()> {
        let m = d.memory();
        // The import directory, then the one for delayed loading.
        for (dir, step, name, table, iat) in [(1, 20, 12, 0, 16), (13, 32, 4, 16, 12)] {
            let Some(&(rva, _)) = d.pe.dirs.get(dir).filter(|d| d.1 != 0) else { continue };
            let mut p = rva as usize;
            loop {
                let (n, slots) = (r32(m, p + name)? as usize, r32(m, p + iat)? as usize);
                if n == 0 {
                    break;
                }
                let module = text(m, n)?;
                let from = match r32(m, p + table)? as usize {
                    0 => slots,
                    t => t,
                };
                for i in 0.. {
                    let v = r64(m, from + 8 * i)?;
                    if v == 0 {
                        break;
                    }
                    let name = if v >> 63 != 0 { format!("#{}", v & 0xFFFF) } else { text(m, v as usize + 2)? };
                    let to = self.resolve(&module, &name);
                    m[slots + 8 * i..slots + 8 * i + 8].copy_from_slice(&to.to_le_bytes());
                }
                p += step;
            }
        }
        Ok(())
    }
}

/// The functions of the kernel's image through which it calls by address may want the address
/// in the upper half, where our drivers are not. They become plain calls.
fn unguard(k: &Driver) {
    if !arch::GUARDED {
        return;
    }
    let m = k.memory();
    let mut n = 0;
    for s in k.pe.sections.iter().filter(|s| s.flags & 0x2000_0000 != 0) {
        let end = (s.rva as usize + s.vsize as usize).min(m.len());
        for at in (s.rva as usize..end.saturating_sub(16)).step_by(16) {
            if let Some(code) = arch::unguarded(m[at..at + 16].first_chunk().unwrap()) {
                m[at..at + code.len()].copy_from_slice(code);
                n += 1;
            }
        }
    }
    if n == 0 {
        gap!("this build guards its calls in a way not known: its functions cannot call drivers");
    }
}

/// What we have for the exports of the kernel's image.
fn ours() -> HashMap<&'static str, u64> {
    let mut ours: HashMap<&str, u64> = HashMap::new();
    for t in super::TABLES {
        ours.extend(t.iter().map(|e| (e.0, callable(e.1.0))));
    }
    for (name, f) in super::CAPTURED {
        ours.insert(name, stub(&arch::capture_stub(*f)));
    }
    ours
}

/// Replaces what the kernel's image exports.
fn replace(l: &mut Linker, k: &Driver) {
    // Functions with the same code are at the same place, where the best of ours goes.
    let mut at: HashMap<u32, Vec<&String>> = HashMap::new();
    for (name, &rva) in k.exports.iter().filter(|e| k.is_code(*e.1) && !k.licence.iter().any(|l| (l.0..l.1).contains(e.1))) {
        at.entry(rva).or_default().push(name);
    }
    let service = |name: &&String| {
        let name = if *name == "IoCreateFile" { "NtCreateFile" } else { name };
        let n = name.strip_prefix("Zw").or_else(|| name.strip_prefix("Nt"))?;
        Some(stub(&arch::call_stub(crate::nt::number(&format!("Nt{n}"))?)))
    };
    let m = k.memory();
    for (rva, names) in at {
        let to = match names.iter().find_map(|n| l.ours.get(n.as_str()).copied()) {
            Some(to) => to,
            None if names.iter().any(|n| super::is_pure(n)) => continue,
            None => names.iter().find_map(service).unwrap_or_else(|| {
                let some: Vec<&str> = names.iter().take(4).map(|n| n.as_str()).collect();
                l.none(some.join("/"))
            }),
        };
        let code = arch::redirect(k.base + u64::from(rva), near(to));
        m[rva as usize..rva as usize + code.len()].copy_from_slice(&code);
    }
}

/// Loads what there is of the drivers; without win32k there is no graphics.
pub fn init() -> Result<bool> {
    if fs::resolve(r"\??\C:\Windows\System32\win32kfull.sys").is_err()
        || fs::resolve(&format!(r"\??\C:\Windows\System32\{KERNEL}")).is_err()
    {
        return Ok(false);
    }
    unsafe {
        let flags = libc::MAP_SHARED | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE | libc::MAP_FIXED_NOREPLACE;
        let prot = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;
        if libc::mmap(BASE as *mut _, SIZE as usize, prot, flags, -1, 0) as u64 != BASE {
            return Err(host_error());
        }
    }
    let mut all = vec![];
    let mut base = BASE + STUBS;
    for f in FILES {
        match load(f, base) {
            Ok(d) => {
                base += crate::vm::align_up(d.pe.image_size.into(), 0x1_0000) + 0x1_0000;
                all.push(d);
            }
            Err(e) => gap!("driver {f} is not loaded: {e:#x}"),
        }
    }
    let mut l = Linker { all: &all, missing: vec![], stubs: HashMap::new(), ours: ours() };
    replace(&mut l, &all[0]);
    unguard(&all[0]);
    for d in &all {
        l.link(d)?;
    }
    let _ = MISSING.set(l.missing);
    for d in &all {
        for s in &d.pe.sections {
            let x = s.flags & 0x2000_0000 != 0;
            let prot = libc::PROT_READ | if x { libc::PROT_EXEC } else { libc::PROT_WRITE };
            let (at, len) = (d.base + u64::from(s.rva), crate::vm::align_up(s.vsize.into(), PAGE));
            if x {
                arch::flush_code(at, s.vsize.into());
            }
            unsafe { libc::mprotect(at as *mut _, len as usize, prot) };
        }
    }
    let _ = DRIVERS.set(all);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_in_code_become_the_guests() {
        let code = |w: &[u64]| [&[0x48, 0xB8][..], &w.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<_>>()].concat();
        let (shared, end) = (0xFFFF_F780_0000_0000u64, 0x7FFF_FFFF_0000u64);
        let others = [shared + 0x1000, 0xFFFF_F781_0000_0000, end + 1, end - 2, 0x7FFF_0000_0000];
        let mut c = code(&[&[shared + 0x320, end, end - 1, shared][..], &others].concat());
        lower(&mut c, |at| at == 26);
        let (s, e) = (crate::boot::SHARED_DATA, crate::vm::GUEST_END);
        assert!(c == code(&[&[s + 0x320, e, e - 1, shared][..], &others].concat()));
    }
}

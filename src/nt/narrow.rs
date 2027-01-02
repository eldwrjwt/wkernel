//! Processes with a 32-bit program. They have two of everything: the 64-bit ntdll with its PEB, TEBs
//! and stacks, and the same for 32 bits. Which code runs when, and how a system call of the one
//! becomes one of the other, is up to wow64.dll in the process. The kernel makes both sides, tells
//! where the other ntdll is, and keeps all that has no certain place where 32 bits reach it.
use crate::{
    arch, boot, fs,
    kernel::{self, me},
    nt::section::{self, Image},
    pe::Pe,
    status::*,
    vm::{self, *},
};
use std::sync::{Arc, OnceLock, atomic::{AtomicU64, Ordering::*}};

const NTDLL: &str = r"\??\C:\Windows\SysWOW64\ntdll.dll";
/// From the 64-bit TEB and PEB to those of 32 bits.
pub const TEB: u64 = 0x2000;
const PEB: u64 = 0x1000;
/// Of a stack, in the 32-bit TEB: its limit and where its memory begins.
pub const LIMIT: u64 = TEB + 8;
pub const BOTTOM: u64 = TEB + 0xE0C;
/// Below this are the addresses of programs that do not know of more, which is most.
const HALF: u64 = 0x7FFF_0000;
pub const END: u64 = 1 << 32;
const LARGE_ADDRESS_AWARE: u16 = 0x20;

/// What the 64-bit ntdll is told of the other, in this order; then follows where that begins, and
/// then two more.
const SHARED: [&str; 6] = [
    "LdrInitializeThunk",
    "KiUserExceptionDispatcher",
    "KiUserApcDispatcher",
    "KiUserCallbackDispatcher",
    "RtlUserThreadStart",
    "RtlpQueryProcessDebugInformationRemote",
];
const SHARED_LATER: [&str; 2] = ["LdrSystemDllInitBlock", "RtlpFreezeTimeBias"];

/// The ntdll for 32 bits, and where in it these are. Set before the first fork, if there is one.
static SYSTEM: OnceLock<(Arc<Image>, [u32; 6], [u32; 2])> = OnceLock::new();

/// Looks whether there can be such processes.
pub fn prepare() {
    let Some(machine) = arch::NARROW_MACHINE else { return };
    if !arch::narrow_runs() {
        gap!("no 32-bit programs: the processor or the host does not let programs set the base of FS");
        return;
    }
    let found = || -> Result<_> {
        let host = fs::resolve(NTDLL)?;
        let image = section::image(&host)?;
        if image.pe.machine != machine {
            return Err(INVALID_IMAGE_FORMAT);
        }
        let file = host.read().map_err(|_| OBJECT_NAME_NOT_FOUND)?;
        let all = image.pe.exports(&image.pe.layout(&file, image.pe.base)?)?;
        let find = |n: &str| all.iter().find(|e| e.0 == n).map(|e| e.1);
        let list = |names: &[&str]| names.iter().map(|n| find(n).ok_or(PROCEDURE_NOT_FOUND)).collect::<Result<Vec<_>>>();
        Ok((image.clone(), list(&SHARED)?.try_into().unwrap(), list(&SHARED_LATER)?.try_into().unwrap()))
    };
    // Small systems come without.
    if let Ok(s) = found() {
        let _ = SYSTEM.set(s);
    }
}

/// The machine of the 32-bit programs that can run.
pub fn machine() -> Option<u16> {
    SYSTEM.get().and(arch::NARROW_MACHINE)
}
fn needed(pe: &Pe) -> bool {
    machine() == Some(pe.machine)
}
/// Whether there can be a process of this program.
pub fn runs(pe: &Pe) -> bool {
    pe.runs() || needed(pe) || super::hybrid::needed(pe)
}

/// The 32-bit PEB of a process, or 0.
pub fn peb(p: &kernel::Process) -> u64 {
    if p.narrow.load(Acquire) != 0 { p.peb.load(Acquire) + PEB } else { 0 }
}
/// Whether the calling process is one of these.
pub fn here() -> bool {
    me().narrow.load(Relaxed) != 0
}

/// How long the pointers and handles are in structures that the caller of a service gives.
/// wow64.dll does not know what is in the buffers of device controls, so it leaves them alone.
pub fn pointer() -> u64 {
    if here() && !crate::km::is_caller() { 4 } else { 8 }
}
/// One of them.
pub unsafe fn word(at: u64, pointer: u64) -> u64 {
    if pointer == 4 { unsafe { read::<u32>(at) }.into() } else { unsafe { read(at) } }
}
/// A structure as it is in 64-bit programs, from that of the caller, in which all is as long there
/// or is among `pointers`, by their places. Those begin at multiples of their size.
pub fn widened(at: u64, size: usize, pointers: &[usize]) -> Vec<u8> {
    let given = unsafe { vm::bytes(at, size) };
    if pointer() == 8 { given } else { widen(&given, pointers) }
}
fn widen(given: &[u8], pointers: &[usize]) -> Vec<u8> {
    let (mut v, mut from) = (vec![], 0);
    for &p in pointers {
        let Some(word) = given.get(p..p + 4) else { break };
        v.extend(&given[from..p]);
        v.resize(v.len().next_multiple_of(8), 0);
        v.extend(word);
        v.extend([0; 4]);
        from = p + 4;
    }
    v.extend(&given[from..]);
    v.resize(v.len().next_multiple_of(8), 0);
    v
}

/// The same while it is made and has no ntdll yet.
pub fn begun() -> bool {
    arch::is_narrow()
}

/// The highest address that the program of the calling process is told of.
static HIGHEST: AtomicU64 = AtomicU64::new(u64::MAX);
pub fn highest() -> u64 {
    HIGHEST.load(Relaxed).min(vm::guest_end() - vm::GRAIN - 1)
}

/// Makes the calling process, which has nothing yet, one of these if its program is.
pub fn begin(pe: &Pe) -> Result<()> {
    if !needed(pe) {
        return Ok(());
    }
    arch::set_narrow();
    let mut vm = kernel::vm();
    vm.set_low();
    if pe.characteristics & LARGE_ADDRESS_AWARE == 0 {
        HIGHEST.store(HALF - 1, Relaxed);
        vm.reserve(HALF, END - HALF, PAGE_READONLY, MEM_PRIVATE, u64::MAX, 0)?;
    }
    Ok(())
}

/// Maps the other ntdll and tells both of each other; `native` is where the 64-bit one is.
pub fn map_system(native: (u64, &Pe)) -> Result<()> {
    let (image, first, later) = SYSTEM.get().ok_or(UNSUCCESSFUL)?;
    let (base, _) = section::map_fresh(image, NTDLL)?;
    me().narrow.store(base, Release);
    let at = |rva: &u32| base + u64::from(*rva);
    let mut block = super::Blob::default().q(base.wrapping_sub(image.pe.base)).q(native.0.wrapping_sub(native.1.base));
    block = first.iter().map(at).chain([base]).chain(later.iter().map(at)).fold(block, |b, v| b.q(v));
    // Both have a block of this form, which begins with its size.
    for to in [boot::ntdll_export(SHARED_LATER[0]).ok_or(PROCEDURE_NOT_FOUND)?, at(&later[0])] {
        kernel::vm().protect(to & !(PAGE - 1), PAGE, PAGE_READWRITE)?;
        unsafe { vm::store(to + 8, &block.0) };
    }
    Ok(())
}

/// Fills the 32-bit PEB from the other, which is complete.
pub fn fill_peb(peb: u64) -> Result<()> {
    let params = parameters(unsafe { vm::read(peb + 0x20) })?;
    let to = peb + PEB;
    unsafe {
        let long = |at: u64| vm::read::<u64>(peb + at) as u32;
        vm::write(to, vm::read::<u32>(peb));
        vm::write(to + 0x04, long(0x08));
        vm::write(to + 0x08, long(0x10));
        vm::write(to + 0x10, params as u32);
        vm::write(to + 0x38, long(0x68));
        vm::write(to + 0x64, vm::read::<u32>(peb + 0xB8));
        vm::write(to + 0x70, vm::read::<u64>(peb + 0xC0));
        for i in 0..4 {
            vm::write(to + 0x78 + 4 * i, long(0xC8 + 8 * i));
        }
        // Versions, and the subsystem.
        vm::write(to + 0xA4, vm::read::<[u32; 7]>(peb + 0x118));
        vm::write(to + 0xC0, u32::MAX >> (32 - super::sysinfo::processors().min(32)));
        vm::write(to + 0x1D4, vm::read::<u32>(peb + 0x2C0));
    }
    Ok(())
}

/// Where the fields of RTL_USER_PROCESS_PARAMETERS are for 64 and 32 bits.
const STRINGS: [(usize, usize); 9] = [
    (0x38, 0x24), (0x50, 0x30), (0x60, 0x38), (0x70, 0x40), (0xB0, 0x70), (0xC0, 0x78), (0xD0, 0x80), (0xE0, 0x88), (0x410, 0x2A4),
];
const LONGS: [(usize, usize); 6] = [(0x10, 0x10), (0x20, 0x18), (0x28, 0x1C), (0x30, 0x20), (0x48, 0x2C), (0x3F0, 0x290)];
/// These, from offsets to offsets, are the same in both.
const WORDS: [(usize, usize, usize); 4] = [(0x08, 0x08, 8), (0x18, 0x14, 4), (0x88, 0x4C, 0x24), (0x408, 0x29C, 8)];
const PARAMETERS: usize = 0x2C4;
/// The handle of the console.
pub const CONSOLE: u64 = 0x10;

/// The same process parameters for 32 bits.
fn parameters(from: u64) -> Result<u64> {
    let old = unsafe { vm::bytes(from, 0x448) };
    let (mut block, env) = narrowed(&old, |at, len| unsafe { vm::bytes(at, len) });
    let base = kernel::vm().alloc(0, (block.len() + env.len()) as u64, PAGE_READWRITE)?;
    for (_, to) in STRINGS {
        relocate(&mut block, to + 4, base);
    }
    let behind = base as u32 + block.len() as u32;
    block[0x48..0x4C].copy_from_slice(&behind.to_le_bytes());
    unsafe {
        vm::store(base, &block);
        vm::store(base + block.len() as u64, &env);
    }
    Ok(base)
}
fn relocate(b: &mut [u8], at: usize, by: u64) {
    let f: &mut [u8; 4] = b[at..].first_chunk_mut().unwrap();
    let v = u32::from_le_bytes(*f);
    if v != 0 {
        *f = (v + by as u32).to_le_bytes();
    }
}
/// The block with offsets for addresses, and the environment.
fn narrowed(old: &[u8], text: impl Fn(u64, usize) -> Vec<u8>) -> (Vec<u8>, Vec<u8>) {
    let long = |at: usize| u64::from_le_bytes(*old[at..].first_chunk().unwrap());
    let short = |at: usize| usize::from(u16::from_le_bytes(*old[at..].first_chunk().unwrap()));
    let mut b = vec![0u8; PARAMETERS];
    for (from, to) in LONGS {
        b[to..to + 4].copy_from_slice(&old[from..from + 4]);
    }
    for (from, to, n) in WORDS {
        b[to..to + n].copy_from_slice(&old[from..from + n]);
    }
    for (from, to) in STRINGS {
        let (len, room, at) = (short(from), short(from + 2), long(from + 8));
        if at == 0 {
            continue;
        }
        b.resize(b.len().next_multiple_of(4), 0);
        let place = b.len() as u32;
        b[to..to + 4].copy_from_slice(&old[from..from + 4]);
        b[to + 4..to + 8].copy_from_slice(&place.to_le_bytes());
        b.extend(text(at, len));
        b.resize(place as usize + room.max(len), 0);
    }
    b.resize(b.len().next_multiple_of(4), 0);
    let size = b.len() as u32;
    b[..4].copy_from_slice(&size.to_le_bytes());
    b[4..8].copy_from_slice(&size.to_le_bytes());
    (b, text(long(0x80), long(0x3F0) as usize))
}

/// Of the 64-bit stack, whose end has the registers of the 32-bit side.
const RESERVE: u64 = 0x4_0000;
const COMMIT: u64 = 0x8000;
const AREA: u64 = 0x580;
const AREA_SLOT: u64 = 0x1480 + 8;

/// The stacks of a new thread: that for 64 bits, from below the registers, and that for 32 bits.
pub type Stacks = ((u64, u64, u64), (u64, u64, u64));

/// Both stacks of a new thread, of which the program only knows the one with this size.
pub fn new_stacks(reserve: u64, commit: u64) -> Result<Stacks> {
    let (top, limit, base) = super::thread::new_stack(RESERVE, COMMIT)?;
    let own = super::thread::new_stack(reserve, commit)
        .inspect_err(|_| _ = kernel::vm().release(base, 0))?;
    Ok(((top - AREA, limit, base), own))
}

/// Makes the 32-bit TEB behind the other, and the registers with which the thread begins on that
/// side: in RtlUserThreadStart, for a function with an argument.
pub fn fill_teb(teb: u64, (top, limit, base): (u64, u64, u64), entry: u64, arg: u64) -> Result<()> {
    let start = me().narrow.load(Relaxed) as u32 + SYSTEM.get().ok_or(UNSUCCESSFUL)?.1[4];
    let (to, area) = (teb + TEB, unsafe { vm::read::<u64>(teb + 8) });
    unsafe {
        let long = |at: u64| vm::read::<u64>(teb + at) as u32;
        // The list of exception handlers of the one is how the processor's part finds the other.
        vm::write(teb, to);
        vm::write(teb + 0x180C, TEB as u32);
        vm::write(teb + AREA_SLOT, area);
        vm::write(to, [u32::MAX, top as u32, limit as u32]);
        vm::write(to + 0x10, long(0x20));
        vm::write(to + 0x18, to as u32);
        let ids = [long(0x40), long(0x48)];
        vm::write(to + 0x20, ids);
        vm::write(to + 0x30, long(0x60) + PEB as u32);
        vm::write(to + 0xC4, vm::read::<u32>(teb + 0x108));
        vm::write(to + 0x6B4, ids);
        vm::write(to + 0xBF8, [0u16, 522]);
        vm::write(to + 0xBFC, to as u32 + 0xC00);
        vm::write(to + 0xE0C, base as u32);
        vm::write(to + 0xF70, teb as u32);
        vm::write(to + 0xFDC, (TEB as u32).wrapping_neg());
        // What the registers are for.
        vm::write(area, [0u16, machine().ok_or(UNSUCCESSFUL)?]);
        vm::store(area + 4, &context(start, top as u32 - 0x10C, entry as u32, arg as u32));
    }
    Ok(())
}

/// Whether this is in the 32-bit stack of the calling thread.
pub fn is_stack(at: u64) -> bool {
    let t = kernel::thread().teb + TEB;
    here() && unsafe { (vm::read::<u32>(t + 8)..vm::read(t + 4)).contains(&(at as u32)) && at < END }
}

/// Takes flags for the loader over to the other side.
pub fn copy_flags(teb: u64) {
    unsafe { vm::write(teb + TEB + 0xFCA, vm::read::<u16>(teb + 0x17EE)) };
}

/// The size of the CONTEXT of i386.
pub const CONTEXT: usize = 0x2CC;
/// Its parts, by the flags for them. The flag for the x87 unit in the old form, which the other has
/// as well, comes first, as the new one tells more.
const PARTS: [(u32, std::ops::Range<usize>); 5] =
    [(1, 0xB4..0xCC), (2, 0x9C..0xB4), (4, 0x8C..0x9C), (0x10, 0x04..0x1C), (0x20, 0xCC..0x2CC)];
const X87: u32 = 8;

fn flags(c: &[u8]) -> u32 {
    u32::from_le_bytes(*c.first_chunk().unwrap())
}

/// Takes the parts that `from` has, by its flags.
fn merge(to: &mut [u8], from: &[u8]) {
    let flags = flags(from);
    if flags & X87 != 0 {
        to[0x1C..0x8C].copy_from_slice(&from[0x1C..0x8C]);
        // Control, status, which registers are in use, and these.
        to[0xCC..0xD0].copy_from_slice(&[&from[0x1C..0x1E], &from[0x20..0x22]].concat());
        let tags = u16::from_le_bytes([from[0x24], from[0x25]]);
        to[0xD0] = (0..8).filter(|i| tags >> (2 * i) & 3 != 3).fold(0, |b, i| b | 1 << i);
        for i in 0..8 {
            to[0xEC + 16 * i..][..10].copy_from_slice(&from[0x38 + 10 * i..][..10]);
        }
    }
    for (_, r) in PARTS.iter().filter(|p| flags & p.0 != 0) {
        to[r.clone()].copy_from_slice(&from[r.clone()]);
    }
    if flags & 0x20 != 0 {
        old_form(to);
    }
    // These are not for the program to choose.
    let [.., cs, ss] = arch::NARROW_SEGMENTS;
    to[0xBC..0xC0].copy_from_slice(&cs.to_le_bytes());
    to[0xC8..0xCC].copy_from_slice(&ss.to_le_bytes());
}

/// Makes the old form of the x87 unit from the new one.
fn old_form(c: &mut [u8]) {
    let (used, top) = (c[0xD0], usize::from(c[0xCF] >> 3 & 7));
    let mut tags = 0u16;
    for i in 0..8 {
        // Registers are in order from the top of the stack, tags in that of the unit.
        let (physical, r): (usize, [u8; 10]) = ((top + i) & 7, *c[0xEC + 16 * i..].first_chunk().unwrap());
        let exponent = u16::from_le_bytes([r[8], r[9]]) & 0x7FFF;
        let tag = match exponent {
            _ if used >> physical & 1 == 0 => 3,
            0 if r[..8] == [0; 8] => 1,
            1..0x7FFF if r[7] & 0x80 != 0 => 0,
            _ => 2,
        };
        tags |= tag << (2 * physical);
        c[0x38 + 10 * i..][..10].copy_from_slice(&r);
    }
    let words = [c[0xCC], c[0xCD], 0, 0, c[0xCE], c[0xCF], 0, 0, tags as u8, (tags >> 8) as u8, 0, 0];
    c[0x1C..0x28].copy_from_slice(&words);
}

/// Where the thread with a TEB has the registers of its 32-bit side while it is on the other. That
/// they have changed is a flag before them.
fn area(teb: u64) -> u64 {
    unsafe { vm::read(teb + AREA_SLOT) }
}

/// The 32-bit registers of a thread of such a process, `saved` being those of 64 bits, if it is not
/// the calling one; the parts that `c` has flags for.
pub fn registers(t: &kernel::Thread, saved: Option<&[u8]>, c: &mut [u8]) -> Result<()> {
    let mut all = vec![0u8; CONTEXT];
    if !saved.is_some_and(|s| arch::narrow_context(s, &mut all)) {
        let teb = t.teb;
        all = process(t)?.run(move || unsafe { vm::bytes(area(teb) + 4, CONTEXT) })?;
    } else {
        old_form(&mut all);
        let [data @ .., _, ss] = arch::NARROW_SEGMENTS;
        all[0xC8] = ss as u8;
        for (i, s) in data.into_iter().enumerate() {
            all[0x8C + 4 * i] = s as u8;
        }
    }
    let wanted = flags(c);
    for (_, r) in PARTS.iter().chain([&(X87, 0x1C..0x8C)]).filter(|p| wanted & p.0 != 0) {
        c[r.clone()].copy_from_slice(&all[r.clone()]);
    }
    Ok(())
}

/// Sets them. What is returned is to become the thread's registers of 64 bits, if that is where they
/// are now.
pub fn set_registers(t: &kernel::Thread, saved: Option<&[u8]>, c: Vec<u8>) -> Result<Option<Vec<u8>>> {
    let mut all = vec![0u8; CONTEXT];
    if let Some(s) = saved.filter(|s| arch::narrow_context(s, &mut all)) {
        let mut s = s.to_vec();
        merge(&mut all, &c);
        arch::set_narrow_context(&mut s, &all);
        return Ok(Some(s));
    }
    let teb = t.teb;
    process(t)?.run(move || unsafe {
        let area = area(teb);
        let mut all = vm::bytes(area + 4, CONTEXT);
        merge(&mut all, &c);
        let known = flags(&all) | flags(&c);
        all[..4].copy_from_slice(&known.to_le_bytes());
        vm::store(area + 4, &all);
        vm::write(area, vm::read::<u16>(area) | 1);
    })?;
    Ok(None)
}
fn process(t: &kernel::Thread) -> Result<Arc<kernel::Process>> {
    crate::ob::tables().processes.get(&t.pid).cloned().ok_or(PROCESS_IS_TERMINATING)
}

/// The CONTEXT of i386 and what follows it: a description of its parts, of which there is only the
/// first.
fn context(pc: u32, sp: u32, ax: u32, bx: u32) -> Vec<u8> {
    const SIZE: i32 = CONTEXT as i32;
    let mut c = vec![0u8; CONTEXT];
    let mut put = |at: usize, v: u32| c[at..at + 4].copy_from_slice(&v.to_le_bytes());
    // All but the debug registers' values count: the x87 unit as it was once and as it is now.
    put(0x00, 0x1_003F);
    put(0x1C, 0x27F);
    put(0x24, 0xFFFF);
    let [data @ .., cs, ss] = arch::NARROW_SEGMENTS;
    data.into_iter().enumerate().for_each(|(i, s)| put(0x8C + 4 * i, s));
    put(0xA4, bx);
    put(0xB0, ax);
    put(0xB8, pc);
    put(0xBC, cs);
    put(0xC0, 0x202);
    put(0xC4, sp);
    put(0xC8, ss);
    put(0xCC, 0x27F);
    put(0xCC + 24, 0x1F80);
    put(0xCC + 28, 0xFFFF);
    let parts = [-SIZE, SIZE + 0x18, -SIZE, SIZE, 0x19, 0];
    c.extend(parts.iter().flat_map(|p| p.to_le_bytes()));
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_for_both() {
        let mut old = vec![0u8; 0x448];
        let mut put = |at: usize, b: &[u8]| old[at..at + b.len()].copy_from_slice(b);
        put(0x08, &[1]);
        put(0x20, &[4]);
        put(0xA8, &[5]);
        put(0x40C, &[1]);
        // A directory with room for more, and a command line.
        put(0x38, &[&[6, 0, 8, 2, 0, 0, 0, 0][..], &0x1000u64.to_le_bytes()].concat());
        put(0x70, &[&[4, 0, 6, 0, 0, 0, 0, 0][..], &0x2000u64.to_le_bytes()].concat());
        put(0x80, &0x3000u64.to_le_bytes());
        put(0x3F0, &[10]);
        let (b, env) = narrowed(&old, |at, len| vec![(at >> 12) as u8; len]);
        let word = |at: usize| u32::from_le_bytes(*b[at..].first_chunk().unwrap());
        assert_eq!((word(0), word(4), env), (b.len() as u32, b.len() as u32, vec![3; 10]));
        assert_eq!([0x08, 0x18, 0x6C, 0x290, 0x2A0].map(word), [1, 4, 5, 10, 1]);
        assert_eq!((word(0x24), word(0x28)), (0x208_0006, 0x2C4));
        assert_eq!((word(0x40), word(0x44)), (0x6_0004, 0x2C4 + 0x208));
        assert_eq!((&b[0x2C4..0x2CC], &b[0x4CC..]), (&[1, 1, 1, 1, 1, 1, 0, 0][..], &[2, 2, 2, 2, 0, 0, 0, 0][..]));
        // Nothing is where there was nothing.
        assert_eq!(word(0x7C), 0);
    }

    #[test]
    fn structures_for_both() {
        let given: Vec<u8> = (1..=7u32).flat_map(u32::to_le_bytes).collect();
        let words = |p: &[usize]| -> Vec<u32> { widen(&given, p).as_chunks().0.iter().map(|w| u32::from_le_bytes(*w)).collect() };
        assert_eq!(words(&[]), [1, 2, 3, 4, 5, 6, 7, 0]);
        assert_eq!(words(&[12]), [1, 2, 3, 0, 4, 0, 5, 6, 7, 0]);
        assert_eq!(words(&[0, 4, 16, 28]), [1, 0, 2, 0, 3, 4, 5, 0, 6, 7]);
    }

    #[test]
    fn both_forms_of_the_x87_unit() {
        let mut c = vec![0u8; CONTEXT];
        // One value, 1.0, in the last register of the unit, and a zero in the one before.
        c[0xCC..0xD1].copy_from_slice(&[0x7F, 2, 0, 6 << 3, 0xC0]);
        c[0xEC + 16..][..10].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0x80, 0xFF, 0x3F]);
        old_form(&mut c);
        assert_eq!((c[0x1C], c[0x21], &c[0x24..0x26]), (0x7F, 6 << 3, &[0xFF, 0x1F][..]));
        assert_eq!(c[0x38 + 10..][..10], [0, 0, 0, 0, 0, 0, 0, 0x80, 0xFF, 0x3F]);
        let mut back = vec![0u8; CONTEXT];
        c[..4].copy_from_slice(&0x1_0008u32.to_le_bytes());
        merge(&mut back, &c);
        assert_eq!((back[0xCC..0xD1] == c[0xCC..0xD1], &back[0xEC..0x10C] == &c[0xEC..0x10C]), (true, true));
    }

    #[test]
    fn registers_are_where_others_look() {
        let c = context(0x7700_1000, 0xA0_FEF4, 0x40_1000, 0x1234);
        assert_eq!((c.len(), c[0xB8 + 1], c[0xBC]), (0x2E4, 0x10, arch::NARROW_SEGMENTS[4] as u8));
        assert_eq!(c[0xC4..0xC8], 0xA0_FEF4u32.to_le_bytes());
    }
}

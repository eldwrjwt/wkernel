//! Breakpoints in drivers and in the guest's own images, for finding out why one of them gives up: each time one is
//! reached, the registers and the callers go to the log.
use super::image;
use crate::{
    arch::{self, BREAKPOINT, Code, Context, Frame, PAST_BREAKPOINT},
    boot,
    lock::Mutex,
    vm::PAGE,
};
use std::{
    cell::Cell,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::*},
};

static WANTED: Mutex<Vec<String>> = Mutex::new(vec![]);
/// Addresses, and the code that is there.
static PLACES: Mutex<Vec<(u64, Code, String)>> = Mutex::new(vec![]);
/// Those in images of this process: address, code, and number in `WANTED`. Nothing on the
/// heap, which a process shares with its parent, while this is its own.
static GUEST: Mutex<[(u64, Code, usize); 16]> = Mutex::new([(0, 0, 0); 16]);
static STOP: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// The breakpoint that is stepped over.
    static OVER: Cell<u64> = const { Cell::new(0) };
    static SP: Cell<u64> = const { Cell::new(0) };
    static AGAIN: Cell<u64> = const { Cell::new(0) };
    static WALK: Cell<Option<Walk>> = const { Cell::new(None) };
}

/// Every instruction of a function and what it calls is watched, for where a result appears.
#[derive(Clone, Copy)]
struct Walk {
    sp: u64,
    /// Where the calls that are being walked through have put their return addresses.
    calls: [u64; DEPTH],
    depth: usize,
    /// The last stack pointer, and the end of the instruction was a call if it goes down to it.
    before: u64,
    result: u32,
    last: u32,
    /// Where the walk goes on after a call of ours, and the code that is there.
    back: Option<(u64, Code)>,
}
static RESULT: Mutex<Option<u32>> = Mutex::new(None);
/// How many calls deep everything is watched; what is deeper runs at full speed, for a
/// step costs a trip to the hypervisor in a virtual machine.
static DEEP: AtomicUsize = AtomicUsize::new(DEPTH);
const DEPTH: usize = 32;
/// Where walks go on, and the code that is there.
static BACK: AtomicU64 = AtomicU64::new(0);
static UNDER: AtomicU32 = AtomicU32::new(0);

/// `win32k.sys+1234=c000000d`: from there until the function returns.
pub fn want_walk(place: &str) {
    if !arch::CAN_STEP {
        say!("wkernel: this processor does not let us walk through a function");
        return;
    }
    let (place, result) = place.split_once('=').unwrap_or((place, "c000000d"));
    want(place);
    let (result, deep) = result.split_once('.').unwrap_or((result, "32"));
    DEEP.store(deep.parse().unwrap_or(DEPTH).min(DEPTH), Relaxed);
    *RESULT.lock() = u32::from_str_radix(result, 16).ok();
}

/// Code that is not ours.
fn foreign(pc: u64) -> bool {
    image::at(pc).is_some() || (PAGE..crate::vm::guest_end()).contains(&pc)
}
fn callers(f: &Frame, c: Context) {
    if image::at(f.pc()).is_some() {
        super::trace_from(c)
    } else {
        boot::callers(f.sp()).take(40).for_each(|a| say!("  from {}", boot::symbol(a)));
    }
}

/// An image was mapped into this process.
pub fn mapped(file: &str, base: u64) {
    let name = file.rsplit('\\').next().unwrap_or(file).to_lowercase();
    for (i, w) in WANTED.lock().iter().enumerate() {
        let w = w.split('@').next().unwrap_or_default();
        let Some(off) = w.strip_prefix(name.as_str()).and_then(|w| u64::from_str_radix(w.strip_prefix('+')?, 16).ok()) else { continue };
        let at = base + off;
        let all = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;
        unsafe { libc::mprotect((at & !(PAGE - 1)) as *mut _, PAGE as usize, all) };
        if let Some(p) = GUEST.lock().iter_mut().find(|p| p.0 == 0 || p.0 == at) {
            *p = (at, unsafe { (at as *const Code).read() }, i);
            put(at, BREAKPOINT);
        }
    }
}

pub fn walking() -> bool {
    WALK.get().is_some()
}

fn walk(f: &mut Frame) -> bool {
    let Some(mut w) = WALK.get() else { return false };
    if let Some((at, code)) = w.back {
        if f.pc() != at + PAST_BREAKPOINT {
            return false;
        }
        if f.sp() <= w.before {
            // The same function further down. That one is stepped over by hand.
            put(at, code);
            f.set_pc(at);
            f.set_step(true);
            AGAIN.set(at);
            return true;
        }
        BACK.store(0, Release);
        put(at, code);
        f.set_pc(at);
        w.back = None;
    }
    let now = f.ret() as u32;
    if now == w.result && w.last != now {
        say!("result {now:#x} at {}", boot::symbol(f.pc()));
        let mut c = Context::zero();
        unsafe { f.save_context(c.0.as_mut_ptr()) };
        callers(f, c);
    }
    w.last = now;
    while w.depth > 0 && f.sp() > w.calls[w.depth - 1] {
        w.depth -= 1;
    }
    let mut over = None;
    if f.sp() == w.before.wrapping_sub(8) {
        let to: u64 = unsafe { crate::vm::read(f.sp()) };
        let call = if image::at(to).is_some() { arch::follows_call(to) } else { boot::returns_to(to) };
        if call {
            note!("walk {:>2$}{}", "", boot::symbol(f.pc()), w.depth * 2);
            let name = boot::symbol(f.pc()).to_lowercase();
            let plain = ["ntdll.", "kernelbase.", "kernel32.", "ucrtbase.", "msvcrt."];
            if w.depth >= DEEP.load(Relaxed) || plain.iter().any(|p| name.contains(p)) {
                over = Some(to);
            } else if w.depth < DEPTH {
                w.calls[w.depth] = f.sp();
                w.depth += 1;
            }
        }
    }
    w.before = f.sp();
    let mut go = f.sp() <= w.sp;
    if go && (over.is_some() || !foreign(f.pc())) {
        // Ours, which is not walked through.
        let at: u64 = unsafe { crate::vm::read(f.sp()) };
        go = foreign(at);
        if go {
            let all = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;
            unsafe { libc::mprotect((at & !(PAGE - 1)) as *mut _, PAGE as usize, all) };
            let code = unsafe { (at as *const Code).read() };
            w.back = Some((at, code));
            UNDER.store(code.into(), Relaxed);
            BACK.store(at, Release);
            put(at, BREAKPOINT);
        }
    }
    if !go {
        say!("the walk ends at {} with {now:#x}", boot::symbol(f.pc()));
    }
    f.set_step(go && w.back.is_none());
    WALK.set(go.then_some(w));
    true
}

/// `win32kbase.sys+1234,ntoskrnl.exe+5678`; with `--stop` the first one that is reached
/// waits for a debugger. `win32k.sys+1234@rdi.38.8` also shows what is at [[rdi+38]+8], and `.s10` at the
/// end shows the UTF-16 text 10 further on.
pub fn want(places: &str) {
    *WANTED.lock() = places.split(',').map(String::from).collect();
}
/// Has a process whose driver has failed wait for a debugger.
pub fn set_stop() {
    STOP.store(true, Relaxed)
}
pub fn stop() {
    if STOP.swap(false, Relaxed) {
        say!("wkernel: process {} waits for a debugger", std::process::id());
        std::thread::sleep(std::time::Duration::from_secs(30));
    }
}

fn put(at: u64, code: Code) {
    unsafe { (at as *mut Code).write_volatile(code) }
    arch::flush_code(at, size_of::<Code>() as u64);
}

pub fn init() {
    for w in WANTED.lock().iter() {
        let (w, look) = w.split_once('@').unwrap_or((w, ""));
        let Some((d, off)) = w.split_once('+') else { continue };
        let (Some(d), Ok(off)) = (image::find(d), u64::from_str_radix(off, 16)) else {
            say!("wkernel: no driver has the place {w}; images may");
            continue;
        };
        let at = d.base + off;
        let all = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;
        unsafe { libc::mprotect((at & !(PAGE - 1)) as *mut _, PAGE as usize, all) };
        PLACES.lock().push((at, unsafe { (at as *const Code).read() }, look.to_string()));
        put(at, BREAKPOINT);
    }
}

fn show(registers: &str, look: &str) {
    let mut parts = look.split('.');
    let name = parts.next().unwrap_or_default();
    let value = registers.split(' ').find_map(|r| r.strip_prefix(name)?.strip_prefix('='));
    let Some(mut p) = value.and_then(|v| u64::from_str_radix(v, 16).ok()) else { return };
    for off in parts {
        if let Some(off) = off.strip_prefix('s') {
            let p = p + u64::from_str_radix(off, 16).unwrap_or(0);
            if p < 0x10000 {
                return;
            }
            let text = (0..300).map(|i| unsafe { crate::vm::read::<u16>(p + i * 2) }).take_while(|c| *c != 0);
            say!("  {look}: {}", char::decode_utf16(text).map(|c| c.unwrap_or('?')).collect::<String>());
            return;
        }
        let at = p + u64::from_str_radix(off, 16).unwrap_or(0);
        p = if at > 0x10000 { unsafe { crate::vm::read(at) } } else { 0 };
        say!("  {look}: [{at:x}+{{0..}}] = {:x?}", if p == 0 && at <= 0x10000 { [0; 4] } else { unsafe { crate::vm::read::<[u64; 4]>(at) } });
    }
}

/// Handles a trap if it is one of ours.
pub fn trap(f: &mut Frame) -> bool {
    let again = AGAIN.replace(0);
    if again != 0 {
        if BACK.load(Acquire) == again {
            put(again, BREAKPOINT);
        }
        f.set_step(false);
        return true;
    }
    if WALK.get().is_none() && f.pc() - PAST_BREAKPOINT == BACK.load(Acquire) {
        // Another thread has come to where a walk goes on. The walk may wait for it, so it does not wait long.
        let at = f.pc() - PAST_BREAKPOINT;
        let code = UNDER.load(Relaxed) as Code;
        for _ in 0..10 {
            if BACK.load(Acquire) != at {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        f.set_pc(at);
        if BACK.load(Acquire) == at {
            put(at, code);
            f.set_step(true);
            AGAIN.set(at);
        }
        return true;
    }
    if OVER.get() == 0 && walk(f) {
        return true;
    }
    let over = OVER.replace(0);
    if over != 0 {
        if let Some(result) = *RESULT.lock() {
            // Once only.
            WALK.set(Some(Walk { sp: f.sp().max(SP.get()), result, calls: [0; DEPTH], depth: 0, before: 0, last: 0, back: None }));
            return true;
        }
        put(over, BREAKPOINT);
        f.set_step(false);
        return true;
    }
    let at = f.pc() - PAST_BREAKPOINT;
    let own = GUEST.lock().iter().find(|p| p.0 == at).copied();
    let own = own.map(|(at, code, i)| (at, code, WANTED.lock()[i].split_once('@').map_or(String::new(), |w| w.1.into())));
    let Some((_, code, look)) = own.or_else(|| PLACES.lock().iter().find(|p| p.0 == at).cloned()) else { return false };
    say!("break at {}: {}", boot::symbol(at), f.dump());
    for look in look.split('@').filter(|l| !l.is_empty()) {
        show(&f.dump(), look);
    }
    let mut c = Context::zero();
    unsafe { f.save_context(c.0.as_mut_ptr()) };
    c.set_pc(at);
    f.set_pc(at);
    callers(f, c);
    put(at, code);
    stop();
    f.set_pc(at);
    if !arch::CAN_STEP {
        // It has to stay away, or the thread would not get past it.
        return true;
    }
    f.set_step(true);
    SP.set(f.sp());
    OVER.set(at);
    true
}

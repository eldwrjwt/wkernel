//! Structured exceptions of drivers: found by their handlers through the unwind tables, as in
//! the Windows kernel. Our own functions are not in those tables, so an exception does not
//! get past them.
use super::image;
use crate::{
    arch::{self, Context, Frame, Registers},
    boot,
    status::*,
};
use std::cell::Cell;

/// EXCEPTION_RECORD
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Record {
    code: u32,
    flags: u32,
    next: u64,
    at: u64,
    count: u32,
    pad: u32,
    info: [u64; 15],
}
/// Where Windows has KUSER_SHARED_DATA for itself.
const SHARED_DATA: u64 = 0xFFFF_F780_0000_0000;
const UNWINDING: u32 = 2;
const EXIT_UNWIND: u32 = 4;
const TARGET_UNWIND: u32 = 0x20;

/// DISPATCHER_CONTEXT
#[repr(C)]
pub struct Dispatcher {
    pc: u64,
    base: u64,
    function: u64,
    frame: u64,
    target: u64,
    context: *mut Context,
    handler: u64,
    data: u64,
    history: u64,
    scope: u32,
    /// Whether `pc` is where a call returns to, which may be behind the function's end.
    unwound: u32,
    registers: *const Registers,
}
impl Dispatcher {
    /// An address within what was running.
    fn inside(&self) -> u64 {
        inside(self.pc, self.unwound != 0)
    }
}
fn inside(pc: u64, unwound: bool) -> u64 {
    if unwound { pc - 4 } else { pc }
}

thread_local! {
    /// The state at the exception that is being dispatched, where its unwinding starts.
    static ORIGIN: Cell<*const Context> = const { Cell::new(std::ptr::null()) };
}

pub struct Origin(*const Context);
impl Default for Origin {
    fn default() -> Self {
        Origin(std::ptr::null())
    }
}
unsafe impl Send for Origin {}
/// Replaces what a thread remembers here.
pub fn carry(o: Origin) -> Origin {
    Origin(ORIGIN.replace(o.0))
}

/// Leaves one frame. Returns the frame's handler of the wanted kind, or `None` at the end.
fn step(c: &mut Context, kind: u32, d: &mut Dispatcher) -> Option<u64> {
    let (pc, unwound) = (c.pc(), c.is_unwound());
    let at = inside(pc, unwound);
    let driver = image::at(at)?;
    *d = Dispatcher {
        pc,
        base: driver.base,
        context: d.context,
        target: d.target,
        unwound: unwound.into(),
        ..unsafe { std::mem::zeroed() }
    };
    let Some(f) = driver.function(at) else {
        d.frame = c.sp();
        return c.pop_leaf().then_some(0);
    };
    d.function = f;
    static UNWIND: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let unwind = *UNWIND.get_or_init(|| image::export("ntoskrnl.exe", "RtlVirtualUnwind").unwrap());
    let (data, frame) = (&raw mut d.data as u64, &raw mut d.frame as u64);
    d.handler = unsafe { arch::call(unwind, [kind.into(), d.base, at, f, c as *mut _ as u64, data, frame, 0]) };
    c.set_unwound();
    Some(d.handler)
}

/// Has a frame's handler decide. Zero means to go on where the exception was.
fn ask(handler: u64, r: &mut Record, c: &mut Context, d: &mut Dispatcher, registers: &Registers) -> u32 {
    d.context = c;
    d.registers = registers;
    unsafe { arch::call(handler, [r as *mut _ as u64, d.frame, c as *mut _ as u64, d as *mut _ as u64]) as u32 }
}

fn dispatch(record: &mut Record, at: &Context) -> ! {
    let mut c = at.clone();
    let mut d: Dispatcher = unsafe { std::mem::zeroed() };
    let outer = ORIGIN.replace(at);
    loop {
        let registers = c.registers();
        let Some(h) = step(&mut c, 1, &mut d) else { break };
        if h == 0 {
            continue;
        }
        ORIGIN.set(at);
        if ask(h, record, &mut at.clone(), &mut d, &registers) == 0 {
            ORIGIN.set(outer);
            unsafe { arch::restore(at) }
        }
    }
    say!("wkernel: exception {:#010x} {:x?} in a driver at {}", record.code,
         &record.info[..record.count.min(15) as usize], boot::symbol(record.at));
    say!("    {}", at.dump());
    super::trace_from(at.clone());
    super::debug::stop();
    super::give_up(record.code)
}

/// Raises an exception where a driver called us.
pub fn raise(c: &mut Context, code: u32, info: &[u64]) -> ! {
    let mut r = Record { code, at: c.pc(), count: info.len() as u32, ..Default::default() };
    r.info[..info.len()].copy_from_slice(info);
    note!("exception {code:#010x} {info:x?} raised at {}", boot::symbol(c.pc()));
    dispatch(&mut r, c)
}

extern "C" fn faulted(c: &mut Context, record: u64) -> ! {
    let [code, count, a, b] = unsafe { *(record as *const [u64; 4]) };
    note!("exception {code:#010x} [{a:x}, {b:x}] at {}", boot::symbol(c.pc()));
    let mut r = Record { code: code as u32, at: c.pc(), count: count as u32, ..Default::default() };
    (r.info[0], r.info[1]) = (a, b);
    if image::at(c.pc()).is_none() {
        // Called, but no function: the caller's exception.
        c.pop_leaf();
    }
    dispatch(&mut r, c)
}

/// Ends the process if there is no room on the stack for an exception: the double fault.
fn check_stack(f: &Frame, addr: u64) {
    if !crate::stack::is_full(f.sp(), 0x1000) {
        return;
    }
    say!("wkernel: a driver has used up its stack at {}, address {addr:#x}", boot::symbol(f.pc()));
    say!("    {}", f.dump());
    super::callers(f.sp());
    super::debug::stop();
    super::give_up(0xC000_00FD);
}

/// Turns a fault in driver code into an exception. False if it is none of theirs.
pub fn fault(f: &mut Frame, sig: i32, code: i32, addr: u64) -> bool {
    // Our own functions follow the drivers' pointers too.
    const SEGV_MAPERR: i32 = 1;
    let absent = sig == libc::SIGSEGV && code == SEGV_MAPERR;
    if matches!(sig, libc::SIGSEGV | libc::SIGBUS) && super::mm::fault(addr, absent) {
        return true;
    }
    if sig == libc::SIGTRAP && super::debug::trap(f) {
        return true;
    }
    if sig == libc::SIGSEGV && (f.pc() == addr || image::at(f.pc()).is_some()) {
        check_stack(f, addr);
    }
    if sig == libc::SIGSEGV && f.pc() == addr {
        // A call to where there is no code.
        f.divert(faulted, &[ACCESS_VIOLATION.into(), 2, f.fault_kind(), addr]);
        return true;
    }
    if image::at(f.pc()).is_none() {
        return false;
    }
    let kind = f.fault_kind();
    // Of the page that they all know, which no process of the host can have there.
    if sig == libc::SIGSEGV && kind == 0 && addr & !0xFFF == SHARED_DATA {
        if f.load_from(boot::SHARED_DATA + (addr & 0xFFF)) {
            return true;
        }
        gap!("a driver reads KUSER_SHARED_DATA in a way not known at {}", boot::symbol(f.pc()));
    }
    if f.privileged(sig) || f.read_processor(sig) {
        return true;
    }
    let status = match sig {
        _ if sig == arch::TRAP_SIGNAL && let Some(t) = f.trap() => match t {
            arch::Trap::FailFast(n) => {
                say!("wkernel: fail fast {n} in a driver at {}", boot::symbol(f.pc()));
                say!("    {}", f.dump());
                let mut c = Context::zero();
                unsafe { f.save_context(c.0.as_mut_ptr()) };
                super::trace_from(c);
                super::debug::stop();
                super::give_up(0xC000_0409);
            }
            arch::Trap::Assert => {
                say!("wkernel: assertion of a driver at {}", boot::symbol(f.pc()));
                f.set_pc(f.pc() + arch::ASSERT_SIZE);
                return true;
            }
            arch::Trap::Raise(status) => status,
            _ => return true,
        },
        libc::SIGSEGV | libc::SIGBUS => ACCESS_VIOLATION,
        libc::SIGILL => ILLEGAL_INSTRUCTION,
        libc::SIGFPE if code == 1 => 0xC000_0094,
        libc::SIGFPE => 0xC000_0090,
        _ => 0x8000_0003,
    };
    let count = if status == ACCESS_VIOLATION { 2 } else { 0 };
    f.divert(faulted, &[status.into(), count, kind, addr]);
    true
}

/// RtlUnwindEx(frame, target, record, value, context, history)
extern "C" fn unwind_ex(here: &mut Context) -> u64 {
    let origin = ORIGIN.get();
    let c = if origin.is_null() { here.clone() } else { unsafe { (*origin).clone() } };
    unwind(here.args(), c)
}

fn unwind([frame, target, record, value]: [u64; 4], mut c: Context) -> ! {
    ORIGIN.set(std::ptr::null());
    let start = c.clone();
    let mut own = Record { code: 0xC000_0027, at: c.pc(), ..Default::default() };
    let r = if record == 0 { &mut own } else { unsafe { &mut *(record as *mut Record) } };
    r.flags |= UNWINDING | if frame == 0 { EXIT_UNWIND } else { 0 };
    let mut d: Dispatcher = unsafe { std::mem::zeroed() };
    d.target = target;
    loop {
        let before = c.clone();
        let Some(h) = step(&mut c, 2, &mut d) else {
            say!("wkernel: a driver unwinds to {frame:#x}, which is not on its stack");
            super::trace_from(start);
            super::give_up(0xC000_0028);
        };
        if h != 0 {
            if d.frame == frame {
                r.flags |= TARGET_UNWIND;
            }
            ask(h, r, &mut before.clone(), &mut d, &before.registers());
            r.flags &= !TARGET_UNWIND;
        }
        if d.frame == frame {
            let mut c = before;
            c.set_ret(value);
            c.set_pc(target);
            unsafe { arch::restore(&c) }
        }
    }
}

super::exports! { TABLE:
    // The handler of C: a table of ranges of code, each with a filter and where to go on, or
    // with a function to call when the range is left. Windows' own insists on addresses in the
    // upper half.
    __C_specific_handler(r: *mut Record, frame: u64, c: *mut Context, d: *mut Dispatcher) -> u32 {
        let (flags, d) = unsafe { ((*r).flags, &mut *d) };
        let scopes = unsafe {
            // The handler's data, or an offset that leads to it.
            let first = *(d.data as *const u32);
            let at = if first >> 31 != 0 { d.base + u64::from(first & 0x7FFF_FFFF) } else { d.data };
            std::slice::from_raw_parts((at + 4) as *const [u32; 4], *(at as *const u32) as usize)
        };
        let holds = |s: &[u32; 4], pc: u64| (d.base + u64::from(s[0])..d.base + u64::from(s[1])).contains(&pc);
        let (first, inside, registers) = (d.scope as usize, d.inside(), unsafe { &*d.registers });
        for (i, s) in scopes.iter().enumerate().skip(first).filter(|(_, s)| holds(s, inside)) {
            let (handler, target) = (d.base + u64::from(s[2]), d.base + u64::from(s[3]));
            if flags & (UNWINDING | EXIT_UNWIND) == 0 {
                if s[3] == 0 {
                    continue;
                }
                let verdict = if s[2] == 1 { 1 } else {
                    let pointers = [r as u64, c as u64];
                    unsafe { arch::funclet(handler, pointers.as_ptr() as u64, frame, registers) as i32 }
                };
                if verdict < 0 {
                    return 0;
                }
                if verdict > 0 {
                    let (code, from) = unsafe { ((*r).code, (*c).clone()) };
                    unwind([frame, target, r as u64, i64::from(code as i32) as u64], from);
                }
                continue;
            }
            // The way ends within this range, or at its handler: it is not left.
            if flags & TARGET_UNWIND != 0
                && (s[3] != 0 && target == d.target || scopes.iter().any(|t| holds(t, d.target) && t[2..] == s[2..]))
            {
                break;
            }
            if s[3] == 0 {
                d.scope = i as u32 + 1;
                unsafe { arch::funclet(handler, 1, frame, registers) };
            }
        }
        1
    }
}

extern "C" fn raise_status(c: &mut Context) -> u64 {
    let code = c.args()[0] as u32;
    raise(c, code, &[])
}
extern "C" fn raise_violation(c: &mut Context) -> u64 {
    raise(c, ACCESS_VIOLATION, &[0, 0])
}
extern "C" fn raise_misalignment(c: &mut Context) -> u64 {
    raise(c, 0x8000_0002, &[])
}
/// ProbeForRead(address, length, alignment): only the range is checked, as in Windows.
extern "C" fn probe(c: &mut Context) -> u64 {
    let [p, len, align, _] = c.args();
    if len != 0 {
        if p & (align & 0xFFFF_FFFF).wrapping_sub(1) != 0 {
            raise(c, 0x8000_0002, &[]);
        }
        if p.checked_add(len).is_none_or(|e| e > crate::vm::guest_end()) {
            raise(c, ACCESS_VIOLATION, &[0, p]);
        }
    }
    0
}
/// Writes to every page, which makes the fault come now.
extern "C" fn probe_write(c: &mut Context) -> u64 {
    probe(c);
    let [p, len, ..] = c.args();
    if len != 0 {
        let mut at = p;
        while at < p + len {
            if !super::mm::writable(at) {
                raise(c, ACCESS_VIOLATION, &[1, at]);
            }
            at = (at & !0xFFF) + 0x1000;
        }
    }
    0
}
extern "C" fn bug_check(c: &mut Context) -> u64 {
    let [code, a, b, d] = c.args();
    say!("wkernel: a driver stops the system: {code:#x} ({a:#x}, {b:#x}, {d:#x}, {:#x})", c.arg4());
    super::trace_from(c.clone());
    super::give_up(0xC000_0420)
}

pub const CAPTURED: &[(&str, arch::Captured)] = &[
    // Without the last two arguments, which are not looked at.
    ("RtlUnwind", unwind_ex),
    ("RtlUnwindEx", unwind_ex),
    ("ExRaiseStatus", raise_status),
    ("RtlRaiseStatus", raise_status),
    ("ExRaiseAccessViolation", raise_violation),
    ("ExRaiseDatatypeMisalignment", raise_misalignment),
    ("ProbeForRead", probe),
    ("ProbeForWrite", probe_write),
    ("KeBugCheck", bug_check),
    ("KeBugCheckEx", bug_check),
];

/// Frames from a context up, for diagnostics.
pub fn frames(mut c: Context) -> Vec<u64> {
    let mut d: Dispatcher = unsafe { std::mem::zeroed() };
    let mut v = vec![];
    while v.len() < 40 {
        v.push(c.pc());
        if step(&mut c, 0, &mut d).is_none() {
            break;
        }
    }
    v
}

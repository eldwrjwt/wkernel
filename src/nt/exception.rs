use super::{Cx, process};
use crate::{
    arch::{self, Frame},
    boot,
    status::*,
    kernel,
    vm,
};
use std::sync::atomic::Ordering::{Acquire, Relaxed};

const RECORD_SIZE: usize = 0x98;

thread_local! {
    /// The last exception of the thread: its status, where it was, and for what address.
    static LAST: std::cell::Cell<(u32, u64, u64)> = const { std::cell::Cell::new((0, 0, 0)) };
}

/// Why the kernel cannot access an address. `None` if it can now: it was the page that makes a
/// stack grow.
pub fn refusal(addr: u64) -> Option<Status> {
    // The fault may have come while the calling thread has the lock.
    if addr >= vm::guest_end() || !kernel::in_guest() || kernel::me().vm.is_mine() || !kernel::vm().take_guard(addr) {
        return Some(ACCESS_VIOLATION);
    }
    (!super::thread::grow_stack(addr)).then_some(GUARD_PAGE_VIOLATION)
}

/// Whether a write was refused only to learn of it; it can be done now.
pub fn watched(f: &Frame, sig: i32, addr: u64) -> bool {
    sig == libc::SIGSEGV
        && f.fault_kind() == 1
        && addr < vm::guest_end()
        && kernel::in_guest()
        && kernel::me().watches.load(Acquire)
        && !kernel::me().vm.is_mine()
        && kernel::vm().wrote(addr)
        || sig == libc::SIGSEGV && f.fault_kind() == 1 && addr < vm::guest_end() && writes_code(f.pc() >= vm::guest_end(), addr)
        || vm::COPIES.load(Relaxed) && sig == libc::SIGSEGV && f.fault_kind() == 1 && addr < vm::guest_end() && waited(addr)
}
/// Whether it was refused only as long as somebody copied what is there.
fn waited(addr: u64) -> bool {
    kernel::in_guest() && !kernel::me().vm.is_mine() && kernel::vm().waited_to_write(addr)
}
/// The same for code of a translated program, which the kernel may write to, and the translator
/// when it says so.
fn writes_code(kernel: bool, addr: u64) -> bool {
    let allowed = kernel || super::hybrid::MAY_WRITE_CODE.get();
    allowed && kernel::in_guest() && super::hybrid::translates() && !kernel::me().vm.is_mine() && kernel::vm().writes_code(addr, true)
}

/// What the processor would have done itself on Windows. What follows has to hear of writes to code.
#[cfg(target_arch = "aarch64")]
fn ordered(f: &mut Frame) -> Option<std::result::Result<(), (Status, u64)>> {
    let told = super::hybrid::MAY_WRITE_CODE.get();
    f.finish_ordered(|at| (!told && kernel::vm().notices(at)).then_some(IN_PAGE_ERROR))
}
#[cfg(not(target_arch = "aarch64"))]
fn ordered(_: &mut Frame) -> Option<std::result::Result<(), (Status, u64)>> {
    None
}

/// A host signal raised by guest code becomes an NT exception.
pub fn fault(f: &mut Frame, sig: i32, code: i32, addr: u64) {
    if sig == libc::SIGTRAP && code == libc::TRAP_TRACE && super::follow::step(f) {
        return;
    }
    if f.read_processor(sig) {
        return;
    }
    let (mut info, mut at) = (vec![], None);
    let trap = if sig == arch::TRAP_SIGNAL { f.trap() } else { None };
    let status = match sig {
        _ if let Some(t) = trap => match t {
            // Not even handlers run after this one.
            arch::Trap::FailFast(code) => {
                let p = kernel::me();
                say!("wkernel: fail fast {code} in {:x} {} at {}", p.pid, p.path, boot::symbol(f.pc()));
                say!("    {}", f.dump());
                // It is often a handler that gives up, and this is what it was called for.
                if let (status @ 1.., pc, addr) = LAST.get() {
                    say!("    last exception {status:#010x} for {addr:#x} at {}", boot::symbol(pc));
                }
                boot::callers(f.sp()).take(40).for_each(|a| say!("    from {}", boot::symbol(a)));
                process::exit(0xC000_0409);
            }
            arch::Trap::Assert => 0xC000_0420,
            arch::Trap::Print(at, len) => {
                let text = unsafe { vm::slice(at, len as usize) };
                let text = String::from_utf8_lossy(text);
                crate::log::line(format_args!("debug [{:x}] {}\n", kernel::tid(), text.trim_end()));
                f.set_ret(0);
                return;
            }
            arch::Trap::Debug => {
                f.set_ret(0);
                return;
            }
            arch::Trap::Break(pc) => {
                (info, at) = (vec![0], Some(pc));
                0x8000_0003
            }
            #[cfg(target_arch = "aarch64")]
            arch::Trap::Change(size) => match f.change_across(size) {
                Ok(()) => return,
                Err((status, addr)) => {
                    info = vec![1, addr];
                    status
                }
            },
            arch::Trap::Raise(status) => status,
        },
        libc::SIGSEGV if let Some(privileged) = f.is_privileged() => {
            if privileged {
                0xC000_0096
            } else {
                // There need not be an address, and the host tells none.
                info = vec![0, u64::MAX];
                ACCESS_VIOLATION
            }
        }
        // Atomic accesses want their alignment. Without FEAT_LSE2 so do those that a translator uses for all
        // that x64 has in order, and it finds another way where this tells it to.
        libc::SIGBUS if code == libc::BUS_ADRALN => {
            match ordered(f) {
                Some(Ok(())) => return,
                Some(Err((status, addr))) => {
                    info = vec![f.fault_kind(), addr];
                    if status == IN_PAGE_ERROR {
                        info.push(EXECUTABLE_MEMORY_WRITE as i32 as u64);
                    }
                    status
                }
                None => {
                    info = vec![f.fault_kind(), addr];
                    DATATYPE_MISALIGNMENT
                }
            }
        }
        libc::SIGSEGV | libc::SIGBUS => {
            if kernel::vm().take_guard(addr) {
                if super::thread::grow_stack(addr) {
                    return;
                }
                info = vec![f.fault_kind(), addr];
                0x8000_0001
            } else if f.fault_kind() == 1 && kernel::vm().writes_code(addr, false) {
                info = vec![1, addr, EXECUTABLE_MEMORY_WRITE as i32 as u64];
                IN_PAGE_ERROR
            } else {
                info = vec![f.fault_kind(), addr];
                ACCESS_VIOLATION
            }
        }
        libc::SIGILL => ILLEGAL_INSTRUCTION,
        libc::SIGFPE if code == 1 => 0xC000_0094,
        libc::SIGFPE => 0xC000_0090,
        _ if code == libc::TRAP_TRACE => 0x8000_0004,
        _ => {
            f.set_pc(f.pc() - arch::PAST_BREAKPOINT);
            info = vec![0];
            0x8000_0003
        }
    };
    raise_here(f, status, &info, at);
}

/// 32-bit code has made a system call of the host's. Of Windows' there are none for it.
pub fn refused_call(f: &mut Frame) {
    if !f.back_to_call() {
        say!("wkernel: a system call from 32-bit code");
        process::exit(ILLEGAL_INSTRUCTION);
    }
    raise_here(f, ACCESS_VIOLATION, &[0, u64::MAX], None);
}

/// `at` is where, if that is not where the program goes on.
fn raise_here(f: &mut Frame, status: Status, info: &[u64], at: Option<u64>) {
    if crate::log::trace() || status == ILLEGAL_INSTRUCTION && !super::hybrid::translates() {
        say!("exception {status:#010x} {info:x?} at {}", boot::symbol(f.pc()));
        say!("    {}", f.dump());
        boot::trace_callers(f.sp());
    }
    LAST.set((status, f.pc(), info.get(1).copied().unwrap_or(0)));
    let mut rec = [0u8; RECORD_SIZE];
    rec[..4].copy_from_slice(&status.to_le_bytes());
    rec[16..24].copy_from_slice(&at.unwrap_or(f.pc()).to_le_bytes());
    rec[24..28].copy_from_slice(&(info.len() as u32).to_le_bytes());
    for (i, v) in info.iter().enumerate() {
        rec[32 + 8 * i..40 + 8 * i].copy_from_slice(&v.to_le_bytes());
    }
    deliver(f, &rec, None);
}

/// Makes the thread continue in KiUserExceptionDispatcher.
fn deliver(f: &mut Frame, rec: &[u8; RECORD_SIZE], ctx: Option<u64>) {
    crate::kernel::kernel().exceptions.fetch_add(1, Relaxed);
    let sp = match ctx {
        Some(c) => {
            load(f, c);
            f.sp()
        }
        None => f.sp(),
    };
    let at = (sp - 0x80 - arch::EXCEPTION_FRAME_SIZE) & !0xF;
    super::thread::reach_stack(sp, at);
    let writable = kernel::vm().query(at).is_ok_and(|i| i.protect & 0xCC != 0);
    let entry = boot::ntdll_export("KiUserExceptionDispatcher");
    let (true, Some(entry)) = (writable, entry) else {
        say!("wkernel: exception {:02x?} cannot be delivered at {}", &rec[..4], boot::symbol(f.pc()));
        say!("    {}", f.dump());
        process::exit(u32::from_le_bytes(rec[..4].try_into().unwrap()));
    };
    let mut frame = [0u8; arch::EXCEPTION_FRAME_SIZE as usize];
    f.save_exception(&mut frame);
    frame[arch::EXCEPTION_RECORD_OFFSET as usize..][..RECORD_SIZE].copy_from_slice(rec);
    unsafe { vm::write(at, frame) };
    f.redirect(entry, at);
}

/// Has the thread raise an exception itself, at its return from a system call.
pub fn raise_later(f: &mut Frame, status: Status) {
    // TEB.ExceptionCode, where this looks for it.
    const CODE: u64 = 0x2C0;
    let Some(entry) = boot::ntdll_export("KiRaiseUserExceptionDispatcher") else { return };
    note!("the return from the system call raises {status:#x}");
    unsafe { vm::write(kernel::thread().teb + CODE, status) };
    f.redirect(entry, f.sp());
}

/// Sets the registers from a CONTEXT of the guest's; from none of it if it is not all there.
pub fn load(f: &mut Frame, at: u64) {
    unsafe {
        let c: [u8; arch::CONTEXT_SIZE] = vm::read(at);
        f.load_context(c.as_ptr());
    }
}

pub fn nt_continue(cx: &mut Cx) -> Result<Status> {
    let (ctx, arg) = (cx.a(0), cx.a(1));
    load(cx.frame, ctx);
    cx.replaced = true;
    // The second argument is a boolean, for NtContinueEx also a pointer to type and flags.
    // The upper bits of a boolean are whatever was in the register.
    let test = match arg {
        b if cx.name == "NtContinue" => b as u8 != 0,
        0 => false,
        1..=0xFF => true,
        p => (unsafe { vm::read::<u32>(p + 4) }) & 1 != 0,
    };
    if test && kernel::thread().has_apc() {
        super::thread::deliver_apc(cx.frame);
    }
    super::hybrid::given();
    #[cfg(target_arch = "aarch64")]
    arch::told();
    Ok(SUCCESS)
}

pub fn raise(cx: &mut Cx) -> Result<Status> {
    let rec: [u8; RECORD_SIZE] = cx.at(0)?;
    let (ctx, first) = (cx.a(1), cx.d(2) & 0xFF != 0);
    let code = u32::from_le_bytes(rec[..4].try_into().unwrap());
    let at = u64::from_le_bytes(rec[16..24].try_into().unwrap());
    note!("raise {code:#010x} at {} first={first}", boot::symbol(at));
    if !first {
        let p = kernel::me();
        say!("wkernel: unhandled exception {code:#010x} in {:x} {} at {}", p.pid, p.path, boot::symbol(at));
        if crate::clock::on() {
            boot::callers(cx.frame.sp()).take(70).for_each(|a| say!("    from {}", boot::symbol(a)));
        }
        process::exit(code);
    }
    deliver(cx.frame, &rec, Some(ctx));
    cx.replaced = true;
    Ok(SUCCESS)
}

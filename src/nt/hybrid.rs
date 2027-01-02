//! Processes with a program for x64 on a processor that does not run such code. A translator in the
//! process, xtajit64.dll of the system, does that; the libraries of the system are for both: their
//! files have code for the processor that keeps to the rules of x64 (ARM64EC), and a list of what is
//! different in an x64 process. The kernel applies that list, tells in a bitmap which pages have such
//! code, and gives each thread a place where the translator keeps its state.
use crate::{
    arch, boot, fs,
    kernel::{self, Process, me},
    nt::section::{self, Image},
    pe::Pe,
    status::*,
    vm::{self, *},
};
use std::{
    cell::Cell,
    collections::HashMap,
    sync::{Arc, OnceLock, atomic::Ordering::*},
};

const TRANSLATOR: &str = r"\??\C:\Windows\System32\xtajit64.dll";

/// The x64 side of ntdll's exports. Set before the first fork, if there is one.
static SYSTEM: OnceLock<HashMap<String, u32>> = OnceLock::new();

/// Looks whether there can be such processes.
pub fn prepare(ntdll: &Arc<Image>, file: &[u8]) -> Result<()> {
    if arch::TRANSLATED_MACHINE.is_none() || fs::resolve(TRANSLATOR).and_then(|t| section::image(&t)).is_err() {
        return Ok(());
    }
    if let Some(other) = ntdll.translated()? {
        let m = other.pe.layout(file, other.pe.base)?;
        let _ = SYSTEM.set(other.pe.native_exports(&m)?.into_iter().collect());
    }
    Ok(())
}

/// The machine of the translated programs that can run.
pub fn machine() -> Option<u16> {
    SYSTEM.get().and(arch::TRANSLATED_MACHINE)
}
/// Whether there can be a process of this program that way.
pub fn needed(pe: &Pe) -> bool {
    machine() == Some(pe.machine)
}
/// Whether the program of a process is translated.
pub fn is(p: &Process) -> bool {
    p.native_code.load(Acquire) != 0
}
pub fn here() -> bool {
    is(me())
}
/// Whether a translator runs the program of the calling process, be it for x64 or for x86.
pub fn translates() -> bool {
    translates_in(me())
}
pub fn translates_in(p: &Process) -> bool {
    is(p) || arch::TRANSLATED_MACHINE.is_some() && super::narrow::peb(p) != 0
}
/// The same of a process that is still to be made.
pub fn will_translate(pe: &Pe) -> bool {
    needed(pe) || arch::TRANSLATED_MACHINE.is_some() && pe.machine != arch::MACHINE
}
/// The machine that the program of a process is for.
pub fn machine_of(p: &Process) -> u16 {
    let other = match () {
        _ if super::narrow::peb(p) != 0 => arch::NARROW_MACHINE,
        _ if is(p) => arch::TRANSLATED_MACHINE,
        _ => None,
    };
    other.unwrap_or(arch::MACHINE)
}
/// Where ntdll of such a process has its code for the processor.
pub fn ntdll_export(name: &str) -> Option<u32> {
    SYSTEM.get()?.get(name).copied()
}

/// One bit for each page that an address of 47 bits can name, as the translator does not ask whether
/// there can be memory. Only those that matter are there; the rest reads as nothing.
const BITMAP: u64 = (1 << 47) / PAGE / 8;

/// Makes the calling process, which has nothing yet, one of these if its program is.
pub fn begin(pe: &Pe) -> Result<()> {
    if !needed(pe) {
        return Ok(());
    }
    let mut vm = kernel::vm();
    let map = vm.reserve(0, BITMAP, PAGE_READWRITE, MEM_PRIVATE, u64::MAX, 0)?;
    vm.commit(map, guest_end() / PAGE / 8, PAGE_READWRITE)?;
    vm.native_code = map;
    me().native_code.store(map, Release);
    Ok(())
}

thread_local! {
    /// The calling thread writes to code of the program and knows it.
    pub static MAY_WRITE_CODE: Cell<bool> = const { Cell::new(false) };
    /// Whether the calling thread goes on with registers that the guest gave it.
    static GIVEN: Cell<bool> = const { Cell::new(false) };
}

/// How writes to code are dealt with, for the calling process or one of its threads: a version and
/// flags. The translator has to forget what it made of code that changes: the processes' flag has
/// writes to code refused with an exception of its own, the thread's lets them be done.
pub fn code_writes(at: u64, len: u32, of_thread: bool) -> Result<()> {
    const VERSION: u32 = 2;
    const NOTICE: u32 = 0x100;
    const MAY_WRITE: u32 = 0x200;
    if len != 16 {
        return Err(INFO_LENGTH_MISMATCH);
    }
    let flags: u32 = unsafe { vm::read(at) };
    if flags & 0xFF != VERSION || !translates() {
        return Err(INVALID_PARAMETER);
    }
    if of_thread {
        let old = MAY_WRITE_CODE.replace(flags & MAY_WRITE != 0);
        unsafe { vm::write(at, flags & !MAY_WRITE | if old { MAY_WRITE } else { 0 }) };
    } else if flags & NOTICE != 0 {
        kernel::vm().notice_code();
    }
    Ok(())
}

/// To be called for such registers: if they lead to code that the processor does not run, the
/// translator takes over from there. Before that, in `resume`, a call for the thread can come,
/// which finds them as they are.
pub fn given() {
    GIVEN.set(here());
}
pub fn resume(f: &mut arch::Frame) {
    if !GIVEN.replace(false) {
        return;
    }
    if kernel::vm().is_native(f.pc()) {
        return;
    }
    let Some(entry) = boot::ntdll_export("KiUserEmulationDispatcher") else { return };
    let at = f.sp().wrapping_sub(0x80 + arch::CONTEXT_SIZE as u64) & !0xF;
    super::thread::reach_stack(f.sp(), at);
    let mut c = [0; arch::CONTEXT_SIZE];
    unsafe {
        f.save_context(c.as_mut_ptr());
        vm::store(at, &c);
    }
    f.redirect(entry, at);
}

/// Where the TEB has the address of what ntdll keeps for the translator, and where that has the
/// address of the number whose lowest bit asks the thread to come back.
const STATE: u64 = 0x1788;
const DOORBELL: u64 = 0x20;

/// Whether the calling thread is in the translator, or ntdll works for that, so that its registers
/// are not the program's. Then it is asked to come back where they are, which it does with an
/// NtContinue that changes nothing.
pub fn is_busy() -> bool {
    let t = kernel::thread();
    if !here() || t.teb == 0 {
        return false;
    }
    let look = || unsafe {
        let area: u64 = vm::read(t.teb + STATE);
        // In the translator, in a call of it about memory, and in something that must not be left.
        let busy = vm::read::<[u8; 3]>(area) != [0; 3];
        let doorbell: u64 = vm::read(area + DOORBELL);
        if doorbell != 0 {
            let old: u32 = vm::read(doorbell);
            vm::write(doorbell, old & !1 | u32::from(busy));
            ASKED.set(busy);
        }
        busy && doorbell != 0
    };
    crate::guard::guarded(look).unwrap_or(false)
}

thread_local! {
    /// The thread has been asked to come back.
    static ASKED: Cell<bool> = const { Cell::new(false) };
}
/// Nobody wants the calling thread to come back any more: it would do so again and again.
pub fn is_wanted_no_more() {
    if ASKED.replace(false) {
        let t = kernel::thread();
        let calm = || unsafe {
            let doorbell: u64 = vm::read(vm::read::<u64>(t.teb + STATE) + DOORBELL);
            if doorbell != 0 {
                let old: u32 = vm::read(doorbell);
                vm::write(doorbell, old & !1);
            }
        };
        let _ = crate::guard::guarded(calm);
    }
}

/// Whether the calling thread can run its program's code: at its very start the translator does
/// not know of it yet, and at its end no longer.
pub fn is_ready() -> bool {
    let t = kernel::thread();
    let look = || unsafe { vm::read::<u64>(vm::read::<u64>(t.teb + STATE) + DOORBELL) != 0 };
    !here() || t.teb != 0 && crate::guard::guarded(look).unwrap_or(false)
}

/// Tells ntdll of the bitmap, and where it can put what concerns all threads of the translator.
pub fn fill_peb(peb: u64) -> Result<()> {
    let info = kernel::vm().alloc(0, PAGE, PAGE_READWRITE)?;
    unsafe {
        vm::write(peb + 0x338, info);
        vm::write(peb + 0x368, me().native_code.load(Relaxed));
    }
    Ok(())
}

/// What the translator has of each thread is behind its TEB: where its stack is, whether it runs,
/// and such, and then the x64 registers, for which there is room with all extensions.
pub const AREA: u64 = PAGE;
const REGISTERS: u64 = 0x100;
/// What the translator finds there as the flags, and keeps for each CONTEXT it makes: control,
/// integers, floating point.
const FULL: u32 = 0x10_000B;
pub fn fill_teb(teb: u64, area: u64) {
    unsafe {
        vm::write(teb + STATE, area);
        vm::write(area + 0x18, area + REGISTERS);
        vm::write(area + REGISTERS + 0x30, FULL);
    }
}

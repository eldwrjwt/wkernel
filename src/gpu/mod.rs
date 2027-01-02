//! The host's Vulkan for guests: a library of the host's in the guest's own process, each
//! function of which is a system call of a table of its own. Structures are the same in both
//! worlds, as Vulkan has no type whose size depends on the system; only the registers of the
//! arguments differ. Memory that the host maps is used by the guest as it is.
//!
//! A library is not ours: it holds locks that we do not know, faults where the guest's pointers
//! lead it, and waits for as long as it likes. So nothing of the kernel's is held while it runs,
//! a fault in it ends the process, and a process that ends does not wait for it.
use crate::{
    arch::{self, Frame},
    kernel::{self, me, thread},
    lock::{futex_wait, futex_wake},
    nt, status::*, vm,
};
use libc::{c_char, c_void};
use std::{
    ffi::{CStr, CString},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU32, AtomicU64, Ordering::*},
    },
    time::{Duration, Instant},
};

pub mod host;
pub mod owned;
pub mod share;
mod table;
pub mod time;
use table::{CALLS_BACK, CHECK, EXTENSIONS, FUNCTIONS, TAKES_DESCRIPTOR};

/// The third of NT's four tables, which Windows does not use. Number 0 is `ask`, the others are
/// those of `FUNCTIONS`, from one.
pub const TABLE_BIT: u32 = 0x2000;

pub struct Function {
    name: &'static CStr,
    args: u8,
    /// Which arguments are floats, and which are callbacks for memory. Those are left out: the
    /// library cannot call the guest.
    floats: u16,
    null: u16,
    kind: Kind,
}
#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Plain,
    /// Waits for as long as an argument says.
    Wait(u8),
    /// Waits for as long as it takes.
    Idle,
    /// Needs more stack than the kernel has.
    Compile,
    Query,
    Instance,
    Device,
    Allocate,
    /// Gives memory away, as a number of `share`'s.
    Export,
    /// Takes a descriptor by itself, which a guest does not have.
    Refused,
    /// Fills an array of extensions, whose count is an argument.
    Extensions(u8),
}

const VK_NOT_READY: i32 = 1;
const VK_TIMEOUT: i32 = 2;
const VK_INCOMPLETE: i32 = 5;
const VK_ERROR_OUT_OF_HOST_MEMORY: i32 = -1;
const VK_ERROR_EXTENSION_NOT_PRESENT: i32 = -7;
const VK_ERROR_FEATURE_NOT_PRESENT: i32 = -8;

/// How long a thread is in the library before it looks whether it is to end.
const SLICE: Duration = Duration::from_millis(20);
/// Compilers of shaders recurse.
const LARGE_STACK: usize = 16 << 20;

static LIBRARY: OnceLock<CString> = OnceLock::new();
/// The library's functions in this process, and that which finds them: 0 if not known, 1 if
/// there is none.
static FOUND: [AtomicU64; FUNCTIONS.len()] = [const { AtomicU64::new(0) }; FUNCTIONS.len()];
static LOOKUP: AtomicU64 = AtomicU64::new(0);

/// Lets guests use the library `file` of the host's. Before there is a second process.
pub fn want(file: String) {
    let _ = LIBRARY.set(CString::new(file).unwrap_or_default());
    owned::prepare();
}

/// The user-mode drivers for Direct3D: that for 9, 10 and 11, and that for 12.
const DRIVER: &str = r"C:\Windows\System32\wkgpu.dll";
const DRIVER_12: &str = r"C:\Windows\System32\wkgpu12.dll";

fn is_there(driver: &str) -> bool {
    crate::fs::resolve(&format!(r"\??\{driver}")).is_ok_and(|f| f.exists())
}
/// The drivers' names, as dxgkrnl wants them: for Direct3D 9, 10, 11, and 12 if there is one.
pub fn drivers() -> Vec<String> {
    names(is_there(DRIVER_12))
}
fn names(has_12: bool) -> Vec<String> {
    [DRIVER; 3].into_iter().chain(has_12.then_some(DRIVER_12)).map(String::from).collect()
}

/// Asks what GPU the library has, if guests have a driver for it. Without one an adapter would only
/// be in the way: programs would take it and fail.
pub fn look() {
    if let Some(file) = LIBRARY.get().and_then(|f| f.to_str().ok())
        && is_there(DRIVER)
    {
        host::ask(file);
    }
}

/// Waits for the answer.
pub fn looked() {
    if let Some(file) = LIBRARY.get().and_then(|f| f.to_str().ok()) {
        host::answer(file);
    }
}

/// Fifteen whole numbers and then three floats: a function finds its own in the same registers
/// and places as if it had been called with no more than those.
type Call = unsafe extern "C" fn(u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, u64, f32, f32, f32) -> u64;

/// A call of the library's.
struct Ready {
    f: u64,
    args: [u64; 15],
    floats: [f32; 3],
}
impl Ready {
    fn new(f: u64, args: &[u64]) -> Self {
        let mut r = Ready { f, args: [0; 15], floats: [0.0; 3] };
        r.args[..args.len()].copy_from_slice(args);
        r
    }
    /// Runs it as the library's code, without the memory of the kernel's.
    fn run(&self) -> u64 {
        let (a, x) = (&self.args, &self.floats);
        owned::set_within(true);
        arch::close_kernel();
        let r = unsafe {
            let f: Call = std::mem::transmute(self.f as *const c_void);
            f(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13], a[14], x[0], x[1], x[2])
        };
        arch::open_kernel();
        owned::set_within(false);
        r
    }
    /// The same for the calling guest thread.
    fn call(&self) -> u64 {
        thread().outside.store(OUTSIDE, Release);
        let r = self.run();
        back();
        r
    }
}

/// `Thread::outside`: it runs the library, and holds nothing of the kernel's.
pub const OUTSIDE: u32 = 1;
/// Its process ends without it.
pub const LEFT: u32 = 2;

/// The calling thread has left the library.
fn back() {
    if thread().outside.swap(0, AcqRel) == LEFT {
        rest();
    }
}
fn rest() -> ! {
    loop {
        unsafe { libc::pause() };
    }
}
/// Leaves a thread where it is if it runs the library. False if it is in the kernel or the guest.
pub fn leave_behind(t: &kernel::Thread) -> bool {
    matches!(t.outside.compare_exchange(OUTSIDE, LEFT, AcqRel, Acquire), Ok(_) | Err(LEFT))
}

/// A call that another thread makes. In memory that goes with the process.
struct Job {
    call: Ready,
    result: AtomicU64,
    done: AtomicU32,
    users: AtomicU32,
}
impl Job {
    unsafe fn drop(j: *mut Job) {
        unsafe {
            if (*j).users.fetch_sub(1, AcqRel) == 1 {
                libc::free(j.cast());
            }
        }
    }
}
/// Makes a call on a thread of its own. If it is `endless`, a caller that is to end leaves it
/// behind. Otherwise the call uses memory that the caller's end would free, and only the end of
/// the process leaves both behind, as if the caller were in the library itself.
fn elsewhere(call: Ready, stack: usize, endless: bool) -> Option<u64> {
    unsafe {
        let j = libc::malloc(size_of::<Job>()).cast::<Job>();
        if j.is_null() {
            return None;
        }
        j.write(Job { call, result: AtomicU64::new(0), done: AtomicU32::new(0), users: AtomicU32::new(2) });
        let at = j as usize;
        let made = kernel::host_thread(stack, move || {
            let j = at as *mut Job;
            (*j).result.store((*j).call.run(), Relaxed);
            (*j).done.store(1, Release);
            futex_wake(&(*j).done, 1);
            Job::drop(j);
        });
        if !made {
            libc::free(j.cast());
            return None;
        }
        if !endless {
            thread().outside.store(OUTSIDE, Release);
        }
        while (*j).done.load(Acquire) == 0 && !(endless && thread().dying()) {
            futex_wait(&(*j).done, 0, endless.then_some(SLICE));
        }
        if !endless {
            back();
        }
        let r = (*j).result.load(Relaxed);
        Job::drop(j);
        Some(r)
    }
}

/// Loads the library.
fn lookup() -> Option<u64> {
    static ONE: Mutex<()> = Mutex::new(());
    if LOOKUP.load(Acquire) == 0 {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        if LOOKUP.load(Acquire) == 0 {
            LOOKUP.store(load().unwrap_or(1), Release);
        }
    }
    Some(LOOKUP.load(Acquire)).filter(|p| *p != 1)
}
fn load() -> Option<u64> {
    let file = LIBRARY.get()?.as_bytes_with_nul();
    // Where the library can read it.
    let mut name = [0u8; libc::PATH_MAX as usize];
    name.get_mut(..file.len())?.copy_from_slice(file);
    if !owned::adopt() {
        return None;
    }
    let lib = Ready::new(libc::dlopen as *const () as u64, &[name.as_ptr() as u64, (libc::RTLD_NOW | libc::RTLD_LOCAL) as u64]).run();
    if lib == 0 {
        gap!("no Vulkan: {}", unsafe { CStr::from_ptr(libc::dlerror()) }.to_string_lossy());
        return None;
    }
    let p = Ready::new(libc::dlsym as *const () as u64, &[lib, c"vkGetInstanceProcAddr".as_ptr() as u64]).run();
    (p != 0).then_some(p)
}

/// The function `name` for an instance, or for none.
fn find(instance: u64, name: &CStr) -> u64 {
    lookup().map_or(0, |f| Ready::new(f, &[instance, name.as_ptr() as u64]).call())
}

/// What the guest's library asks when a program wants to know a function.
fn ask(instance: u64, device: u64, n: u64, check: u64) -> bool {
    if check as u32 != CHECK {
        say!("wkernel: the guest's vulkan-1.dll is made from another table than this program");
        return false;
    }
    let Some((i, f)) = (n as usize).checked_sub(1).and_then(|i| Some((i, FUNCTIONS.get(i)?))) else { return false };
    if device == 0 {
        let p = find(instance, f.name);
        if p != 0 {
            FOUND[i].store(p, Release);
        }
        return p != 0;
    }
    // The library finds the functions of devices for instances too, and those take any device.
    static BY_DEVICE: AtomicU64 = AtomicU64::new(0);
    let by_device = match BY_DEVICE.load(Relaxed) {
        0 => {
            let p = find(any_instance(), c"vkGetDeviceProcAddr");
            BY_DEVICE.store(p, Relaxed);
            p
        }
        p => p,
    };
    by_device != 0 && FOUND[i].load(Acquire) != 0 && Ready::new(by_device, &[device, f.name.as_ptr() as u64]).call() != 0
}

/// The instance that was made last.
static INSTANCE: AtomicU64 = AtomicU64::new(0);
fn any_instance() -> u64 {
    INSTANCE.load(Acquire)
}
/// An instance was made: what it can do is known before it is used for anything.
fn made(instance: u64) {
    INSTANCE.store(instance, Release);
    for (to, f) in FOUND.iter().zip(&FUNCTIONS).filter(|f| f.0.load(Relaxed) == 0) {
        to.store(find(instance, f.name), Release);
    }
}

pub fn name(n: u32) -> Option<&'static str> {
    FUNCTIONS.get(((n & !TABLE_BIT) as usize).checked_sub(1)?)?.name.to_str().ok()
}

pub fn dispatch(frame: &mut Frame, n: u32) {
    let Some(i) = ((n & !TABLE_BIT) as usize).checked_sub(1) else {
        let r = ask(frame.arg(0), frame.arg(1), frame.arg(2), frame.arg(3));
        return frame.set_ret(r.into());
    };
    let Some(f) = FUNCTIONS.get(i) else { return frame.set_ret(NOT_IMPLEMENTED.into()) };
    let p = match FOUND[i].load(Acquire) {
        0 => find(0, f.name),
        p => p,
    };
    if p == 0 {
        return frame.set_ret(VK_ERROR_EXTENSION_NOT_PRESENT as u64);
    }
    let mut c = Ready::new(p, &[]);
    let (mut whole, mut floats) = (0, 0);
    for k in 0..f.args as usize {
        let v = if f.null >> k & 1 != 0 { 0 } else { frame.arg(k) };
        if f.floats >> k & 1 != 0 {
            c.floats[floats] = f32::from_bits(v as u32);
            floats += 1;
        } else {
            c.args[whole] = v;
            whole += 1;
        }
    }
    let r = match f.kind {
        Kind::Plain => c.call(),
        Kind::Wait(at) => wait(frame, c, at.into()),
        Kind::Idle => elsewhere(c, 1 << 20, true).unwrap_or(VK_ERROR_OUT_OF_HOST_MEMORY as u64),
        Kind::Compile => elsewhere(c, LARGE_STACK, false).unwrap_or(VK_ERROR_OUT_OF_HOST_MEMORY as u64),
        Kind::Query => query(frame, c),
        Kind::Instance | Kind::Device => match refused(c.args[if f.kind == Kind::Instance { 0 } else { 1 }]) {
            Some(e) => e as u64,
            None => {
                let r = c.call();
                if f.kind == Kind::Instance && r as i32 == 0 {
                    made(unsafe { vm::read(c.args[2]) });
                }
                r
            }
        },
        Kind::Allocate if chain(unsafe { vm::read(c.args[1] + 8) }, TAKES_DESCRIPTOR) => share::import(c) as u64,
        Kind::Export => share::export(c) as u64,
        Kind::Refused => VK_ERROR_FEATURE_NOT_PRESENT as u64,
        Kind::Allocate => c.call(),
        Kind::Extensions(at) => extensions(c, at.into()) as u64,
    };
    frame.set_ret(r);
}

/// Waits in pieces, so that the thread can be ended or suspended.
fn wait(frame: &mut Frame, mut c: Ready, at: usize) -> u64 {
    let (all, from) = (Duration::from_nanos(c.args[at]), Instant::now());
    loop {
        let left = all.saturating_sub(from.elapsed());
        c.args[at] = left.min(SLICE).as_nanos() as u64;
        let r = c.call();
        if r as i32 != VK_TIMEOUT || left <= SLICE {
            return r;
        }
        nt::thread::pause(frame);
    }
}

/// vkGetQueryPoolResults, which can be told to wait but not for how long.
fn query(frame: &mut Frame, mut c: Ready) -> u64 {
    /// VK_QUERY_RESULT_WAIT_BIT
    const WAIT: u64 = 2;
    let waits = c.args[7] & WAIT != 0;
    c.args[7] &= !WAIT;
    let mut pause = Duration::from_micros(10);
    loop {
        let r = c.call();
        if !waits || r as i32 != VK_NOT_READY {
            return r;
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(1));
        nt::thread::pause(frame);
    }
}

/// Whether a chain of structures has one of `kinds`.
fn chain(mut at: u64, kinds: &[u32]) -> bool {
    // VkBaseInStructure. A chain that is a circle has no end.
    for _ in 0..1000 {
        if at == 0 {
            return false;
        }
        let (kind, next) = unsafe { (vm::read::<u32>(at), vm::read::<u64>(at + 8)) };
        if kinds.contains(&kind) {
            return true;
        }
        at = next;
    }
    true
}

/// What is wrong with a VkInstanceCreateInfo or VkDeviceCreateInfo, which have the same form.
fn refused(info: u64) -> Option<i32> {
    unsafe {
        if chain(vm::read(info + 8), CALLS_BACK) {
            return Some(VK_ERROR_FEATURE_NOT_PRESENT);
        }
        let (n, names) = (vm::read::<u32>(info + 48), vm::read::<u64>(info + 56));
        let known = (0..u64::from(n)).all(|i| {
            let mut b = [0u8; 256];
            let at = vm::read::<u64>(names + 8 * i);
            for (i, c) in b.iter_mut().enumerate() {
                *c = vm::read(at + i as u64);
                if *c == 0 {
                    break;
                }
            }
            allowed(&b)
        });
        (!known).then_some(VK_ERROR_EXTENSION_NOT_PRESENT)
    }
}
fn allowed(name: &[u8]) -> bool {
    let name = CStr::from_bytes_until_nul(name).ok().and_then(|n| n.to_str().ok());
    name.is_some_and(|n| EXTENSIONS.binary_search(&n).is_ok())
}

/// VkExtensionProperties: name and version.
const EXTENSION: usize = 260;

/// Lists those extensions that the guest can use. `at` is the argument for their number, and the
/// array is the next one.
fn extensions(mut c: Ready, at: usize) -> i32 {
    let (number, to) = (c.args[at], c.args[at + 1]);
    let mut n = 0u32;
    c.args[at] = &raw mut n as u64;
    c.args[at + 1] = 0;
    let r = c.call() as i32;
    if r != 0 {
        return r;
    }
    // Where the library can write.
    let size = n as usize * EXTENSION;
    let all = unsafe { libc::calloc(size.max(1), 1) };
    if all.is_null() {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    c.args[at + 1] = all as u64;
    let r = c.call() as i32;
    let found = unsafe { std::slice::from_raw_parts(all.cast::<u8>(), n as usize * EXTENSION) }.to_vec();
    unsafe { libc::free(all) };
    if r < 0 {
        return r;
    }
    let found: Vec<&[u8]> = found.chunks_exact(EXTENSION).filter(|e| allowed(e)).collect();
    unsafe {
        if to == 0 {
            vm::write(number, found.len() as u32);
            return 0;
        }
        let n = found.len().min(vm::read::<u32>(number) as usize);
        vm::store(to, &found[..n].concat());
        vm::write(number, n as u32);
        if n < found.len() { VK_INCOMPLETE } else { 0 }
    }
}

/// A fault while the library runs, which is not ours to put right: it may hold locks, so the
/// process cannot go on.
pub fn faulted(f: &Frame, sig: i32, at: u64) -> ! {
    owned::set_within(false);
    let mut whence: libc::Dl_info = unsafe { std::mem::zeroed() };
    let known = unsafe { libc::dladdr(f.pc() as *const c_void, &mut whence) } != 0;
    let text = |p: *const c_char| if known && !p.is_null() { unsafe { CStr::from_ptr(p) }.to_string_lossy() } else { "?".into() };
    say!(
        "wkernel: signal {sig} in the host's Vulkan, address {at:#x}: {} in {} + {:#x}; process {:x} ends",
        text(whence.dli_sname), text(whence.dli_fname), f.pc().wrapping_sub(whence.dli_fbase as u64), me().pid
    );
    let code = if matches!(sig, libc::SIGSEGV | libc::SIGBUS) { ACCESS_VIOLATION } else { ILLEGAL_INSTRUCTION };
    if kernel::any_thread().is_some() {
        back();
        nt::process::exit(code)
    }
    nt::process::end_soon(me(), code);
    rest()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_and_numbers_arrive() {
        extern "C" fn f(a: u64, x: f32, b: u32, y: f32, c: u64, d: u64, e: u64, g: u64, h: u64, z: f32) -> u64 {
            assert_eq!((x, y, z), (1.5, -2.0, 3.25));
            [a, b.into(), c, d, e, g, h].iter().fold(0, |s, v| s * 10 + v)
        }
        let mut c = Ready::new(f as *const () as u64, &[1, 2, 3, 4, 5, 6, 7]);
        c.floats = [1.5, -2.0, 3.25];
        assert_eq!(c.run(), 1234567);
    }

    #[test]
    fn the_table_is_in_order() {
        assert!(EXTENSIONS.is_sorted());
        assert!(FUNCTIONS.iter().all(|f| f.args <= 15 && f.floats.count_ones() <= 3));
        assert!(FUNCTIONS.is_sorted_by_key(|f| f.name));
        assert!(!allowed(b"VK_KHR_external_semaphore_fd\0") && allowed(b"VK_KHR_external_memory_fd\0") && allowed(b"VK_KHR_maintenance5\0"));
    }

    #[test]
    fn the_driver_for_12_is_named_only_if_it_is_there() {
        assert_eq!(names(false), [DRIVER; 3]);
        assert_eq!(names(true), [DRIVER, DRIVER, DRIVER, DRIVER_12]);
    }

    #[test]
    fn chains_are_looked_through() {
        let last = [7u64, 0];
        let first = [5u64, last.as_ptr() as u64];
        let at = first.as_ptr() as u64;
        assert!(chain(at, &[7]) && chain(at, &[5]) && !chain(at, &[6]) && !chain(0, &[7]));
        let mut circle = [5u64, 0];
        circle[1] = circle.as_ptr() as u64;
        assert!(chain(circle.as_ptr() as u64, &[6]));
    }
}

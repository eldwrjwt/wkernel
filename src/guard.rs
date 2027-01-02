//! What becomes of a system call that fails in the middle: memory of the guest's that is not
//! there, or a fault of ours that the compiler's checks have found.
//!
//! Memory is accessed by the functions in `vm`, which end in code in `arch` that the signal
//! handler knows. If it faults there, the thread goes on in `refused`, as if the access were a
//! function that has panicked. Everything up to the next boundary is unwound, so that locks are
//! let go and what was held is dropped. A boundary is either a call of `guarded`, which returns
//! the status; or a driver that has called us, which gets the exception that Windows raises. That
//! costs nothing as long as nothing faults.
use crate::{arch, km::image, status::*};
use std::{
    any::Any,
    cell::RefCell,
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
};

/// What the unwinding carries to `guarded`.
struct Refused(Status);

thread_local! {
    /// Within `watched`, where an access has failed last.
    static FAILED: RefCell<Option<String>> = const { RefCell::new(None) };
}
/// `guarded`, for what must not fail whatever the guest does: if it does, the second is where.
pub fn watched<R>(f: impl FnOnce() -> R) -> std::result::Result<R, (Status, String)> {
    FAILED.set(Some(String::new()));
    let r = guarded(f);
    let at = FAILED.take().unwrap_or_default();
    r.map_err(|s| (s, at))
}

/// Does `f`; if it accesses what is not there, the status for that.
#[inline]
pub fn guarded<R>(f: impl FnOnce() -> R) -> Result<R> {
    let (mut f, mut r) = (Some(f), None);
    boundary(&mut || r = f.take().map(|f| f()))?;
    Ok(r.expect("it ran to its end"))
}

/// `guarded` for what has no result. Found by its address among the callers, so there is only
/// one of it.
#[inline(never)]
pub fn boundary(f: &mut dyn FnMut()) -> Result<()> {
    catch_unwind(AssertUnwindSafe(f)).map_err(status)
}
fn status(e: Box<dyn Any + Send>) -> Status {
    e.downcast_ref::<Refused>().map_or(INTERNAL_ERROR, |r| r.0)
}

type Trace = extern "C-unwind" fn(*mut c_void, *mut c_void) -> i32;
type Stop = extern "C-unwind" fn(i32, i32, u64, *mut Exception, *mut c_void, *mut c_void) -> i32;
/// _Unwind_Exception
#[repr(C, align(16))]
struct Exception {
    class: u64,
    cleanup: Option<extern "C" fn(i32, *mut Exception)>,
    own: [u64; 2],
}
// Of the unwinder that the standard library uses.
unsafe extern "C-unwind" {
    fn _Unwind_Backtrace(f: Trace, arg: *mut c_void) -> i32;
    fn _Unwind_ForcedUnwind(e: *mut Exception, stop: Stop, arg: *mut c_void) -> i32;
    fn _Unwind_GetIP(c: *mut c_void) -> usize;
    fn _Unwind_GetCFA(c: *mut c_void) -> usize;
    fn _Unwind_GetGR(c: *mut c_void, n: i32) -> usize;
    fn _Unwind_GetRegionStart(c: *mut c_void) -> usize;
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Boundary {
    None,
    Guarded,
    Driver,
}

/// The nearest boundary above the caller.
fn nearest() -> Boundary {
    extern "C-unwind" fn look(c: *mut c_void, found: *mut c_void) -> i32 {
        let found = unsafe { &mut *found.cast::<Boundary>() };
        *found = match () {
            _ if image::at(unsafe { _Unwind_GetIP(c) } as u64).is_some() => Boundary::Driver,
            _ if unsafe { _Unwind_GetRegionStart(c) } == boundary as *const () as usize => Boundary::Guarded,
            _ => return 0,
        };
        // _URC_NORMAL_STOP
        4
    }
    let mut found = Boundary::None;
    unsafe { _Unwind_Backtrace(look, (&raw mut found).cast()) };
    found
}

/// An exception for the driver that has called us.
struct Raise {
    status: Status,
    info: [u64; 2],
}

/// Unwinds our functions up to the driver that called the first of them, and raises an exception
/// there. This is what the host does to end a thread: there is no handler to look for, which could
/// not be found beyond the driver's code.
fn raise(r: Raise) -> ! {
    extern "C-unwind" fn stop(_: i32, _: i32, _: u64, e: *mut Exception, c: *mut c_void, r: *mut c_void) -> i32 {
        let (pc, sp) = unsafe { (_Unwind_GetIP(c) as u64, _Unwind_GetCFA(c) as u64) };
        if image::at(pc).is_none() {
            return 0;
        }
        let r = unsafe {
            drop(Box::from_raw(e));
            *Box::from_raw(r.cast::<Raise>())
        };
        let count = if r.status == ACCESS_VIOLATION { 2 } else { 0 };
        let mut at = arch::caller(pc, sp, |n| unsafe { _Unwind_GetGR(c, n) as u64 });
        crate::km::raise(&mut at, r.status, &r.info[..count])
    }
    // On the heap, as what is below the frame being unwound is overwritten.
    let e = Box::into_raw(Box::new(Exception { class: u64::from_be_bytes(*b"wkernel\0"), cleanup: None, own: [0; 2] }));
    let code = unsafe { _Unwind_ForcedUnwind(e, stop, Box::into_raw(Box::new(r)).cast()) };
    say!("wkernel: cannot unwind to the driver: {code}");
    unsafe { libc::_exit(134) }
}

/// Where a thread goes on whose access has faulted.
pub extern "C-unwind" fn refused(status: u32, kind: u64, at: u64) -> ! {
    let to = nearest();
    note!("no access to {at:#x}: {status:#x} for {to:?}");
    FAILED.with_borrow_mut(|f| {
        if let Some(f) = f {
            *f = format!("no access of kind {kind} to {at:#x}\n{}", std::backtrace::Backtrace::force_capture());
        }
    });
    match to {
        Boundary::Guarded => resume_unwind(Box::new(Refused(status))),
        Boundary::Driver => raise(Raise { status, info: [kind, at] }),
        Boundary::None => {
            say!("wkernel: access to {at:#x} in the kernel, where nothing is prepared for it");
            say!("  {}", std::backtrace::Backtrace::force_capture());
            unsafe { libc::_exit(134) }
        }
    }
}

type Start = unsafe extern "C-unwind" fn(*mut Exception) -> i32;

/// The unwinder's own start: in a library of the host's,
#[cfg(not(target_os = "android"))]
fn theirs() -> Start {
    static THEIRS: std::sync::OnceLock<Start> = std::sync::OnceLock::new();
    *THEIRS.get_or_init(|| unsafe {
        let f = libc::dlsym(libc::RTLD_NEXT, c"_Unwind_RaiseException".as_ptr());
        assert!(!f.is_null());
        std::mem::transmute::<*mut c_void, Start>(f)
    })
}
/// and in the program itself on Android, where the linker gives it this name.
#[cfg(target_os = "android")]
fn theirs() -> Start {
    unsafe extern "C-unwind" {
        fn __real__Unwind_RaiseException(e: *mut Exception) -> i32;
    }
    __real__Unwind_RaiseException
}

/// Where the standard library starts to unwind for a panic, here instead of in the unwinder's
/// library. With a driver among the callers no boundary would be found, and the process would be
/// ended. So the panic is caught right away, which leaves the library as if there had been none,
/// and the driver gets an exception.
#[cfg_attr(not(target_os = "android"), unsafe(export_name = "_Unwind_RaiseException"))]
#[cfg_attr(target_os = "android", unsafe(export_name = "__wrap__Unwind_RaiseException"))]
extern "C-unwind" fn start_unwinding(e: *mut Exception) -> i32 {
    let start = theirs();
    if nearest() != Boundary::Driver {
        return unsafe { start(e) };
    }
    let _ = catch_unwind(|| unsafe { start(e) });
    raise(Raise { status: INTERNAL_ERROR, info: [0; 2] })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{lock::Mutex, vm};
    use std::sync::Once;

    /// Addresses with nothing in them, with the handler that the kernel has.
    fn nowhere() -> u64 {
        static ONCE: Once = Once::new();
        ONCE.call_once(crate::trap::handle_faults);
        let (none, flags) = (libc::PROT_NONE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS);
        unsafe { libc::mmap(std::ptr::null_mut(), 8192, none, flags, -1, 0) as u64 }
    }

    #[test]
    fn lets_go_of_what_is_held() {
        struct Count<'a>(&'a Mutex<u32>);
        impl Drop for Count<'_> {
            fn drop(&mut self) {
                *self.0.lock() += 1;
            }
        }
        let (p, lock, drops) = (nowhere(), Mutex::new(0), Mutex::new(0));
        for n in 1..4 {
            let r = guarded(|| {
                let _count = Count(&drops);
                let mut g = lock.lock();
                *g += 1;
                let v: u64 = unsafe { vm::read(p) };
                *g += v as u32 + 100;
            });
            assert_eq!(r, Err(ACCESS_VIOLATION));
            assert_eq!((*lock.lock(), *drops.lock()), (n, n));
        }
    }

    #[test]
    fn every_kind_of_access() {
        let p = nowhere();
        let fails = |f: &dyn Fn()| assert_eq!(guarded(f), Err(ACCESS_VIOLATION));
        unsafe {
            fails(&|| _ = vm::read::<u8>(p));
            fails(&|| _ = vm::read::<u16>(p));
            fails(&|| _ = vm::read::<u32>(p));
            fails(&|| _ = vm::read::<[u32; 5]>(p));
            fails(&|| vm::write(p, 1u8));
            fails(&|| vm::write(p, 1u16));
            fails(&|| vm::write(p, 1u32));
            fails(&|| vm::write(p, 1u64));
            fails(&|| vm::write(p, [1u8; 400]));
            fails(&|| _ = vm::swap(p, 1));
            fails(&|| vm::fill(p, 300));
            fails(&|| _ = vm::bytes(p, 5000));
            fails(&|| _ = vm::slice(p, 1));
            fails(&|| vm::store(p, &[1u16, 2]));
            fails(&|| vm::probe(p, 1));
        }
    }

    #[test]
    fn partly_there() {
        let p = nowhere();
        unsafe {
            libc::mprotect(p as *mut _, 4096, libc::PROT_READ | libc::PROT_WRITE);
            vm::fill(p, 4096);
            assert_eq!(guarded(|| vm::write(p + 4092, [7u8; 8])), Err(ACCESS_VIOLATION));
            assert_eq!(guarded(|| vm::slice(p + 1, 4095).len()), Ok(4095));
            assert_eq!(guarded(|| vm::slice(p + 1, 4096).len()), Err(ACCESS_VIOLATION));
            vm::probe(p, 4096);
            libc::mprotect(p as *mut _, 4096, libc::PROT_READ);
            assert_eq!(guarded(|| vm::probe(p, 1)), Err(ACCESS_VIOLATION));
            assert_eq!(guarded(|| vm::read::<u8>(p)), Ok(0));
        }
    }

    #[test]
    fn tells_where_it_failed() {
        let p = nowhere();
        assert_eq!(watched(|| guarded(|| unsafe { vm::read::<u32>(p) }).is_err()), Ok(true));
        let (status, at) = watched(|| unsafe { vm::read::<u32>(p) }).unwrap_err();
        assert!(status == ACCESS_VIOLATION && at.starts_with(&format!("no access of kind 0 to {p:#x}\n")));
        assert!(at.contains("tells_where_it_failed"));
        assert!(FAILED.take().is_none());
    }
    #[test]
    fn nests_and_reports_panics() {
        let p = nowhere();
        let r = guarded(|| {
            let inner = guarded(|| unsafe { vm::read::<u32>(p) });
            assert_eq!(inner, Err(ACCESS_VIOLATION));
            5
        });
        assert_eq!(r, Ok(5));
        assert_eq!(guarded(|| panic!("on purpose")), Err::<(), _>(INTERNAL_ERROR));
    }
}

//! The part of the Windows kernel's interface that drivers use, so that win32k, unmodified,
//! gives our guests windows and graphics. It consists of kernel-mode code that has no
//! privileged instruction in it; all it needs is functions to call.
//!
//! Drivers run in the process and on the kernel stack of the thread that made the system
//! call. Their images, pool and objects lie on memory that all processes share.
mod apc;
mod atom;
pub mod debug;
mod dev;
pub mod display;
mod ex;
pub mod image;
mod heap;
mod io;
mod ke;
pub mod licence;
mod lpc;
mod miniport;
mod monitor;
pub mod mm;
mod obj;
pub mod pnp;
mod ps;
mod reg;
mod res;
mod rtl;
mod se;
mod seh;
mod silo;
pub mod visit;
pub mod work;
pub mod callback;

use crate::{
    arch::{self, Context, Frame},
    boot,
    kernel::{self, kernel, me},
    log,
    nt::{self, Cx},
    ob::ObjId,
    status::*,
    vm,
};
use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap},
    sync::atomic::{AtomicU32, AtomicU64, Ordering::*},
};

/// A function that drivers call, by the name they import it under.
#[derive(Clone, Copy)]
pub struct Code(pub *const ());
unsafe impl Sync for Code {}
pub type Export = (&'static str, Code);

/// How a result fills its register. Drivers may look at more of it than the type says, as
/// the functions of Windows leave no remains there.
pub trait Wide {
    type Whole;
    fn whole(self) -> Self::Whole;
}
macro_rules! wide {
    ($($t:ty => $w:ty),*) => { $(impl Wide for $t { type Whole = $w; fn whole(self) -> $w { self.into() } })* };
}
wide!(u8 => u32, u16 => u32, u32 => u32, i32 => i32, u64 => u64, i64 => i64);
impl<T> Wide for *mut T {
    type Whole = Self;
    fn whole(self) -> Self {
        self
    }
}
impl<T> Wide for *const T {
    type Whole = Self;
    fn whole(self) -> Self {
        self
    }
}

/// Results that go to where a driver wants them. As for `vm::write`, nothing may be there.
pub trait Out<T> {
    /// # Safety
    /// Whatever is there may be overwritten.
    unsafe fn put(self, v: T);
}
impl<T> Out<T> for *mut T {
    #[inline]
    unsafe fn put(self, v: T) {
        unsafe { vm::write(self as u64, v) }
    }
}

/// Defines functions with the calling convention of drivers and lists them in `$table`. They
/// may be unwound, up to the driver (see `guard`).
macro_rules! exports {
    ($table:ident: $($name:ident($($a:ident: $t:ty),* $(,)?) $(-> $r:ty)? $body:block)*) => {
        $($crate::km::export!($name($($a: $t),*) $(-> $r)? $body);)*
        pub static $table: &[$crate::km::Export] =
            &[$((stringify!($name), $crate::km::Code($name as *const ()))),*];
    };
}
pub(crate) use exports;
macro_rules! export {
    ($name:ident($($a:ident: $t:ty),*) $body:block) => {
        #[allow(non_snake_case)]
        #[cfg(target_arch = "x86_64")]
        pub extern "win64-unwind" fn $name($($a: $t),*) $body
        #[allow(non_snake_case)]
        #[cfg(not(target_arch = "x86_64"))]
        pub extern "C-unwind" fn $name($($a: $t),*) $body
    };
    ($name:ident($($a:ident: $t:ty),*) -> $r:ty $body:block) => {
        #[allow(non_snake_case, clippy::redundant_closure_call)]
        #[cfg(target_arch = "x86_64")]
        pub extern "win64-unwind" fn $name($($a: $t),*) -> <$r as $crate::km::Wide>::Whole {
            $crate::km::Wide::whole((move || -> $r { $body })())
        }
        #[allow(non_snake_case, clippy::redundant_closure_call)]
        #[cfg(not(target_arch = "x86_64"))]
        pub extern "C-unwind" fn $name($($a: $t),*) -> <$r as $crate::km::Wide>::Whole {
            $crate::km::Wide::whole((move || -> $r { $body })())
        }
    };
}
pub(crate) use export;

static TABLES: &[&[Export]] = &[apc::TABLE, atom::TABLE, dev::TABLE, ex::TABLE, heap::TABLE, io::TABLE, ke::TABLE, lpc::TABLE, mm::TABLE, obj::TABLE, pnp::TABLE, ps::TABLE, reg::TABLE, res::TABLE, rtl::TABLE, se::TABLE, seh::TABLE, silo::TABLE, work::TABLE, callback::TABLE];
use seh::CAPTURED;
pub use seh::{fault, raise};

/// Exports of the Windows kernel that are used as they are, each by its name, in order. They depend
/// on nothing but their arguments and on other exports. All else is ours or is reported as missing.
/// Nothing that has to do with licences belongs here.
#[rustfmt::skip]
const PURE: &[&str] = &[
    "AlpcGetHeaderSize", "AlpcGetMessageAttribute", "AlpcInitializeMessageAttribute", "ExpInterlockedFlushSList", "ExpInterlockedPopEntrySList",
    "ExpInterlockedPushEntrySList", "FsRtlFindExtraCreateParameter", "FsRtlIsNameInExpression", "InitializeSListHead", "IoCsqInitialize",
    "IoCsqInitializeEx", "IoCsqInsertIrp", "IoCsqInsertIrpEx", "IoCsqRemoveIrp", "IoCsqRemoveNextIrp", "LdrAccessResource",
    "LdrFindResourceDirectory_U", "LdrFindResourceEx_U", "LdrFindResource_U",
    "LdrResSearchResource", "RtlAbsoluteToSelfRelativeSD", "RtlAddAccessAllowedAce", "RtlAddAccessAllowedAceEx", "RtlAddAccessAllowedObjectAce",
    "RtlAddAccessDeniedAceEx", "RtlAddAccessDeniedObjectAce", "RtlAddAccessFilterAce", "RtlAddAce", "RtlAddAuditAccessAceEx",
    "RtlAddAuditAccessObjectAce", "RtlAddMandatoryAce", "RtlAnsiCharToUnicodeChar", "RtlAnsiStringToUnicodeSize", "RtlAnsiStringToUnicodeString",
    "RtlAppendAsciizToString", "RtlAppendStringToString", "RtlAppendUnicodeStringToString", "RtlAppendUnicodeToString", "RtlAreAllAccessesGranted",
    "RtlAreAnyAccessesGranted", "RtlAreBitsClear", "RtlAreBitsClearEx", "RtlAreBitsSet", "RtlAreBitsSetEx", "RtlAvlInsertNodeEx", "RtlAvlRemoveNode",
    "RtlCaptureContext", "RtlCheckPortableOperatingSystem", "RtlClearAllBits", "RtlClearAllBitsEx", "RtlClearBit", "RtlClearBitEx", "RtlClearBits",
    "RtlClearBitsEx", "RtlCompareAltitudes", "RtlCompareExchangePointerMapping", "RtlCompareExchangePropertyStore", "RtlCompareMemory",
    "RtlCompareMemoryUlong", "RtlCompareString", "RtlCompareUnicodeString", "RtlCompareUnicodeStrings", "RtlComputeCrc32", "RtlContractHashTable",
    "RtlConvertSidToUnicodeString", "RtlCopyBitMap", "RtlCopyBitMapEx", "RtlCopyContext", "RtlCopyExtendedContext", "RtlCopyLuid",
    "RtlCopyLuidAndAttributesArray", "RtlCopyMemory", "RtlCopyMemoryNonTemporal", "RtlCopyRangeList", "RtlCopySid", "RtlCopySidAndAttributesArray",
    "RtlCopyString", "RtlCopyUnicodeString", "RtlCrc32", "RtlCrc64", "RtlCreateAcl", "RtlCreateHashTable", "RtlCreateHashTableEx",
    "RtlCreateSecurityDescriptor", "RtlCreateUnicodeString", "RtlCreateUnicodeStringFromAsciiz", "RtlCustomCPToUnicodeN", "RtlDelete", "RtlDeleteAce",
    "RtlDeleteElementGenericTable", "RtlDeleteElementGenericTableAvl", "RtlDeleteElementGenericTableAvlEx", "RtlDeleteHashTable", "RtlDeleteNoSplay",
    "RtlDeleteOwnersRanges", "RtlDeleteRange", "RtlDowncaseUnicodeChar", "RtlDowncaseUnicodeString", "RtlEndEnumerationHashTable",
    "RtlEnumerateEntryHashTable", "RtlEnumerateGenericTable", "RtlEnumerateGenericTableAvl", "RtlEnumerateGenericTableLikeADirectory",
    "RtlEnumerateGenericTableWithoutSplaying", "RtlEnumerateGenericTableWithoutSplayingAvl", "RtlEqualLuid", "RtlEqualSid", "RtlEqualString",
    "RtlEqualUnicodeString", "RtlEqualWnfChangeStamps", "RtlExpandHashTable", "RtlFillMemory", "RtlFillMemoryNonTemporal", "RtlFillMemoryUlong",
    "RtlFillMemoryUlonglong", "RtlFindAceByType", "RtlFindClearBits", "RtlFindClearBitsAndSet", "RtlFindClearBitsAndSetEx", "RtlFindClearBitsEx",
    "RtlFindClearRuns", "RtlFindClosestEncodableLength", "RtlFindFirstRunClear", "RtlFindLastBackwardRunClear", "RtlFindLeastSignificantBit",
    "RtlFindLongestRunClear", "RtlFindMessage", "RtlFindMostSignificantBit", "RtlFindNextForwardRunClear", "RtlFindNextForwardRunClearCapped",
    "RtlFindNextForwardRunClearEx", "RtlFindNextForwardRunSet", "RtlFindNextForwardRunSetEx", "RtlFindRange", "RtlFindSetBits",
    "RtlFindSetBitsAndClear", "RtlFindSetBitsAndClearEx", "RtlFindSetBitsEx", "RtlFindUnicodePrefix", "RtlFindUnicodeSubstring", "RtlFreeAnsiString",
    "RtlFreeOemString", "RtlFreeUTF8String", "RtlFreeUnicodeString", "RtlGUIDFromString", "RtlGetAce", "RtlGetAcesBufferSize",
    "RtlGetAppContainerSidType", "RtlGetDaclSecurityDescriptor", "RtlGetElementGenericTable", "RtlGetElementGenericTableAvl",
    "RtlGetEnabledExtendedFeatures", "RtlGetGroupSecurityDescriptor", "RtlGetIntegerAtom", "RtlGetNextEntryHashTable",
    "RtlGetOwnerSecurityDescriptor", "RtlGetPersistedStateLocation", "RtlGetSaclSecurityDescriptor", "RtlGetSystemGlobalData", "RtlHashUnicodeString",
    "RtlImageDirectoryEntryToData", "RtlImageNtHeader", "RtlImageNtHeaderEx", "RtlInitAnsiString", "RtlInitAnsiStringEx", "RtlInitCodePageTable",
    "RtlInitEnumerationHashTable", "RtlInitString", "RtlInitStringEx", "RtlInitUnicodeString", "RtlInitUnicodeStringEx", "RtlInitializeBitMap",
    "RtlInitializeBitMapEx", "RtlInitializeGenericTable", "RtlInitializeGenericTableAvl", "RtlInitializeSid", "RtlInitializeSidEx",
    "RtlInsertElementGenericTable", "RtlInsertElementGenericTableAvl", "RtlInsertElementGenericTableFull", "RtlInsertElementGenericTableFullAvl",
    "RtlInsertEntryHashTable", "RtlInt64ToUnicodeString", "RtlIntegerToChar", "RtlIntegerToUnicode", "RtlIntegerToUnicodeString",
    "RtlInterlockedClearBitRun", "RtlInterlockedClearBitRunEx", "RtlInterlockedSetBitRun", "RtlInterlockedSetBitRunEx", "RtlInterlockedSetClearRun",
    "RtlIntersectBitMaps", "RtlIntersectBitMapsEx", "RtlIsGenericTableEmpty", "RtlIsGenericTableEmptyAvl", "RtlIsZeroMemory", "RtlLargeIntegerToChar",
    "RtlLengthRequiredSid", "RtlLengthSecurityDescriptor", "RtlLengthSid", "RtlLookupElementGenericTable", "RtlLookupElementGenericTableAvl",
    "RtlLookupElementGenericTableFull", "RtlLookupElementGenericTableFullAvl", "RtlLookupEntryHashTable", "RtlMapGenericMask", "RtlMoveMemory",
    "RtlMultiByteToUnicodeN", "RtlMultiByteToUnicodeSize", "RtlNtStatusToDosErrorNoTeb", "RtlNumberGenericTableElements",
    "RtlNumberGenericTableElementsAvl", "RtlNumberOfClearBits", "RtlNumberOfClearBitsEx", "RtlNumberOfClearBitsInRange", "RtlNumberOfSetBits",
    "RtlNumberOfSetBitsEx", "RtlNumberOfSetBitsInRange", "RtlNumberOfSetBitsInRangeEx", "RtlNumberOfSetBitsUlongPtr",
    "RtlOemStringToCountedUnicodeString", "RtlOemStringToUnicodeSize", "RtlOemStringToUnicodeString", "RtlOemToUnicodeN", "RtlPrefixString",
    "RtlPrefixUnicodeString", "RtlQueryInformationAcl", "RtlRbInsertNodeEx", "RtlRbRemoveNode", "RtlRbReplaceNode", "RtlRealPredecessor",
    "RtlRealSuccessor", "RtlRemoveEntryHashTable", "RtlRunOnceInitialize", "RtlSetAllBits", "RtlSetAllBitsEx", "RtlSetBit", "RtlSetBitEx",
    "RtlSetBits", "RtlSetBitsEx", "RtlSetDaclSecurityDescriptor", "RtlSetGroupSecurityDescriptor", "RtlSetOwnerSecurityDescriptor",
    "RtlSetSaclSecurityDescriptor", "RtlSidHashInitialize", "RtlSidHashLookup", "RtlSplay", "RtlStringFromGUID", "RtlStringFromGUIDEx",
    "RtlSubAuthorityCountSid", "RtlSubAuthoritySid", "RtlSubtreePredecessor", "RtlSubtreeSuccessor", "RtlSuffixUnicodeString", "RtlTestBit",
    "RtlTestBitEx", "RtlTimeToElapsedTimeFields", "RtlTimeToSecondsSince1970", "RtlTimeToSecondsSince1980", "RtlTimeToTimeFields",
    "RtlUTF8StringToUnicodeString", "RtlUTF8ToUnicodeN", "RtlUlongByteSwap", "RtlUlonglongByteSwap", "RtlUnicodeStringToAnsiSize",
    "RtlUnicodeStringToAnsiString", "RtlUnicodeStringToCountedOemString", "RtlUnicodeStringToInt64", "RtlUnicodeStringToInteger",
    "RtlUnicodeStringToOemSize", "RtlUnicodeStringToOemString", "RtlUnicodeStringToUTF8String", "RtlUnicodeToCustomCPN", "RtlUnicodeToMultiByteN",
    "RtlUnicodeToMultiByteSize", "RtlUnicodeToOemN", "RtlUnicodeToUTF8N", "RtlUpcaseUnicodeChar", "RtlUpcaseUnicodeString",
    "RtlUpcaseUnicodeStringToAnsiString", "RtlUpcaseUnicodeStringToCountedOemString", "RtlUpcaseUnicodeStringToOemString",
    "RtlUpcaseUnicodeToCustomCPN", "RtlUpcaseUnicodeToMultiByteN", "RtlUpcaseUnicodeToOemN", "RtlValidAcl", "RtlValidRelativeSecurityDescriptor",
    "RtlValidSecurityDescriptor", "RtlValidSid", "RtlValidateCorrelationVector", "RtlValidateUnicodeString", "RtlVerifyVersionInfo",
    "RtlVirtualUnwind", "RtlVirtualUnwind2", "RtlZeroMemory", "RtlxAnsiStringToUnicodeSize", "SkIsSecureKernel", "VerSetConditionMask", "__chkstk",
    "_i64toa_s", "_i64tow_s", "_itoa", "_itoa_s", "_itow", "_itow_s", "_local_unwind", "_purecall", "_snprintf", "_snprintf_s", "_snwprintf",
    "_snwprintf_s", "_stricmp", "_strlwr", "_strnicmp", "_strnset", "_strnset_s", "_strrev", "_strset", "_strset_s", "_strtoui64", "_strupr",
    "_vsnprintf", "_vsnprintf_s", "_vsnwprintf", "_vsnwprintf_s", "_wcsicmp", "_wcslwr", "_wcslwr_s", "_wcsnicmp", "_wcsnset", "_wcsnset_s",
    "_wcsrev", "_wcsset_s", "_wcsupr", "_wtoi", "_wtol", "bsearch", "bsearch_s", "isdigit", "islower", "isprint", "isspace", "isupper", "iswalnum",
    "iswdigit", "iswspace", "isxdigit", "mbstowcs", "mbtowc", "memchr", "memcmp", "memcpy", "memcpy_s", "memmove", "memmove_s", "memset", "qsort",
    "qsort_s", "rand", "sprintf", "sprintf_s", "sqrt", "sqrtf", "srand", "strcat", "strcat_s", "strchr", "strcmp", "strcpy", "strcpy_s", "strlen",
    "strncat", "strncat_s", "strncmp", "strncpy", "strncpy_s", "strnlen", "strrchr", "strspn", "strstr", "strtok_s", "swprintf", "swprintf_s",
    "swscanf_s",
    "tolower", "toupper", "towlower", "towupper", "vsprintf", "vsprintf_s", "vswprintf_s", "wcscat", "wcscat_s", "wcschr", "wcscmp", "wcscpy",
    "wcscpy_s", "wcscspn", "wcslen", "wcsncat", "wcsncat_s", "wcsncmp", "wcsncpy", "wcsncpy_s", "wcsnlen", "wcsrchr", "wcsspn", "wcsstr", "wcstombs",
    "wcstoul", "wctomb",
];
fn is_pure(name: &str) -> bool {
    PURE.binary_search(&name).is_ok()
}

/// What all processes know of the drivers.
#[derive(Default)]
pub struct State {
    /// Function tables of win32k, from KeAddSystemServiceTable: address and length.
    services: AtomicU64,
    count: AtomicU32,
    /// win32k's callout, as given to PsEstablishWin32Callouts.
    callouts: AtomicU64,
    /// The image with the services.
    base: AtomicU64,
    views: crate::lock::Mutex<BTreeMap<u64, mm::View>>,
    next_view: AtomicU64,
    /// Types of objects by name, and the names by address of the type.
    types: crate::lock::Mutex<HashMap<&'static str, u64>>,
    raw: ke::Raw,
    pub work: work::Work,
    callbacks: callback::All,
    pnp: pnp::Pnp,
    miniport: miniport::State,
    display: display::State,
    tls: crate::lock::Mutex<Vec<bool>>,
    /// There are news of objects that no guest's thread will tell.
    orphans: AtomicU32,
    started: crate::lock::Mutex<Vec<&'static str>>,
    pool: ex::Pool,
    silo: silo::Slots,
    counts: crate::lock::Mutex<u64>,
    /// The event for the end of the system.
    shutdown: std::sync::OnceLock<ObjId>,
    /// Names of objects in the form drivers see, by the object's address.
    labels: crate::lock::Mutex<HashMap<u64, u64>>,
}

impl State {
    /// CONFIGURATION_INFORMATION: counts of devices.
    fn configuration(&self) -> u64 {
        let mut p = self.counts.lock();
        if *p == 0 {
            *p = ex::zeroed(0x40);
        }
        *p
    }
}

/// What a driver hands over as an address and a length. Without length it can be no address.
fn bytes<'a>(at: *const u8, len: u32) -> &'a [u8] {
    if len == 0 { &[] } else { unsafe { vm::slice(at as u64, len as usize) } }
}

fn state() -> &'static State {
    &kernel().km
}

pub fn loaded() -> bool {
    !image::drivers().is_empty()
}

thread_local! {
    /// Callback objects that are to be notified where nothing is locked.
    static CALLS: std::cell::RefCell<Vec<(u64, u64)>> = const { std::cell::RefCell::new(Vec::new()) };
}
pub fn notify_later(object: u64, context: u64) {
    CALLS.with_borrow_mut(|c| c.push((object, context)));
}

/// Leaves whatever the calling thread is in the middle of, to end: it is in its own process again
/// and works for nobody else, and has none of the drivers' locks.
#[inline(never)]
pub fn abandon() {
    while visit::here() {
        visit::back();
    }
    forget_work();
}
#[inline(never)]
fn forget_work() {
    ps::reset_mode();
    set_guest(false);
    ke::carry((0, 0));
    seh::carry(Default::default());
    crate::ob::set_holder(0);
    if loaded() && let Some(t) = kernel::any_thread() {
        t.held.release(t.tid, ps::current_thread());
    }
}

/// Ends what a driver's failure concerns: the process that has called it. The system process
/// loses only the thread; if that did work for all, another takes its place.
#[inline(never)]
pub fn give_up(code: u32) -> ! {
    abandon();
    if state().work.system.get().is_some_and(|p| p.is_me()) {
        work::replace();
        nt::thread::exit(code)
    }
    nt::process::exit(code)
}

/// A thread is gone together with its host process. Its memory is not there any more.
pub fn thread_lost(t: &kernel::Thread) {
    t.sealed.store(1, Release);
    let left = std::mem::take(&mut *t.calls.lock());
    left.into_iter().for_each(apc::drop_later);
}

/// Notes that a driver's object is gone, to have it cleaned up at the next occasion.
pub fn announced() -> u32 {
    let tid = kernel::tid();
    if tid == 0 { state().orphans.store(1, Release) } else { NEWS.set(true) }
    tid
}
/// Tells drivers what this thread did to their objects; to be called where nothing is locked.
/// If `others`, also what the host's processes did that are no guests.
pub fn tidy(others: bool) {
    while let Some((object, context)) = CALLS.with_borrow_mut(Vec::pop) {
        callback::notify(object, context, 0);
    }
    let others = others && state().orphans.load(Relaxed) != 0 && state().orphans.swap(0, AcqRel) != 0;
    if !others && !NEWS.get() {
        return;
    }
    NEWS.set(false);
    let tid = kernel::thread().tid;
    loop {
        let Some((behalf, n)) = crate::ob::tables().next_news(tid, others) else { break };
        obj::tell(n, behalf);
    }
}

/// Loads the drivers. To be called before there are other processes.
pub fn init() -> Result<()> {
    if !image::init()? {
        return Ok(());
    }
    state().next_view.store(image::views().start, Relaxed);
    obj::init();
    rtl::init();
    se::init();
    licence::init();
    pnp::init();
    debug::init();
    Ok(())
}

thread_local! {
    /// The system call being served came from the guest, and no driver has a part in it.
    static GUEST: Cell<bool> = const { Cell::new(false) };
    /// This thread has done something to objects of drivers that they have yet to be told of.
    static NEWS: Cell<bool> = const { Cell::new(false) };
}
/// Whether the kernel itself asks: a driver through a system service, or a thread of its own.
pub fn is_caller() -> bool {
    ps::mode() == ps::KERNEL
}

pub fn is_guest() -> bool {
    GUEST.get()
}
pub fn set_guest(on: bool) -> bool {
    GUEST.replace(on)
}

/// Until this is dropped, drivers have a part in what the thread does.
struct Inside(bool);
impl Inside {
    fn new() -> Self {
        Inside(set_guest(false))
    }
}
impl Drop for Inside {
    fn drop(&mut self) {
        set_guest(self.0);
    }
}

/// Serves a system call that a driver makes.
pub fn call(frame: &mut Frame) {
    let _inside = Inside::new();
    let _mode = ps::Mode::set(ps::KERNEL);
    nt::serve(frame);
}

/// Runs a driver function, as the kernel does in answer to something.
pub fn enter(f: u64, a: [u64; 4]) -> u64 {
    outside(|| unsafe { arch::call(f, a) })
}
/// Does something in which a driver gets to run. The previous mode stays what it is.
pub fn outside<T>(f: impl FnOnce() -> T) -> T {
    let _inside = Inside::new();
    f()
}

pub fn trace_from(c: Context) {
    for pc in seh::frames(c) {
        say!("      from {}", boot::symbol(pc));
    }
}

/// Says which drivers' code called ours, by what looks like it on the stack.
pub fn callers(sp: u64) {
    // The stack may end anywhere.
    let mut words = [0u64; 0x200];
    for (i, page) in words.chunks_mut(0x40).enumerate() {
        let part = |p: u64| libc::iovec { iov_base: p as *mut _, iov_len: size_of_val(&*page) };
        let (to, from) = (part(page.as_ptr() as u64), part(sp + 0x200 * i as u64));
        unsafe { libc::process_vm_readv(libc::getpid(), &to, 1, &from, 1, 0) };
    }
    let code = |w: &&u64| image::at(**w).is_some_and(|d| d.name != "ntoskrnl.exe") && crate::arch::follows_call(**w);
    for w in words.iter().filter(code).take(12) {
        say!("      from {}", boot::symbol(*w));
    }
}

/// Loads win32k, and first what it builds on: SystemExtendServiceTableInformation.
pub fn start(path: &str) -> Result<Status> {
    if let Some(at) = image::export("ntoskrnl.exe", "PsInitialSystemProcess") {
        unsafe { crate::vm::write(at, ps::system_process()) };
    }
    ke::as_system(|| {
        for d in image::drivers() {
            // Libraries have a function of their own to start with, which gets their key.
            let Some(f) = image::export(&d.name, "DllInitialize") else { continue };
            if state().started.lock().contains(&d.name.as_str()) {
                continue;
            }
            state().started.lock().push(&d.name);
            let path = ex::zeroed(0x10);
            let name = d.name.trim_end_matches(".sys");
            io::string(path, &format!(r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\{name}"));
            let r = enter(f, [path, 0, 0, 0]) as u32;
            note!("library {name} starts with {r:#x}");
        }
    });
    // Cryptography for other drivers; the one that knows what programs need to run as before;
    // the one for power dependencies, which services ask over its port before they let the system
    // rest; then the display drivers of last resort: dxgkrnl waits for them to start.
    for d in ["cng.sys", "ahcache.sys", "pdc.sys", "dxgkrnl.sys", "basicdisplay.sys", "basicrender.sys"] {
        if image::find(d).is_some() && !state().started.lock().contains(&d) {
            state().started.lock().push(d);
            ke::as_system(|| {
                match d == "basicdisplay.sys" && crate::screen::is_own() {
                    true => display::add(),
                    false => _ = begin(d)?,
                }
                pnp::start();
                Ok::<_, Status>(())
            })?;
        }
    }
    if crate::gpu::host::device().is_some() && !state().started.lock().contains(&"gpu") {
        state().started.lock().push("gpu");
        ke::as_system(|| {
            miniport::add();
            pnp::start();
        });
    }
    if !state().started.lock().contains(&"input") {
        state().started.lock().push("input");
        pnp::add_input();
    }
    let functions = ps::of_jobs();
    let version = [1u32, 2];
    if let Some(f) = image::export("win32k.sys", "Win32kKernelExportsSet") {
        enter(f, [&raw const version as u64, functions.as_ptr() as u64, 5, 0]);
    }
    let r = begin(path)?;
    if r == SUCCESS && let Some(f) = image::export("win32k.sys", "Win32kSystemTableAdd") {
        return Ok(enter(f, [0; 4]) as Status);
    }
    Ok(r)
}

/// Runs the driver of a service, if it is one of those that are in memory.
pub fn run_driver(key: &str) -> Status {
    let path = nt::registry::text(key, "ImagePath").unwrap_or_default();
    let name = path.rsplit('\\').next().unwrap_or_default().to_lowercase();
    let Some(d) = image::find(&name).filter(|_| !name.is_empty()) else { return SUCCESS };
    let mut started = state().started.lock();
    if started.contains(&d.name.as_str()) {
        return SUCCESS;
    }
    started.push(d.name.as_str());
    drop(started);
    ke::as_system(|| {
        let r = begin(&name).unwrap_or_else(|e| e);
        pnp::start();
        r
    })
}

/// Tells where a driver is that win32k loads: SYSTEM_GDI_DRIVER_INFORMATION.
pub fn load(info: u64) -> Result<Status> {
    let name = nt::ustr(info);
    note!("driver {name} is loaded");
    let Some(d) = image::find(&name) else {
        gap!("driver {name} is not there");
        return Err(OBJECT_NAME_NOT_FOUND);
    };
    let exports = d.pe.dirs.first().copied().unwrap_or_default();
    unsafe {
        vm::write(info + 0x10, [d.base, d.base, d.base + u64::from(d.pe.entry), d.base + u64::from(exports.0)]);
        vm::write(info + 0x30, d.pe.image_size);
    }
    Ok(SUCCESS)
}

/// Runs the initialisation of a driver.
fn begin(path: &str) -> Result<Status> {
    let d = image::find(path).ok_or(OBJECT_NAME_NOT_FOUND)?;
    note!("starting {} at {:#x}", d.name, d.base);
    let (object, key) = io::new_driver(d);
    let r = enter(d.base + u64::from(d.pe.entry), [object, key, 0, 0]) as u32;
    note!("{} starts with {r:#x}", d.name);
    Ok(r)
}

/// The function of win32k that serves a system call.
fn service(n: u32) -> Option<u64> {
    let (table, count) = (state().services.load(Acquire), state().count.load(Acquire));
    if table == 0 || n >= count {
        return None;
    }
    // Offsets in the image. The Windows loader makes them ones from the table.
    let v: u32 = unsafe { vm::read(table + 4 * u64::from(n)) };
    Some(state().base.load(Acquire) + u64::from(v))
}

/// What a system call of win32k answers a thread that cannot have graphics. A byte for each call
/// follows the table: 0 or -1 as what the call says when it fails, 1 if it returns a status.
fn unserved(n: u32) -> u32 {
    let end = state().services.load(Acquire) + 4 * u64::from(state().count.load(Acquire));
    match unsafe { vm::read::<i8>(end + u64::from(n)) } {
        v @ ..=0 => v as u32,
        _ => INVALID_SYSTEM_SERVICE,
    }
}

/// Serves a system call of win32k, whose functions get the caller's arguments as they are.
pub fn dispatch(cx: &mut Cx, n: u32) -> bool {
    let Some(f) = service(n & 0xFFF) else { return false };
    if me().graphical.load(Acquire) == 0 || kernel::thread().graphical.load(Acquire) == 0 {
        let r = ps::make_graphical();
        if r != SUCCESS {
            note!("no graphics for this thread: {r:#x}");
            cx.frame.set_ret(unserved(n & 0xFFF).into());
            return true;
        }
    }
    ps::flush_batch();
    // Nobody knows how many arguments there are, and the stack may end before the last.
    let mut a = [0u64; 20];
    for (i, a) in a.iter_mut().enumerate() {
        if cx.frame.arg_at(i).is_none_or(|p| ps::on_stack(p) && p < vm::guest_end()) {
            *a = cx.a(i);
        }
    }
    set_guest(false);
    let r = unsafe { arch::call(f, a) };
    if !cx.replaced {
        cx.frame.set_ret(r);
    }
    if log::trace() {
        note!("{} = {r:#x}", cx.name);
    }
    true
}

/// The atoms of the calling thread's window station.
pub fn global_atoms() -> Option<&'static nt::atom::Table> {
    let mut what = [0; 8];
    let r = ps::callout(ps::GLOBAL_ATOMS, &mut what);
    if log::trace() {
        note!("atoms of the window station: {r:#x} {what:x?}");
    }
    atom::table(what[2])
}

/// The object a pointer that drivers have stands for.
fn object(p: u64) -> Option<ObjId> {
    crate::ob::tables().by_body(p)
}

/// OBJECT_HEADER, before each object. win32k reads the number of handles there.
const HEADER: u64 = 0x30;
pub fn count_handles(body: u64, n: u32) {
    unsafe { vm::write(body - HEADER + 8, n as u64) }
}

/// Memory for an object: what a driver asks for, or room for what we keep there and for the
/// fields that functions of the Windows kernel look at. Zeroes there say: no silo.
pub fn new_body(size: u64) -> u64 {
    ex::zeroed(HEADER + if size == 0 { 0xC00 } else { size }) + HEADER
}
pub fn free_body(p: u64) {
    forget_label(p);
    ex::free(p - HEADER)
}
fn forget_label(p: u64) {
    if let Some(n) = state().labels.lock().remove(&p) {
        ex::free(n);
    }
}
pub use apc::{later as call_later, run as run_calls};
pub use io::compatibility;
pub use ke::open_to_calls;
pub use obj::{mapping, may_close, opens};
pub use apc::rundown as end_calls;
pub use ex::Held;
pub use ps::{JOINED, RESTRICTS, adopt, end_callback, fill as fill_body, job as tell_job, process_leaves, session_changed, thread_leaves};

#[cfg(test)]
mod tests {
    #[test]
    fn what_is_used_of_the_windows_kernel_is_in_order_and_not_ours() {
        assert!(super::PURE.is_sorted_by(|a, b| a < b));
        let ours = super::TABLES.iter().copied().flatten().map(|e| e.0);
        assert_eq!(ours.filter(|n| super::is_pure(n)).collect::<Vec<_>>(), [""; 0]);
        assert!(super::is_pure("RtlCopySid") && !super::is_pure("RtlCopySidAndMore"));
    }
}

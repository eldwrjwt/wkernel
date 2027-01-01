//! Everything else drivers ask the kernel for: settings, tracing.
use super::{Out as _, exports, image};
use crate::{boot, status::*, vm};
use std::sync::atomic::{AtomicU32, Ordering::*};

/// Which session is at the console, as all see it in KUSER_SHARED_DATA.
fn console() -> &'static AtomicU32 {
    let page = crate::kernel::kernel().shared.get().map_or(boot::SHARED_DATA, |s| s.1);
    unsafe { &*((page + boot::ACTIVE_CONSOLE) as *const AtomicU32) }
}

/// The kind of product and its suites, as all see them in KUSER_SHARED_DATA.
fn product() -> (u32, u32) {
    unsafe { (vm::read(boot::SHARED_DATA + 0x264), vm::read(boot::SHARED_DATA + 0x2D0)) }
}

/// Gives variables of the kernel their values.
pub fn init() {
    let set = |name: &str, v: u64, n: usize| {
        if let Some(at) = image::export("ntoskrnl.exe", name) {
            unsafe { vm::store(at, &v.to_le_bytes()[..n]) };
        }
    };
    set("MmUserProbeAddress", vm::GUEST_END, 8);
    set("MmHighestUserAddress", vm::GUEST_END - 1, 8);
    // Everything of ours is above the guest.
    set("MmSystemRangeStart", vm::GUEST_END, 8);
    set("NlsAnsiCodePage", 1252, 2);
    set("NlsOemCodePage", 437, 2);
    set("NlsMbCodePageTag", 0, 1);
    set("KeNumberProcessors", crate::nt::sysinfo::processors().into(), 4);
    set("InitSafeBootMode", 0, 4);
    set("KdDebuggerEnabled", 0, 1);
    set("KdDebuggerNotPresent", 1, 1);
    if languages().is_none() {
        gap!("this build keeps its code pages elsewhere: only ASCII text can be converted");
    }
}

/// Gives the text functions of the kernel's image their tables, which are part of what it
/// keeps for each silo. Where that is, is in the code of one of these functions.
fn languages() -> Option<()> {
    const ANSI: u64 = 0x408;
    const OEM: u64 = 0x448;
    const UPPER: u32 = 0x4B0;
    let code = |at: u64, n: usize| unsafe { vm::slice(at, n) };
    // lea rax, [rip+x] or call x, by its first bytes
    let target = |at: u64, i: usize, op: usize| {
        let d = i32::from_le_bytes(code(at + (i + op) as u64, 4).try_into().unwrap());
        (at + (i + op + 4) as u64).wrapping_add_signed(d.into())
    };
    let f = image::export("ntoskrnl.exe", "RtlUpcaseUnicodeChar")?;
    let mut load = vec![0x4C, 0x8B, 0x88];
    load.extend(UPPER.to_le_bytes());
    code(f, 0x40).windows(7).position(|w| w == load)?;
    let get = target(f, code(f, 0x20).iter().position(|b| *b == 0xE8)?, 1);
    let state = target(get, code(get, 0x60).windows(3).position(|w| w == [0x48, 0x8D, 0x05])?, 3);
    let file = |n: &str| {
        let data = std::fs::read(crate::fs::resolve(&format!(r"\??\C:\Windows\System32\{n}")).ok()?).ok()?;
        let at = super::ex::zeroed(data.len() as u64);
        unsafe { vm::store(at, &data) };
        Some(at)
    };
    let init = image::export("ntoskrnl.exe", "RtlInitCodePageTable")?;
    for (n, at) in [("C_1252.NLS", ANSI), ("C_437.NLS", OEM)] {
        super::enter(init, [file(n)?, state + at, 0, 0]);
    }
    // Which bytes start a character of two: none.
    unsafe { vm::write(state + 0x498, super::ex::zeroed(0x200)) };
    // The table for upper case comes after a size.
    unsafe { vm::write(state + u64::from(UPPER), file("l_intl.nls")? + 4) };
    Some(())
}

fn print(text: *const std::ffi::c_char) {
    if !text.is_null() {
        let t = unsafe { std::ffi::CStr::from_ptr(text) }.to_string_lossy().into_owned();
        note!("driver says: {}", t.trim_end());
    }
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = [0x6745_2301u32, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let mut all = data.to_vec();
    all.push(0x80);
    all.resize((all.len() + 8).next_multiple_of(64) - 8, 0);
    all.extend((8 * data.len() as u64).to_be_bytes());
    for block in all.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (w, b) in w.iter_mut().zip(block.as_chunks().0) {
            *w = u32::from_be_bytes(*b);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, w) in w.iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => (b & c | !b & d, 0x5A82_7999u32),
                1 => (b ^ c ^ d, 0x6ED9_EBA1),
                2 => (b & c | b & d | c & d, 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*w);
            (a, b, c, d, e) = (t, a, b.rotate_left(30), c, d);
        }
        for (h, v) in h.iter_mut().zip([a, b, c, d, e]) {
            *h = h.wrapping_add(v);
        }
    }
    let mut out = [0; 20];
    for (o, h) in out.as_chunks_mut().0.iter_mut().zip(h) {
        *o = h.to_be_bytes();
    }
    out
}

/// The first fields of a GUID change between the order of memory and that of the network.
fn swap(g: &mut [u8]) {
    g[..4].reverse();
    g[4..6].reverse();
    g[6..8].reverse();
}

#[test]
fn hashes() {
    assert_eq!(sha1(b"abc")[..4], [0xA9, 0x99, 0x3E, 0x36]);
    assert_eq!(sha1(&[b'a'; 1_000_000])[..4], [0x34, 0xAA, 0x97, 0x3C]);
}

exports! { TABLE:
    // A GUID made of a hash of another and a name (RFC 4122, version 5).
    RtlGenerateClass5Guid(space: *const [u8; 16], name: *const u8, len: u32, out: *mut [u8; 16]) -> Status {
        let mut all = unsafe { space.read_unaligned() }.to_vec();
        swap(&mut all);
        all.extend(super::bytes(name, len));
        let mut g = [0; 16];
        g.copy_from_slice(&sha1(&all)[..16]);
        g[6] = g[6] & 0xF | 0x50;
        g[8] = g[8] & 0x3F | 0x80;
        swap(&mut g);
        unsafe { out.write_unaligned(g) };
        SUCCESS
    }
    RtlUpperChar(c: u8) -> u8 {
        // Latin letters with accents have their capitals 32 below, as in code page 1252.
        match c {
            b'a'..=b'z' | 0xE0..=0xF6 | 0xF8..=0xFE => c - 32,
            0xFF => 0x9F,
            _ => c,
        }
    }
    DbgPrint(text: *const std::ffi::c_char) -> Status { print(text); SUCCESS }
    DbgPrintEx(_c: u32, _l: u32, text: *const std::ffi::c_char) -> Status { print(text); SUCCESS }
    vDbgPrintEx(_c: u32, _l: u32, text: *const std::ffi::c_char, _a: u64) -> Status { print(text); SUCCESS }

    EtwRegister(_provider: u64, _f: u64, _c: u64, handle: *mut u64) -> Status { unsafe { handle.put(0) }; SUCCESS }
    EtwUnregister(_h: u64) -> Status { SUCCESS }
    EtwSetInformation() -> Status { SUCCESS }
    EtwEventEnabled(_h: u64, _e: u64) -> u8 { 0 }
    EtwProviderEnabled() -> u8 { 0 }
    EtwWrite() -> Status { SUCCESS }
    EtwWriteTransfer() -> Status { SUCCESS }
    EtwWriteEx() -> Status { SUCCESS }
    EtwActivityIdControl() -> Status { SUCCESS }
    EtwTelemetryCoverageReport() -> Status { SUCCESS }
    // Nobody samples stacks with a call that would have to be kept away.
    EtwpDisableStackWalkApc() {}
    EtwpReenableStackWalkApc() {}
    // There is no soft restart that would keep memory, and nobody collects live dumps.
    KsrGetFirmwareInformation() -> Status { NOT_SUPPORTED }
    WerLiveKernelOpenDumpFile() -> Status { NOT_SUPPORTED }
    WerLiveKernelCreateReport() -> Status { NOT_SUPPORTED }
    // How many bytes of a dump it has written.
    KeCapturePersistentThreadState() -> u32 { 0 }
    IoWMIRegistrationControl() -> Status { SUCCESS }
    EtwRegisterClassicProvider() -> Status { SUCCESS }

    // No feature is set differently from what the driver was built with.
    RtlQueryFeatureConfiguration() -> Status { NOT_FOUND }
    RtlQueryFeatureConfigurationChangeStamp() -> u64 { 0 }
    RtlRegisterFeatureConfigurationChangeNotification() -> Status { SUCCESS }
    RtlUnregisterFeatureConfigurationChangeNotification() -> Status { SUCCESS }
    RtlRegisterFeatureUsageProvider() -> Status { SUCCESS }
    RtlUnregisterFeatureUsageProvider() -> Status { SUCCESS }
    RtlArmFeatureUsageProviderFlushNotification() -> Status { SUCCESS }
    RtlNotifyFeatureUsage() -> Status { SUCCESS }
    RtlRecordFeatureUsage() -> Status { SUCCESS }
    RtlLogUnexpectedCodepath() {}

    RtlGetNtGlobalFlags() -> u32 { 0 }
    RtlGetNtProductType(out: *mut u32) -> u8 { unsafe { out.put(product().0) }; 1 }
    RtlGetSuiteMask() -> u32 { product().1 }
    RtlIsMultiSessionSku() -> u8 { 1 }
    RtlIsStateSeparationEnabled() -> u8 { 0 }
    RtlGetCurrentServiceSessionId() -> u32 { 0 }
    RtlGetActiveConsoleId() -> u32 { console().load(Acquire) }
    RtlSetActiveConsoleId(id: u32) { console().store(id, Release) }
    RtlSetConsoleSessionForegroundProcessId(_id: u64) {}
    RtlGetDefaultCodePage(ansi: *mut u16, oem: *mut u16) { unsafe { ansi.put(1252); oem.put(437) } }
    RtlGetThreadLangIdByIndex(_f: u32, _i: u32, lang: *mut u16, _n: u64) -> Status { unsafe { lang.put(0x409) }; SUCCESS }
    RtlIsApiSetImplemented(name: *const std::ffi::c_char) -> Status {
        let name = unsafe { std::ffi::CStr::from_ptr(name) }.to_string_lossy();
        let there = image::api_host(&name).is_some();
        note!("API set {name}: {there}");
        if there { SUCCESS } else { NOT_FOUND }
    }
    RtlQueryElevationFlags(out: *mut u32) -> Status { unsafe { out.put(0) }; SUCCESS }
    RtlCaptureStackBackTrace() -> u16 { 0 }
    RtlWalkFrameChain() -> u32 { 0 }
    RtlNtStatusToDosError(s: Status) -> u32 {
        let f = image::export("ntoskrnl.exe", "RtlNtStatusToDosErrorNoTeb").unwrap();
        super::enter(f, [s.into(), 0, 0, 0]) as u32
    }
    RtlGetNtSystemRoot() -> u64 { boot::SHARED_DATA + 0x30 }

    ExSystemTimeToLocalTime(from: *const u64, to: *mut u64) { unsafe { to.put(from.read()) } }
    ExQueryFastCacheDevLicense() -> u8 { 0 }
    ExUuidCreate(p: *mut u8) -> Status {
        random(p, 16);
        unsafe { *p.add(7) = *p.add(7) & 0xF | 0x40; *p.add(8) = *p.add(8) & 0x3F | 0x80 };
        SUCCESS
    }
    KdRefreshDebuggerNotPresent() -> u8 { 1 }
    KeInitializeTriageDumpDataArray() -> Status { SUCCESS }
    KeRegisterBugCheckReasonCallback() -> u8 { 1 }
    IoGetIommuInterfaceEx() -> Status { NOT_SUPPORTED }
    DbgkLkmdRegisterCallback() -> Status { SUCCESS }
    DbgkWerCaptureLiveKernelDump() -> Status { SUCCESS }
    DifRegisterClassDriverPlugin() -> Status { NOT_SUPPORTED }
    PoLatencySensitivityHint(_h: u32) {}
    PoSetUserPresent(_r: u32) {}
    PoRequestShutdownEvent(out: *mut u64) -> Status {
        let mut t = crate::ob::tables();
        let id = *super::state().shutdown.get_or_init(|| t.add(crate::ob::Object::Event { manual: true, signaled: false }, None));
        t.hold(id);
        unsafe { out.put(t.body(id)) };
        SUCCESS
    }
    PsUpdateComponentPower() {}
    PoRegisterPowerSettingCallback(_d: u64, _id: u64, _f: u64, _c: u64, out: *mut u64) -> Status {
        if !out.is_null() { unsafe { out.put(1) } }
        SUCCESS
    }
    PoUnregisterPowerSettingCallback(_h: u64) -> Status { SUCCESS }
    ExSubscribeWnfStateChange(out: *mut u64, _name: u64, _mask: u32, _stamp: u32, _f: u64, _c: u64) -> Status {
        unsafe { out.put(1) };
        SUCCESS
    }
    ExUnsubscribeWnfStateChange(_h: u64) {}
    ExIsSoftBoot() -> u8 { 0 }
    MmGetPhysicalMemoryRanges() -> u64 {
        // One range with everything, then the end of the list.
        let p = super::ex::zeroed(32);
        unsafe { vm::write(p + 8, crate::nt::sysinfo::memory_pages() * vm::PAGE) };
        p
    }
    RtlRandomEx(_seed: u64) -> u32 { let mut n = 0u32; random((&raw mut n).cast(), 4); n >> 1 }
    RtlRandom(seed: u64) -> u32 { RtlRandomEx(seed) }
    RtlGetVersion(p: u64) -> Status {
        unsafe {
            vm::write(p + 4, [10u32, 0, boot::BUILD, 2]);
            let size: u32 = vm::read(p);
            vm::fill(p + 20, size.saturating_sub(20) as usize);
            // OSVERSIONINFOEXW: suite and product
            if size >= 284 { vm::write(p + 280, [product().1 as u16, product().0 as u16]) }
        }
        SUCCESS
    }
    RtlGetProductInfo(_a: u32, _b: u32, _c: u32, _d: u32, out: *mut u32) -> u8 {
        let edition = crate::nt::licence::number("Kernel-ProductInfo");
        unsafe { out.put(edition.unwrap_or(0)) };
        edition.is_some().into()
    }
    RtlIsFunctionalityAvailable() -> u8 { 0 }
    RtlQueryPackageIdentity() -> Status { NOT_FOUND }
    RtlQueryPackageClaims() -> Status { NOT_FOUND }
    RtlSetSystemGlobalData() -> Status { SUCCESS }
    RtlConvertHostPerfCounterToPerfCounter(v: u64, _s: u64, _o: u64, out: *mut u64) -> Status { unsafe { out.put(v) }; SUCCESS }
    ExGetFirmwareType() -> u32 { 2 }
    ExIsManufacturingModeEnabled() -> u8 { 0 }
    ExIsProcessorFeaturePresent(n: u32) -> u8 { if n < 64 { unsafe { vm::read(boot::SHARED_DATA + 0x274 + u64::from(n)) } } else { 0 } }
    ExSystemExceptionFilter() -> i32 { 1 }
    ExQueryWnfStateData(_s: u64, stamp: *mut u32, _p: u64, size: *mut u32) -> Status {
        // It exists, and nothing was published.
        unsafe { stamp.put(0); size.put(0) };
        SUCCESS
    }
    KeDeregisterBugCheckReasonCallback() -> u8 { 1 }
    KeAddTriageDumpDataBlock() -> Status { SUCCESS }
    KeInvalidateRangeAllCaches() {}
    InbvNotifyDisplayOwnershipChange() {}
    InbvSetVirtualFrameBuffer() {}
    DbgPrompt() -> u32 { 0 }
}

// Random numbers come from the host; the driver would have to gather its own first.
exports! { CNG:
    BCryptGenRandom(_algorithm: u64, p: *mut u8, n: u32, _flags: u32) -> Status { random(p, n.into()); SUCCESS }
    SystemPrng(p: *mut u8, n: u64) -> u8 { random(p, n); 1 }
}

fn random(p: *mut u8, n: u64) {
    let mut done = 0;
    while done < n {
        let r = unsafe { libc::getrandom(p.add(done as usize).cast(), (n - done) as usize, 0) };
        done += r.max(0) as u64;
    }
}

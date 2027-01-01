use super::{Blob, Handler, firmware, registry, reply, usage};
use crate::{
    arch,
    status::*,
    vm::{GRAIN, GUEST_END, PAGE},
};

pub const TABLE: &[(&str, Handler)] = &[
    ("NtQuerySystemInformation", |cx| query(cx.d(0), cx.a(1), cx.d(2), cx.a(3))),
    ("NtQuerySystemInformationEx", |cx| {
        note!("system information class {:#x} with input", cx.d(0));
        if cx.d(0) == 0x6B {
            return reply(cx.a(3), cx.d(4), cx.a(5), &topology(cx.at(1)?).0);
        }
        // SystemCpuSetInformation, for a process or for the system. Unlike the other classes
        // it has a status of its own for a small buffer, which callers wait for.
        if cx.d(0) == 0xAF {
            let h: u64 = cx.at(1)?;
            if h != 0 {
                super::process::target(h)?;
            }
            return reply(cx.a(3), cx.d(4), cx.a(5), &cpu_sets(processors()).0)
                .map_err(|e| if e == INFO_LENGTH_MISMATCH { BUFFER_TOO_SMALL } else { e });
        }
        query(cx.d(0), cx.a(3), cx.d(4), cx.a(5))
    }),
    ("NtSetSystemInformation", |cx| {
        // SystemExtendServiceTableInformation: the name of a driver.
        if cx.d(0) == 0x26 && crate::km::loaded() {
            return crate::km::start(&super::ustr(cx.a(1)));
        }
        // SystemLoadGdiDriverInformation, and the same in the space of the system.
        if matches!(cx.d(0), 0x1A | 0x36) && crate::km::loaded() {
            return crate::km::load(cx.a(1));
        }
        match cx.d(0) {
            // State of crash dumps, how long time slices are, who decides on thread priorities,
            // the port for errors: nothing here has use for them.
            0x22 | 0x27 | 0x52 | 0x59 => note!("system information class {:#x} is not needed", cx.d(0)),
            c => gap!("NtSetSystemInformation class {c:#x} is ignored"),
        }
        Ok(SUCCESS)
    }),
];

pub fn processors() -> u32 {
    std::thread::available_parallelism().map_or(1, |n| n.get().min(64) as u32)
}

/// SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX records: one package, node and group, and
/// processors without hyperthreads.
fn topology(relation: u32) -> Blob {
    let n = processors();
    let all = u64::MAX >> (64 - n);
    let wants = |r| relation == r || relation == 0xFFFF;
    let mut b = Blob::default();
    if wants(0) {
        for i in 0..n {
            b = b.d(0).d(48).zero(22).w(1).q(1 << i).q(0);
        }
    }
    // 6 asks for nodes too, with all their groups.
    if wants(1) || relation == 6 {
        b = b.d(1).d(48).zero(22).w(1).q(all).q(0);
    }
    if wants(2) {
        // A unified level 2 cache for each processor.
        for i in 0..n {
            b = b.d(2).d(56).b(2).b(8).w(64).d(1 << 20).d(0).zero(18).w(1).q(1 << i).q(0);
        }
    }
    // Package, die and module.
    for r in [3, 5, 7] {
        if wants(r) {
            b = b.d(r).d(48).zero(22).w(1).q(all).q(0);
        }
    }
    if wants(4) {
        b = b.d(4).d(80).w(1).w(1).zero(20).b(n as u8).b(n as u8).zero(38).q(all);
    }
    b
}

/// SYSTEM_CPU_SET_INFORMATION: a set for each processor, as `topology` has them, with its own
/// core and last cache. None is parked or reserved for a process.
fn cpu_sets(n: u32) -> Blob {
    (0..n).fold(Blob::default(), |b, i| {
        b.d(32).d(0).d(0x100 + i).w(0).b(i as u8).b(i as u8).b(i as u8).zero(3).d(0).q(0)
    })
}

pub fn memory_pages() -> u64 {
    unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) as u64 * libc::sysconf(libc::_SC_PAGESIZE) as u64 / PAGE }
}

/// Bytes that programs could get without others having to give them up.
/// Pages of memory: all, and those still to be had.
pub fn partition() -> (u64, u64) {
    (memory_pages(), available() / PAGE)
}

fn available() -> u64 {
    let text = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let line = text.lines().find_map(|l| l.strip_prefix("MemAvailable:"));
    line.and_then(|l| l.trim().trim_end_matches(" kB").parse::<u64>().ok()).unwrap_or(1 << 20) << 10
}

const TIME_ZONE: &str = r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Control\TimeZoneInformation";

/// RTL_DYNAMIC_TIME_ZONE_INFORMATION: with the name of the key that has the zone's rules.
fn dynamic_time_zone() -> Blob {
    let mut b = time_zone();
    let end = b.0.len() + 256;
    b = b.wide(&registry::text(TIME_ZONE, "TimeZoneKeyName").unwrap_or_default());
    b.0.resize(end, 0);
    b.d(registry::number(TIME_ZONE, "DynamicDaylightTimeDisabled").unwrap_or(0))
}

/// RTL_TIME_ZONE_INFORMATION, as it is configured.
fn time_zone() -> Blob {
    const KEY: &str = TIME_ZONE;
    let number = |n| registry::number(KEY, n).unwrap_or(0);
    let mut b = Blob::default().d(number("Bias"));
    for (name, start, bias) in
        [("StandardName", "StandardStart", "StandardBias"), ("DaylightName", "DaylightStart", "DaylightBias")]
    {
        let end = b.0.len() + 64;
        b = b.wide(&registry::text(KEY, name).unwrap_or_default());
        b.0.resize(end, 0);
        let mut start = registry::bytes(KEY, start).unwrap_or_default();
        start.resize(16, 0);
        b.0.extend(start);
        b = b.d(number(bias));
    }
    b
}

/// BOOT_ENTROPY_NT_RESULT: what each of ten sources gave at the start, and a seed for the kernel's
/// cryptography. There is one source, the host's generator.
fn entropy() -> Blob {
    const LENGTH: usize = 64;
    let mut r = [0; LENGTH + 48];
    let n = unsafe { libc::getrandom(r.as_mut_ptr().cast(), r.len(), 0) };
    assert!(n == r.len() as isize, "the host has no random numbers");
    // BootEntropySourceExternal, its policy, success twice, the time it took, how much there is.
    let mut b = Blob::default().d(10).d(0).d(2).d(0).q(0).d(4).d(SUCCESS).q(0).d(LENGTH as u32);
    b.0.extend(&r[..LENGTH]);
    b = b.d(0);
    for _ in 1..10 {
        // No source, which is not present.
        b = b.d(0).d(0).q(0).d(2).d(NOT_FOUND).q(0).d(0).zero(LENGTH + 4);
    }
    b.0.extend(&r[LENGTH..]);
    b
}

fn query(class: u32, buf: u64, len: u32, ret: u64) -> Result<Status> {
    let (n, pages) = (processors(), memory_pages());
    let mask = u64::MAX >> (64 - n);
    let b = Blob::default();
    let b = match class {
        // SystemBasicInformation, SystemEmulationBasicInformation
        0 | 0x3E => b
            .d(0)
            .d(156_250)
            .d(PAGE as u32)
            .d(pages.min(u32::MAX.into()) as u32)
            .d(1)
            .d(pages.min(u32::MAX.into()) as u32)
            .d(GRAIN as u32)
            .d(0)
            .q(GRAIN)
            .q(GUEST_END - GRAIN - 1)
            .q(mask)
            .b(n as u8)
            .zero(7),
        // SystemProcessorInformation, SystemEmulationProcessorInformation
        1 | 0x3F => b.w(arch::PROCESSOR_ARCHITECTURE).w(6).w(0).w(n as u16).d(0),
        // SystemTimeOfDayInformation
        3 => {
            let now = crate::fs::nt_time(std::time::SystemTime::now());
            b.q(now).q(now).q(0).d(0).d(0).q(0).q(0)
        }
        // SystemProcessInformation, and with more about each thread.
        5 | 0x39 => usage::list(buf, class == 0x39),
        // SystemFileCacheInformation: the host's cache takes what memory is free.
        0x15 => {
            let n = available();
            b.q(n).q(n).d(0).d(0).q(0).q(memory_pages() * PAGE).q(n / PAGE).q(n / PAGE).d(0).d(0)
        }
        0x2C => time_zone(),
        0x66 => dynamic_time_zone(),
        // SystemSystemPartitionInformation
        0x62 => {
            let name = r"\Device\HarddiskVolume1";
            let n = name.len() as u16 * 2;
            b.w(n).w(n + 2).d(0).q(buf + 16).wide(name).w(0)
        }
        0x4C => return firmware::table(buf, len, ret),
        // Whether verification of drivers can be cancelled, and the state of the debugger's port.
        0x46 => b.d(1),
        0xDD => b.d(0),
        // SystemSecureBootInformation: neither capable nor enabled. SystemIsolatedUserModeInformation:
        // no secure kernel.
        0x91 => b.b(0).b(0),
        0xA5 => b.zero(16),
        // Features of the kernel that the runtime library keeps for itself: none is changed.
        0xFA if len >= 16 && len.is_multiple_of(8) => b.zero(16),
        // SystemPlatformBinaryInformation: the firmware has no program to run.
        0x85 => return Err(if len < 0x20 { INVALID_PARAMETER } else { NOT_FOUND }),
        // SystemEdidInformation: the display has none.
        0x9C => return Err(if len < 0x80 { INFO_LENGTH_MISMATCH } else { UNSUCCESSFUL }),
        // SystemBootEntropyInformation is for the kernel alone.
        0x75 if !crate::km::is_caller() => return Err(ACCESS_DENIED),
        0x75 => entropy(),
        // SystemPolicyInformation is answered by the licensing driver, SystemMemoryTopologyInformation
        // from tables of the firmware.
        0x86 | 0x8A => return Err(NOT_SUPPORTED),
        // SystemDeviceInformation: disks, floppies, CD-ROMs, tapes, serial and parallel ports,
        // of which there are no device objects.
        7 => b.zero(24),
        // SystemKernelDebuggerInformation: none, not present.
        // Global flags.
        9 => b.d(0),
        0x23 => b.b(0).b(1),
        // SystemRangeStartInformation
        0x32 => b.q(0xFFFF_8000_0000_0000),
        // SystemRecommendedSharedDataAlignment: what keeps processors off each other's lines.
        0x3A => b.d(arch::SHARED_ALIGNMENT),
        // SystemErrorPortTimeouts: to start, and to answer, in milliseconds.
        0x73 => b.d(120_000).d(60_000),
        // SystemNumaProcessorMap: one node with everything.
        0x37 => b.d(0).d(0).q(mask).q(0).zero(64 * 16 - 16),
        // SystemBootEnvironmentInformation: an identifier, UEFI firmware, flags.
        0x5A => b.q(0x1D00_57ED).q(0x57E9).d(2).d(0).q(0),
        // SystemBootGraphicsInformation: four bytes a pixel, blue first.
        0x7E if crate::km::loaded() => {
            use crate::km::pnp::*;
            b.q(SCREEN).d(WIDTH).d(HEIGHT).d(WIDTH).d(0).d(4).d(0)
        }
        // SystemSupportedProcessorArchitectures and its second form: the native machine, for
        // kernel, user mode and processes; then the end of the list.
        0xB5 | 0xE6 => b.d(u32::from(arch::MACHINE) | 0xF << 16).d(0),
        // SystemVsmProtectionInformation, SystemFlags2Information: nothing of it.
        0x9D => b.d(0),
        0xC3 => b.q(0),
        // SystemFlushInformation
        0xC0 => b.zero(32),
        // SystemCodeIntegrityInformation: enabled.
        0x67 => b.d(8).d(1),
        // SystemCodeIntegrityPolicyInformation: no policy for user mode.
        0xA4 => b.zero(32),
        // The policies of code integrity in force: none.
        0xBD => b,
        // SystemHypervisorSharedPageInformation: no such page.
        0xC5 => b.q(0),
        // Physical memory: bytes, lowest and highest address. Drivers see
        // addresses as physical ones, so the highest is that of our space.
        0xB8 => b.q(memory_pages() * 4096).q(0x1000).q(0x7FFF_FFFF_FFFF),
        // SystemMemoryUsageInformation: total, available twice, committed, shared, limit, peak.
        0xB6 => {
            let (all, free) = (memory_pages() * PAGE, available());
            b.q(all).q(free).q(free).q(all - free).q(0).q(all * 2).q(all - free)
        }
        // SystemBasicPerformanceInformation: pages available, committed, their limit and peak.
        0x7B => {
            let (all, free) = (memory_pages(), available() / PAGE);
            b.q(free).q(all - free).q(all * 2).q(all - free)
        }
        // SystemPerformanceInformation: idle time, transfers, then memory in pages.
        2 => {
            let (all, free) = (memory_pages() as u32, (available() / PAGE) as u32);
            let b = b.zero(0x2C).d(free).d(all - free).d(all.saturating_mul(2)).d(all - free);
            let rest = (len as usize).clamp(0x138, 0x158) - b.0.len();
            b.zero(rest)
        }
        c => {
            gap!("NtQuerySystemInformation class {c:#x} length {len:#x}");
            return Err(INVALID_INFO_CLASS);
        }
    };
    let status = reply(buf, len, ret, &b.0);
    // The caller of these two asks for the size with another error in mind.
    if matches!(class, 0xB5 | 0xE6) && status.is_err() { Err(BUFFER_TOO_SMALL) } else { status }
}

#[cfg(test)]
mod tests {
    #[test]
    fn entropy() {
        let (a, b) = (super::entropy().0, super::entropy().0);
        assert_eq!(a.len(), 0x448);
        // The source that there is, how much it gave, and the seed.
        assert_eq!((a[8], a[0x18], a[0x28]), (2, 4, 64));
        assert_ne!(a[0x2C..0x6C], b[0x2C..0x6C]);
        assert_ne!(a[0x418..], b[0x418..]);
    }

    #[test]
    fn each_processor_has_a_cpu_set() {
        let b = super::cpu_sets(3).0;
        assert_eq!(b.len(), 3 * 32);
        let last = &b[64..];
        assert_eq!(last[..12], [32, 0, 0, 0, 0, 0, 0, 0, 2, 1, 0, 0]);
        assert_eq!(last[12..20], [0, 0, 2, 2, 2, 0, 0, 0]);
    }
}

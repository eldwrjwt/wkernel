use super::{Blob, Handler, caches::{self, Cache}, firmware, put, registry, reply, usage, zone};
use crate::{
    arch,
    status::*,
    vm::{self, GRAIN, PAGE, guest_end},
};
use std::sync::OnceLock;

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
                super::process::target(h, super::rights::process::QUERY_LIMITED)?;
            }
            return reply(cx.a(3), cx.d(4), cx.a(5), &cpu_sets(processors()).0)
                .map_err(|e| if e == INFO_LENGTH_MISMATCH { BUFFER_TOO_SMALL } else { e });
        }
        // SystemBuildVersionInformation, of a layer. There is one.
        if cx.d(0) == 0xDE {
            if cx.d(2) != 4 || cx.at::<u32>(1)? != 0 {
                return Err(INVALID_PARAMETER);
            }
            return reply(cx.a(3), cx.d(4), cx.a(5), &build().0);
        }
        if matches!(cx.d(0), 0xB5 | 0xE6) {
            let h: u64 = cx.at(1)?;
            let own = if h == 0 { None } else { Some(super::hybrid::machine_of(&*super::process::target(h, super::rights::process::QUERY_LIMITED)?)) };
            let r = reply(cx.a(3), cx.d(4), cx.a(5), &architectures(own).0);
            // The caller asks for the size with another error in mind.
            return r.map_err(|_| BUFFER_TOO_SMALL);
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
            0x2C | 0x66 => return zone::set(cx.a(1), cx.d(2)),
            // State of crash dumps, how long time slices are, who decides on thread priorities,
            // the port for errors: nothing here has use for them.
            0x22 | 0x27 | 0x52 | 0x59 => note!("system information class {:#x} is not needed", cx.d(0)),
            c => gap!("NtSetSystemInformation class {c:#x} is ignored"),
        }
        Ok(SUCCESS)
    }),
];

/// What a processor is called.
pub const PROCESSOR: &str = "wkernel virtual processor";
/// As many as there were at the start: processes get the answer with the fork. To ask the host each
/// time takes a dozen calls, and would tell a thread that is bound to one processor of that alone.
pub fn processors() -> u32 {
    static ALL: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *ALL.get_or_init(|| std::thread::available_parallelism().map_or(1, |n| n.get().min(64) as u32))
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
        for (c, all) in caches::all().iter().flat_map(|c| caches::groups(c, n).map(move |g| (c, g))) {
            b = b.d(2).d(56).b(c.level).b(ways(c)).w(c.line as u16).d(c.size).d(c.kind).zero(18).w(1).q(all).q(0);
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

/// CACHE_DESCRIPTOR has a number of its own for a cache where any line can be anywhere.
fn ways(c: &Cache) -> u8 {
    if c.ways == 0 { 0xFF } else { c.ways.min(0xFE) as u8 }
}

/// SYSTEM_CPU_SET_INFORMATION: a set for each processor, as `topology` has them, with its own
/// core and last cache. None is parked or reserved for a process.
fn cpu_sets(n: u32) -> Blob {
    (0..n).fold(Blob::default(), |b, i| {
        b.d(32).d(0).d(0x100 + i).w(0).b(i as u8).b(i as u8).b(i as u8).zero(3).d(0).q(0)
    })
}

/// SYSTEM_LOGICAL_PROCESSOR_INFORMATION records: of the same as `topology`, for one group.
fn logical_processors(n: u32, known: &[Cache]) -> Blob {
    let all = u64::MAX >> (64 - n);
    let cores = (0..n).fold(Blob::default(), |b, i| b.q(1 << i).d(0).d(0).zero(16));
    let one = known.iter().flat_map(|c| caches::groups(c, n).map(move |g| (c, g))).fold(cores, |b, (c, all)| {
        b.q(all).d(2).d(0).b(c.level).b(ways(c)).w(c.line as u16).d(c.size).d(c.kind).zero(4)
    });
    // The node and the package.
    one.q(all).d(1).d(0).zero(16).q(all).d(3).d(0).zero(16)
}

/// SYSTEM_BUILD_VERSION_INFORMATION, by what setup has noted of the system.
fn build() -> Blob {
    const KEY: &str = r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let text = |n| registry::text(KEY, n).unwrap_or_default();
    version(&text("BuildBranch"), &text("BuildLab"), &text("BuildLabEx"), registry::number(KEY, "UBR").unwrap_or(0))
}

/// The long form of the laboratory is "build.revision.architecture.branch.time".
fn version(branch: &str, lab: &str, long: &str, revision: u32) -> Blob {
    let b = Blob::default().w(0).w(1).d(10).d(0).d(crate::boot::BUILD).d(revision);
    let (arch, time) = (long.split('.').nth(2).unwrap_or(""), long.rsplit('.').next().unwrap_or(""));
    // The layer has no name.
    let texts = [("", 128), (branch, 128), (lab, 128), (long, 128), (time, 26), (arch, 16)];
    let b = texts.into_iter().fold(b, |mut b, (t, n)| {
        let end = b.0.len() + n;
        b.0.extend(t.bytes().take(n - 1));
        b.0.resize(end, 0);
        b
    });
    b.w(0).d(0)
}

pub fn memory_pages() -> u64 {
    unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) as u64 * libc::sysconf(libc::_SC_PAGESIZE) as u64 / PAGE }
}

/// Pages of memory: all, and those still to be had.
pub fn partition() -> (u64, u64) {
    (memory_pages(), available() / PAGE)
}

/// Bytes that programs could get without others having to give them up.
fn available() -> u64 {
    host_memory(&meminfo(), "MemAvailable").unwrap_or(1 << 30)
}

/// A line of /proc/meminfo, or of another file of that form, in bytes.
pub fn host_memory(text: &str, name: &str) -> Option<u64> {
    let line = text.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))?;
    Some(line.trim().trim_end_matches(" kB").parse::<u64>().ok()? << 10)
}

/// Pages that are free, modified, and on standby: those are what the host could take back of its
/// cache.
fn lists(text: &str) -> [u64; 3] {
    let pages = |name| host_memory(text, name).unwrap_or(0) / PAGE;
    let free = pages("MemFree");
    [free, pages("Dirty"), pages("MemAvailable").saturating_sub(free)]
}

/// SYSTEM_MEMORY_LIST_INFORMATION: pages that are zeroed, free, modified, modified but not to be
/// written, and bad; those on standby by priority and those taken from there; modified ones of
/// the page file. What is on standby has the usual priority.
fn memory_lists(text: &str) -> Blob {
    let [free, modified, standby] = lists(text);
    Blob::default().q(0).q(free).q(modified).q(0).q(0).zero(5 * 8).q(standby).zero(2 * 8 + 8 * 8 + 8)
}

/// PF_MEMORY_LIST_INFO: a version, its size, and for each node of memory, of which there is one,
/// its number, what is on standby with low, medium and high priority, what is free, and modified.
fn node_lists(text: &str) -> Blob {
    let [free, modified, standby] = lists(text);
    Blob::default().d(1).d(0x40).d(1).d(0).q(0).q(0).q(standby).q(0).q(free).q(modified)
}

/// The host's words about its memory.
fn meminfo() -> String {
    std::fs::read_to_string("/proc/meminfo").unwrap_or_default()
}

/// A new GUID of random bits, marked as such.
pub fn random_guid() -> [u8; 16] {
    let mut g = [0; 16];
    let n = unsafe { libc::getrandom(g.as_mut_ptr().cast(), 16, 0) };
    assert!(n == 16, "the host has no random numbers");
    g[7] = g[7] & 0xF | 0x40;
    g[8] = g[8] & 0x3F | 0x80;
    g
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

/// SystemSuperfetchInformation: a version, a signature, what is asked, then where and how long
/// the data of that is.
fn superfetch(buf: u64, len: u32, ret: u64) -> Result<Status> {
    const SIGNATURE: [u32; 2] = [45, u32::from_le_bytes(*b"Chuk")];
    const GPU_TIME: u32 = 28;
    const MEMORY_LISTS: u32 = 16;
    if len < 0x20 {
        return Err(INFO_LENGTH_MISMATCH);
    }
    let (head, kind) = unsafe { (vm::read::<[u32; 2]>(buf), vm::read::<u32>(buf + 8)) };
    let (data, n) = unsafe { (vm::read::<u64>(buf + 16), vm::read::<u32>(buf + 24)) };
    if head != SIGNATURE {
        return Err(INVALID_PARAMETER);
    }
    if kind == MEMORY_LISTS {
        let b = node_lists(&meminfo()).0;
        put(ret, b.len() as u32);
        if (n as usize) < b.len() {
            return Err(BUFFER_TOO_SMALL);
        }
        unsafe { vm::store(data, &b) };
        return Ok(SUCCESS);
    }
    if kind != GPU_TIME {
        gap!("superfetch information {kind} length {n:#x}");
        return Err(INVALID_INFO_CLASS);
    }
    if n < 16 {
        return Err(BUFFER_TOO_SMALL);
    }
    // Behind a version and a session: processors draw here, so no time of a GPU is used.
    unsafe { vm::write(data + 8, 0u64) };
    Ok(SUCCESS)
}

/// SystemSupportedProcessorArchitectures and its second form: the machines that programs can be for,
/// and for which of them a process is, if it is about one; then the end of the list.
fn architectures(process: Option<u16>) -> Blob {
    const KERNEL: u32 = 1;
    const USER: u32 = 2;
    const NATIVE: u32 = 4;
    const PROCESS: u32 = 8;
    const WOW64: u32 = 0x10;
    let all = [(Some(arch::MACHINE), KERNEL | USER | NATIVE), (super::hybrid::machine(), USER), (super::narrow::machine(), USER | WOW64)];
    let one = |b: Blob, (machine, flags): (u16, u32)| {
        b.d(u32::from(machine) | (flags | if process == Some(machine) { PROCESS } else { 0 }) << 16)
    };
    all.into_iter().filter_map(|(m, flags)| Some((m?, flags))).fold(Blob::default(), one).d(0)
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
            .q(if class == 0x3E { super::narrow::highest() } else { guest_end() - GRAIN - 1 })
            .q(mask)
            .b(n as u8)
            .zero(7),
        // SystemProcessorInformation, SystemEmulationProcessorInformation
        1 | 0x3F => {
            // Kept, since in a virtual machine asking the processor is slow.
            static LEVEL: OnceLock<(u16, u16)> = OnceLock::new();
            let (level, revision) = *LEVEL.get_or_init(arch::processor_level);
            // To 32-bit programs it is one for x86, whatever it is.
            b.w(if class == 1 { arch::PROCESSOR_ARCHITECTURE } else { 0 }).w(level).w(revision).w(n as u16).d(arch::NO_EXECUTE)
        }
        // SystemTimeOfDayInformation
        3 => {
            let now = crate::fs::nt_time(std::time::SystemTime::now());
            let shared = crate::boot::SHARED_DATA;
            let (bias, id) = unsafe { (vm::read::<u64>(shared + 0x20), vm::read::<u32>(shared + 0x240)) };
            b.q(now - crate::kernel::uptime()).q(now).q(bias).d(id).d(0).q(0).q(0)
        }
        // SystemProcessorPerformanceInformation: idle time, that of the kernel with it, user time,
        // deferred calls, interrupts and their number. There may be room for only some of them.
        8 => {
            const ONE: usize = 0x30;
            let all = usage::of_processors().into_iter().zip(usage::events());
            let b = all.fold(b, |b, (t, e)| {
                b.q(t.idle).q(t.idle + t.kernel).q(t.user).q(t.deferred).q(t.interrupt).q(u64::from(e.interrupts as u32))
            });
            let room = len as usize;
            match room % ONE {
                0 if room > 0 => Blob(b.0[..b.0.len().min(room)].to_vec()),
                _ => {
                    put(ret, b.0.len() as u32);
                    return Err(INFO_LENGTH_MISMATCH);
                }
            }
        }
        // SystemInterruptInformation: what has had a turn, deferred calls, and how long a tick is.
        0x17 => usage::events().iter().fold(b, |b, e| {
            b.d(e.switches as u32).d(e.deferred as u32).d(0).d(156_250).d(0).d(0)
        }),
        // SystemProcessorIdleInformation. In which states they were idle is not known.
        0x2A => usage::of_processors().iter().fold(b, |b, t| b.q(t.idle).zero(40)),
        // SystemRegistryQuotaInformation: there is no limit. What it takes is not counted.
        0x25 => b.d(u32::MAX).d(0).q(0),
        // SystemExceptionInformation: of alignment, all, of emulation.
        0x21 => b.d(0).d(crate::kernel::kernel().exceptions.load(std::sync::atomic::Ordering::Relaxed)).q(0),
        // SystemProcessInformation, and with more about each thread.
        5 | 0x39 => usage::list(buf, class == 0x39),
        // SystemFileCacheInformation and its second form: the host's cache takes what memory is free.
        0x15 | 0x51 => {
            let n = available();
            b.q(n).q(n).d(0).d(0).q(0).q(memory_pages() * PAGE).q(n / PAGE).q(n / PAGE).d(0).d(0)
        }
        0x2C => zone::information(),
        0x66 => zone::dynamic(),
        // SystemTimeAdjustmentInformation: each tick adds as much as it takes, without adjustment.
        0x1C => b.d(156_250).d(156_250).d(1),
        // SystemLogicalProcessorInformation
        0x49 => logical_processors(n, caches::all()),
        // SystemSystemPartitionInformation, SystemFirmwarePartitionInformation
        0x62 | 0xC8 => {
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
        0x8F => return Err(SECURE_BOOT_NOT_ENABLED),
        // SystemCpuQuotaInformation: sessions do not share the processors by quota.
        0x71 => return Err(QUOTA_NOT_ENABLED),
        // SystemEnergyEstimationConfigInformation: nobody estimates.
        0x9E => b.b(0),
        // Features of the kernel that the runtime library keeps for itself: none is changed.
        0xFA if len >= 16 && len.is_multiple_of(8) => b.zero(16),
        // SystemPlatformBinaryInformation: the firmware has no program to run.
        0x85 => return Err(if len < 0x20 { INVALID_PARAMETER } else { NOT_FOUND }),
        // SystemEdidInformation: the display has none.
        0x9C => return Err(if len < 0x80 { INFO_LENGTH_MISMATCH } else { UNSUCCESSFUL }),
        // SystemBootEntropyInformation is for the kernel alone.
        0x75 if !crate::km::is_caller() => return Err(ACCESS_DENIED),
        0x75 => entropy(),
        // SystemPolicyInformation is answered by ntoskrnl's own licensing code,
        // SystemMemoryTopologyInformation from tables of the firmware.
        0x86 => return crate::km::licence::policy(buf, len, ret),
        0x8A => return Err(NOT_SUPPORTED),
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
            let (w, h) = crate::screen::size();
            b.q(crate::km::pnp::SCREEN).d(w).d(h).d(w).d(0).d(4).d(0)
        }
        // SystemManufacturingInformation: not in a factory. SystemVsmProtectionInformation,
        // SystemFlags2Information: nothing of it.
        0x9D => b.zero(24),
        0xA9 => b.d(0),
        0xC3 => b.q(0),
        // SystemFlushInformation
        0xC0 => b.zero(32),
        // SystemCodeIntegrityInformation: enabled. Callers say its length in the structure too.
        0x67 if len >= 8 && unsafe { vm::read::<u32>(buf) } < 8 => return Err(INFO_LENGTH_MISMATCH),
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
        0x50 => memory_lists(&meminfo()),
        // Files that memory is paged to, in the old form and with their limits: there are none, as
        // the host sees to that. Programs know it from a first entry of size 0.
        0x12 | 0x90 => b.zero(if super::narrow::pointer() == 8 { 0x20 } else { 0x18 } + if class == 0x90 { 8 } else { 0 }),
        // SystemPerformanceInformation: idle time, transfers, then memory in pages, page faults, and
        // far behind them the context switches and what could still be used. System calls are not
        // counted, as each would take longer, and nor are the pools.
        2 => {
            let (all, free) = (memory_pages() as u32, (available() / PAGE) as u32);
            let idle = usage::of_processors().iter().map(|t| t.idle).sum();
            let ([reads, writes, others, read, written, other], work) = (usage::all_transfers(), usage::work());
            let b = b.q(idle).q(read).q(written).q(other).d(reads as u32).d(writes as u32).d(others as u32);
            let b = b.d(free).d(all - free).d(all.saturating_mul(2)).d(all - free).d(work.faults as u32);
            let mut b = b.at(0x128).d(work.switches as u32).at(0x148).q(free.into()).at(0x178);
            // Older programs know a shorter form.
            if len >= 0x138 {
                b.0.truncate(len as usize);
            }
            b
        }
        0x4F => return superfetch(buf, len, ret),
        // Keys that sign pointers, which are a matter of ARM64, and which no guest has here.
        0xEC => {
            put(ret, 0u32);
            return Err(NOT_SUPPORTED);
        }
        c => {
            gap!("NtQuerySystemInformation class {c:#x} length {len:#x}");
            return Err(INVALID_INFO_CLASS);
        }
    };
    reply(buf, len, ret, &b.0)
}

#[cfg(test)]
mod tests {
    #[test]
    fn cache_is_memory_on_standby() {
        let b = super::memory_lists("MemTotal: 900 kB\nMemFree:  40 kB\nMemAvailable: 100 kB\nDirty: 8 kB\n").0;
        assert_eq!(b.len(), 0xB0);
        let set: Vec<_> = b.chunks(8).enumerate().filter(|(_, c)| c[0] != 0).map(|(i, c)| (i, c[0])).collect();
        assert_eq!(set, [(1, 10), (2, 2), (10, 15)]);
        let b = super::node_lists("MemFree:  40 kB\nMemAvailable: 100 kB\nDirty: 8 kB\n").0;
        assert_eq!((b.len(), b[4], [b[0x20], b[0x30], b[0x38]]), (0x40, 0x40, [15, 10, 2]));
    }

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
    fn versions_by_the_laboratory() {
        let b = super::version("ge_release", "26100.ge_release.240331-1435", "26100.1.amd64fre.ge_release.240331-1435", 1742).0;
        assert_eq!(b.len(), 0x244);
        assert_eq!(b[..0x14], [0, 0, 1, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0xF4, 0x65, 0, 0, 0xCE, 6, 0, 0]);
        assert!(b[0x94..].starts_with(b"ge_release\0") && b[0x194..].starts_with(b"26100.1.amd64fre"));
        assert!(b[0x214..].starts_with(b"240331-1435\0") && b[0x22E..].starts_with(b"amd64fre\0"));
    }

    #[test]
    fn logical_processors() {
        let b = super::logical_processors(3, &[super::Cache { level: 2, kind: 0, size: 1 << 20, ways: 8, line: 64, shared: 2 }]).0;
        assert_eq!(b.len(), 32 * 7);
        // What each record is about, and the processors of the last.
        assert_eq!([0, 2, 3, 4, 5, 6].map(|i| (b[32 * i + 8], b[32 * i])), [(0, 1), (0, 4), (2, 3), (2, 4), (1, 7), (3, 7)]);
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

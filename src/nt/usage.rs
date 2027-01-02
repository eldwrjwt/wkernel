//! Time and memory that processes and threads have used, as the host counts them.
use super::Blob;
use crate::{
    kernel::{Process, Thread},
    ob::tables,
};
use std::sync::atomic::{AtomicU64, Ordering::*};

/// Times are in units of 100 ns, sizes in bytes.
#[derive(Default, Debug, PartialEq, Clone, Copy)]
pub struct Usage {
    pub kernel: u64,
    pub user: u64,
    pub faults: u32,
}

/// What of a process is in memory now, and the most that ever was.
#[derive(Default, Debug, PartialEq, Clone, Copy)]
pub struct Resident {
    pub now: u64,
    pub most: u64,
    /// That which no other process has.
    pub private: u64,
}

/// What a call to a device is counted as.
#[derive(Clone, Copy)]
pub enum Transfer {
    Read,
    Write,
    Other,
}
/// Of each kind how many there were, and then how many bytes.
#[derive(Default)]
pub struct Transfers([AtomicU64; 6]);
impl Transfers {
    pub fn count(&self, kind: Transfer, bytes: u64) {
        self.0[kind as usize].fetch_add(1, Relaxed);
        self.0[kind as usize + 3].fetch_add(bytes, Relaxed);
    }
    pub fn add(&self, more: [u64; 6]) {
        self.0.iter().zip(more).for_each(|(all, n)| _ = all.fetch_add(n, Relaxed));
    }
    pub fn now(&self) -> [u64; 6] {
        self.0.each_ref().map(|n| n.load(Relaxed))
    }
}
/// Of all processes since the start.
pub fn all_transfers() -> [u64; 6] {
    let t = tables();
    let gone = crate::kernel::kernel().transferred.now();
    t.processes.values().map(|p| p.transfers.now()).fold(gone, |a, n| std::array::from_fn(|i| a[i] + n[i]))
}
/// IO_COUNTERS
pub fn transfers(n: [u64; 6]) -> Blob {
    n.into_iter().fold(Blob::default(), Blob::q)
}

/// From the line in `/proc/PID/stat`, whose times are in ticks.
fn parse(line: &str, tick: u64) -> Option<Usage> {
    // The name in parentheses may have anything in it.
    let f: Vec<&str> = line.rsplit_once(')')?.1.split_whitespace().collect();
    // The first one after the name is the third.
    let n = |i: usize| f.get(i - 3)?.parse::<u64>().ok();
    Some(Usage {
        user: n(14)? * tick,
        kernel: n(15)? * tick,
        faults: (n(10)? + n(12)?) as u32,
    })
}

/// From `/proc/PID/status`. What is shared is part of it only as far as the process has views, whose
/// size is given: the rest is this kernel's own memory, which NT does not count for any process.
fn resident(text: &str, views: u64) -> Option<Resident> {
    let n = |name| super::sysinfo::host_memory(text, name);
    let all = n("VmRSS")?;
    let foreign = n("RssShmem")?.saturating_sub(views);
    let now = all.saturating_sub(foreign);
    Some(Resident { now, most: n("VmHWM")?.saturating_sub(foreign).max(now), private: n("RssAnon")? })
}
pub fn in_memory(p: &Process) -> Resident {
    let (host, views) = (p.host.load(Acquire), p.vm.lock().sizes.views);
    let text = if host == 0 { None } else { std::fs::read_to_string(format!("/proc/{host}/status")).ok() };
    text.and_then(|t| resident(&t, views)).unwrap_or_default()
}

/// The host's tick in units of 100 ns.
fn tick() -> u64 {
    10_000_000 / unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64
}
fn read(path: &str) -> Usage {
    std::fs::read_to_string(path).ok().and_then(|s| parse(&s, tick())).unwrap_or_default()
}

pub fn of_process(p: &Process) -> Usage {
    match p.host.load(Acquire) {
        0 => {
            let [_, kernel, user] = *p.used.lock();
            Usage { kernel, user, ..Default::default() }
        }
        host => read(&format!("/proc/{host}/stat")),
    }
}
pub fn of_thread(t: &Thread) -> Usage {
    let host = tables().processes.get(&t.pid).map_or(0, |p| p.host.load(Acquire));
    in_process(t, host)
}
/// Kernel and user time of a thread, for the list. What was last read is right as long as its
/// process has not run since.
fn times_of(t: &Thread, host: u32, idle: bool) -> [u64; 2] {
    if let (true, Some(known)) = (idle, *t.counted.lock()) {
        return known;
    }
    let u = in_process(t, host);
    // Another thread may have read later and be ahead.
    let mut c = t.counted.lock();
    let [kernel, user] = c.unwrap_or_default();
    *c.insert([kernel.max(u.kernel), user.max(u.user)])
}
fn in_process(t: &Thread, host: u32) -> Usage {
    if t.exit.load(Acquire) != crate::kernel::RUNNING || host == 0 {
        let [_, kernel, user] = *t.used.lock();
        return Usage { kernel, user, ..Default::default() };
    }
    read(&format!("/proc/{host}/task/{}/stat", t.host.load(Acquire)))
}

/// Exit time, kernel and user time.
pub fn at_end(u: &libc::rusage) -> [u64; 3] {
    let time = |t: libc::timeval| t.tv_sec as u64 * 10_000_000 + t.tv_usec as u64 * 10;
    [crate::fs::nt_time(std::time::SystemTime::now()), time(u.ru_stime), time(u.ru_utime)]
}

/// How a processor has spent its time, in units of 100 ns.
#[derive(Default, Debug, PartialEq, Clone, Copy)]
pub struct Times {
    pub idle: u64,
    pub user: u64,
    /// With the two below.
    pub kernel: u64,
    /// The part of `user` at low priority.
    pub low: u64,
    pub interrupt: u64,
    pub deferred: u64,
}

/// What the host has done since its start, of which this system's part is not known.
#[derive(Default, Debug, PartialEq, Clone, Copy)]
pub struct Work {
    pub switches: u64,
    pub faults: u64,
}
pub fn work() -> Work {
    let of = |path, name| std::fs::read_to_string(path).ok().and_then(|t| counted(&t, name)).unwrap_or_default();
    Work { switches: of("/proc/stat", "ctxt"), faults: of("/proc/vmstat", "pgfault") }
}
/// The number after a name at the start of a line.
fn counted(text: &str, name: &str) -> Option<u64> {
    text.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.split(' ').next()?.parse().ok())
}

/// What each processor was busy with besides programs.
#[derive(Default, Debug, PartialEq, Clone, Copy)]
pub struct Events {
    pub interrupts: u64,
    pub deferred: u64,
    /// How often something else began to run.
    pub switches: u64,
}
/// The sums of the columns in `/proc/interrupts` and `/proc/softirqs`, which a line of names begins.
fn columns(text: &str) -> Vec<u64> {
    let mut lines = text.lines();
    let mut sums = vec![0; lines.next().map_or(0, |l| l.split_whitespace().count())];
    for l in lines {
        let numbers = l.split_whitespace().skip(1).map_while(|v| v.parse::<u64>().ok());
        sums.iter_mut().zip(numbers).for_each(|(s, n)| *s += n);
    }
    sums
}
/// From `/proc/schedstat`: the last number of a processor is what has had a turn on it.
fn turns(text: &str) -> Vec<u64> {
    let of = |l: &str| l.starts_with("cpu").then(|| l.split_whitespace().last()?.parse().ok()).flatten();
    text.lines().filter_map(of).collect()
}
/// As many as the guest has.
pub fn events() -> Vec<Events> {
    let read = |path| std::fs::read_to_string(path).unwrap_or_default();
    let (i, d, s) = (columns(&read("/proc/interrupts")), columns(&read("/proc/softirqs")), turns(&read("/proc/schedstat")));
    let at = |v: &[u64], n: usize| v.get(n).copied().unwrap_or_default();
    let of = |n| Events { interrupts: at(&i, n), deferred: at(&d, n), switches: at(&s, n) };
    (0..super::sysinfo::processors() as usize).map(of).collect()
}

/// From the lines of the processors in `/proc/stat`, whose times are in ticks.
fn times(text: &str, tick: u64) -> Vec<Times> {
    let line = |l: &str| {
        // User, nice, system, idle, waiting for a disk, interrupts, deferred.
        let f: Vec<u64> = l.split_whitespace().skip(1).map_while(|v| v.parse().ok()).map(|v: u64| v * tick).collect();
        let &[user, low, system, idle, disk, interrupt, deferred, ..] = &f[..] else { return None };
        let kernel = system + interrupt + deferred;
        Some(Times { idle: idle + disk, user: user + low, kernel, low, interrupt, deferred })
    };
    // The first line is the sum of all.
    text.lines().skip(1).take_while(|l| l.starts_with("cpu")).filter_map(line).collect()
}

/// As many as the guest has.
pub fn of_processors() -> Vec<Times> {
    let mut v = std::fs::read_to_string("/proc/stat").map_or(vec![], |s| times(&s, tick()));
    v.resize(super::sysinfo::processors() as usize, Times::default());
    v
}

/// The nominal speed of the processors. The one of the moment, which the host tells, goes up and
/// down with what there is to do.
pub fn megahertz() -> u32 {
    static SPEED: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *SPEED.get_or_init(|| {
        if let Some(n) = crate::arch::nominal_megahertz() {
            return n;
        }
        let text = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        let line = text.lines().find(|l| l.starts_with("cpu MHz"));
        let value = line.and_then(|l| l.split_once(':')?.1.trim().parse::<f64>().ok());
        value.map_or(2000, |v| v as u32)
    })
}

/// Processor time in nanoseconds, which here are the cycles that are counted.
pub fn cycles(host: u32, thread: bool) -> u64 {
    // The host makes the clock of a process or thread from its number and its kind.
    const SCHEDULED: i32 = 2;
    let clock = !(host as i32) << 3 | SCHEDULED | i32::from(thread) << 2;
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    if host == 0 || unsafe { libc::clock_gettime(clock, &mut t) } != 0 {
        return 0;
    }
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

/// VM_COUNTERS_EX2, which starts with its older forms. Nobody is charged for pools, and shared memory
/// is charged to nobody.
pub fn memory(p: &Process, faults: u32, r: &Resident) -> Blob {
    let s = p.vm.lock().sizes;
    let b = Blob::default().q(s.most_space).q(s.space).d(faults).d(0).q(r.most).q(r.now).zero(32);
    b.q(s.charged).q(s.most_charged).q(s.charged).q(r.private).q(0)
}

/// SYSTEM_PROCESS_INFORMATION for every process, with its threads. Names are to be at `buf`.
/// To read a file of the host for each thread takes long, and most processes sleep: the clock of a
/// process, which is quick to read, tells whether it has run since the last time.
pub fn list(buf: u64, extended: bool) -> Blob {
    let (processes, mut threads) = {
        let mut t = tables();
        let all: Vec<_> = t.processes.values().cloned().collect();
        let all: Vec<_> = all.into_iter().map(|p| (t.count(p.pid), p)).collect();
        (all, t.threads.values().cloned().collect::<Vec<_>>())
    };
    threads.sort_by_key(|t| (t.pid, t.tid));
    let up = crate::kernel::uptime() / 10_000;
    // The idle process comes first and has no name.
    let mut out = Blob::default().d(0x100).zero(0xFC);
    for (handles, p) in processes {
        let host = p.host.load(Acquire);
        // Before the times, so that what it runs from now on shows the next time.
        let clock = cycles(host, false);
        let (then, known, there) = *p.counted.lock();
        let idle = clock != 0 && clock == then;
        let (u, r) = if idle { (known, there) } else { (of_process(&p), in_memory(&p)) };
        let own = &threads[threads.partition_point(|t| t.pid < p.pid)..threads.partition_point(|t| t.pid <= p.pid)];
        let name = if p.pid == 4 { "System" } else { p.path.rsplit('\\').next().unwrap_or_default() };
        let start = out.0.len();
        let size = own.len() * if extended { 0x88 } else { 0x50 };
        let n = name.encode_utf16().count() as u16 * 2;
        let mut b = Blob::default().d(0).d(own.len() as u32).q(r.private).d(0).d(own.len() as u32);
        b = b.q(clock).q(p.started).q(u.user).q(u.kernel);
        b = b.w(n).w(n + 2).d(0).q(buf + (start + 0x100 + size) as u64).d(8).d(0);
        b = b.q(p.pid.into()).q(p.parent.into()).d(handles).d(p.session.load(Relaxed)).q(0);
        b.0.extend(&memory(&p, u.faults, &r).0[..96]);
        b.0.extend(transfers(p.transfers.now()).0);
        for t in own {
            let ([kernel, user], level) = (times_of(t, host, idle), (8 + t.priority.load(Relaxed)).max(1) as u32);
            b = b.q(kernel).q(user).q(t.started).d(up as u32).d(0).q(t.entry);
            // It waits for something in user mode.
            b = b.q(t.pid.into()).q(t.tid.into()).d(level).d(level).d(0).d(5).d(6).d(0);
            if extended {
                b = b.q(0).q(0).q(t.entry).q(t.teb).zero(24);
            }
        }
        *p.counted.lock() = (clock, u, r);
        b = b.wide(name).w(0);
        b.0.resize(b.0.len().next_multiple_of(8), 0);
        let next = b.0.len() as u32;
        b.0[..4].copy_from_slice(&next.to_le_bytes());
        out.0.extend(b.0);
    }
    // The last one has no next.
    let mut last = 0;
    loop {
        let next = u32::from_le_bytes(out.0[last..last + 4].try_into().unwrap()) as usize;
        if last + next >= out.0.len() {
            break;
        }
        last += next;
    }
    out.0[last..last + 4].fill(0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn times_of_processors() {
        let v = times("cpu  9 9 9 9 9 9 9 0 0 0\ncpu0 1 2 3 4 5 6 7 0 0 0\ncpu1 x\nintr 5 1", 10);
        assert_eq!(v, [Times { idle: 90, user: 30, kernel: 160, low: 20, interrupt: 60, deferred: 70 }]);
    }
    #[test]
    fn counts_of_the_host() {
        assert_eq!(counted("cpu 1\nctxt 77\nctxtx 5", "ctxt"), Some(77));
        assert_eq!((counted("ctxtx 5", "ctxt"), counted("pgfault 12\n", "pgfault")), (None, Some(12)));
        assert_eq!(columns("  CPU0 CPU1\n 0: 1 2 IO-APIC 7 edge\nERR: 5\nLOC: 10 20 Local 3\n"), [16, 22]);
        assert_eq!((columns(""), turns("version 15\ncpu0 0 0 8 9\ndomain0 ff 1\ncpu1 0 0 1 4\n")), (vec![], vec![9, 4]));
    }
    #[test]
    fn host_line() {
        let l = "12 (a) b) S 1 2 3 4 5 6 100 7 20 8 30 40 9 9 20 0 3 0 555 8192 2 18446744073709551615 1";
        let u = parse(l, 100_000).unwrap();
        assert_eq!(u, Usage { user: 3_000_000, kernel: 4_000_000, faults: 120 });
        assert_eq!(parse("1 (x", 1), None);
    }
    #[test]
    fn memory_of_the_kernel_is_not_the_process_s() {
        let text = "VmHWM:\t  900 kB\nVmRSS:\t  800 kB\nRssAnon:\t  100 kB\nRssFile:\t  200 kB\nRssShmem:\t  500 kB\n";
        let of = |views| resident(text, views).map(|r| [r.now >> 10, r.most >> 10, r.private >> 10]);
        assert_eq!(of(0), Some([300, 400, 100]));
        assert_eq!(of(50 << 10), Some([350, 450, 100]));
        assert_eq!(of(1 << 30), Some([800, 900, 100]));
        assert_eq!(resident("Name: x", 0), None);
    }
    #[test]
    fn clock_of_this_thread() {
        assert!(cycles(crate::lock::host_tid(), true) > 0 && cycles(std::process::id(), false) > 0);
    }
}

//! Makes the first process: what the NT kernel puts into a new address space before the
//! first user-mode instruction runs.
use crate::{
    Options, arch, catalog, fs::{self, Host},
    kernel::{self, Plan, kernel, me, uptime},
    nt::{
        self,
        section::{self, Image},
        thread,
    },
    ob::{self, File, Object, tables},
    pe::Pe,
    status::*,
    vm::{self, *},
};
use std::{
    collections::HashMap,
    convert::Infallible,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::FileExt,
    },
    path::Path,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::*},
    },
};

pub const SHARED_DATA: u64 = 0x7FFE_0000;
pub const BUILD: u32 = 26100;
pub const ACTIVE_CONSOLE: u64 = 0x2D8;
const NTDLL: &str = r"\??\C:\Windows\System32\ntdll.dll";

/// ntdll and where its exports are. Set before the first fork, and only read afterwards.
static SYSTEM: OnceLock<(Arc<Image>, HashMap<String, u32>)> = OnceLock::new();

pub fn ntdll_export(name: &str) -> Option<u64> {
    let rva = if nt::hybrid::here() { nt::hybrid::ntdll_export(name)? } else { *SYSTEM.get()?.1.get(name)? };
    Some(me().ntdll.load(Relaxed) + u64::from(rva))
}

/// Programs start at their entry point, and ntdll has no part in it.
static BARE: AtomicBool = AtomicBool::new(false);
pub fn bare() -> bool {
    BARE.load(Relaxed)
}
/// Whether there is no ntdll at all.
pub fn alone() -> bool {
    SYSTEM.get().is_none()
}

/// What is needed before there is a process: the system call table and the shared page.
pub fn prepare() -> Result<()> {
    crate::gpu::look();
    if bare() && !fs::resolve(NTDLL).is_ok_and(|f| f.exists()) {
        say!("wkernel: no ntdll.dll in {}: only the system calls of wkernel's own test program are known", fs::root().display());
        nt::init_alone();
        return shared_data();
    }
    let image = section::image(&fs::resolve(NTDLL)?)?;
    let file = fs::resolve(NTDLL)?.read().map_err(|_| OBJECT_NAME_NOT_FOUND)?;
    let mem = image.pe.layout(&file, image.pe.base)?;
    nt::init(&image.pe, &mem)?;
    crate::win32k::init()?;
    crate::gpu::looked();
    crate::km::init()?;
    let _ = SYSTEM.set((image.clone(), image.pe.exports(&mem)?.into_iter().collect()));
    nt::narrow::prepare();
    nt::hybrid::prepare(&image, &file)?;
    shared_data()?;
    nt::etw::at_boot();
    Ok(())
}

/// Names an address as module!export+offset, for diagnostics.
pub fn symbol(addr: u64) -> String {
    if let Some(d) = crate::km::image::at(addr) {
        return format!("{addr:#x} {}", d.symbol(addr));
    }
    let found = {
        let vm = kernel::vm();
        vm.region(addr).filter(|r| r.1.kind == MEM_IMAGE).map(|(b, r)| (b, r.size, r.file.clone()))
    };
    let Some((base, size, Some(file))) = found else { return format!("{addr:#x}") };
    let name = file.rsplit('\\').next().unwrap_or(&file).to_string();
    let rva = (addr - base) as u32;
    let mem = unsafe { std::slice::from_raw_parts(base as *const u8, size as usize) };
    let exports = Pe::parse(mem).and_then(|p| p.exports(mem)).unwrap_or_default();
    match exports.iter().filter(|e| e.1 <= rva).max_by_key(|e| e.1) {
        Some((n, r)) => format!("{addr:#x} {name}+{rva:#x} {n}+{:#x}", rva - r),
        None => format!("{addr:#x} {name}+{rva:#x}"),
    }
}

/// Whether an address is in ntdll.
pub fn in_ntdll(addr: u64) -> bool {
    let vm = kernel::vm();
    vm.region(addr).is_some_and(|r| r.1.file.as_deref().is_some_and(|f| f.ends_with("ntdll.dll")))
}

/// Whether `a` is in code of an image of this process, after a call.
pub fn returns_to(a: u64) -> bool {
    let vm = kernel::vm();
    let code = |a| vm.query(a).is_ok_and(|i| i.kind == MEM_IMAGE && i.protect & 0xF0 != 0);
    a > 8 && code(a) && code(a - 8) && arch::follows_call(a)
}

/// Traces the likely callers of a system call: what on the stack follows a call instruction.
pub fn trace_callers(sp: u64) {
    if crate::log::trace() {
        callers(sp).take(150).for_each(|a| note!("  from {}", symbol(a)));
    }
}
/// What looks like the addresses that calls return to, from `sp` up to the stack's end.
pub fn callers(sp: u64) -> impl Iterator<Item = u64> {
    let end = kernel::vm().query(sp).map_or(sp, |i| i.base + i.size);
    let narrow = crate::nt::narrow::is_stack(sp);
    let word = move |p| unsafe { if narrow { vm::read::<u32>(p).into() } else { arch::return_address(vm::read(p)) } };
    let words = (sp..end.saturating_sub(7)).step_by(if narrow { 4 } else { 8 }).map(word);
    words.filter(|a| returns_to(*a))
}

/// Maps a table that many processes have, a file of System32, read-only.
pub fn map_nls(name: &str) -> Result<(u64, u64)> {
    let path = format!(r"\??\C:\Windows\System32\{name}");
    map_table(&path, || {
        let f = fs::resolve(&path)?.open().map_err(|_| OBJECT_NAME_NOT_FOUND)?;
        let size = f.metadata().map_err(|_| ACCESS_DENIED)?.len();
        Ok((f.into(), size))
    })
}
/// The descriptor and size of each of these that was needed so far stay, as the sections do in NT.
pub type Tables = crate::lock::Mutex<HashMap<String, (OwnedFd, u64)>>;
/// The path is empty for what is no file.
fn map_table(path: &str, open: impl FnOnce() -> Result<(OwnedFd, u64)>) -> Result<(u64, u64)> {
    let mut all = kernel().tables.lock();
    if !all.contains_key(path) {
        all.insert(path.into(), open()?);
    }
    let (fd, size) = &all[path];
    let len = align_up(*size, PAGE);
    let mut vm = kernel::vm();
    let base = vm.reserve(0, len, PAGE_READONLY, MEM_MAPPED, u64::MAX, 0)?;
    vm.map_file(base, len, fd.as_raw_fd(), 0, PAGE_READONLY)?;
    if !path.is_empty() {
        vm.set_file(base, path.into());
    }
    Ok((base, *size))
}

fn std_handles() -> Result<()> {
    for (fd, n) in [(0, "In"), (1, "Out"), (2, "Err")] {
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 100) };
        if dup < 0 {
            return Err(host_error());
        }
        let f = File {
            fd: unsafe { OwnedFd::from_raw_fd(dup) }.into(),
            path: format!(r"\Device\NamedPipe\Std{n}"),
            host: Host::open_as(dup),
            dir: false,
            pos: Default::default(),
            append: false,
            shared: true,
            listing: Default::default(),
            watcher: Default::default(),
            doomed: 0.into(),
            writer: None,
            share: Default::default(),
            io: Default::default(),
        };
        ob::create(Object::File(f.into()), None, 0x12_019F);
    }
    Ok(())
}

/// The host path and NT path of the program.
fn locate(program: &str) -> Result<(Host, String)> {
    if program.as_bytes().get(1) == Some(&b':') {
        let nt = format!(r"\??\{}", program.replace('/', "\\"));
        return Ok((fs::resolve(&nt)?, nt));
    }
    let host = Path::new(program);
    let name = host.file_name().and_then(|n| n.to_str()).ok_or(OBJECT_NAME_INVALID)?;
    let nt = format!(r"\??\C:\{name}");
    // A mere name that is not in this directory is one in the root.
    let host = if name == program && !host.exists() { fs::resolve(&nt)? } else { Host::named(host) };
    Ok((host, nt))
}

/// KUSER_SHARED_DATA: read-only for the guest, kept up to date through a second mapping.
fn shared_data() -> Result<()> {
    let fd = section::memfd(PAGE)?;
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            PAGE as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd.as_raw_fd(),
            0,
        )
    };
    if page == libc::MAP_FAILED {
        return Err(NO_MEMORY);
    }
    let page = page as u64;
    let root: Vec<u16> = r"C:\Windows".encode_utf16().collect();
    unsafe {
        vm::write(page + 0x04, 0x0FA0_0000u32);
        vm::write(page + 0x2C, [arch::MACHINE; 2]);
        for (i, c) in root.iter().enumerate() {
            vm::write(page + 0x30 + 2 * i as u64, *c);
        }
        vm::write(page + 0x260, BUILD);
        // The kind of product and its suites, and that they are valid.
        let (kind, suites) = nt::licence::product();
        vm::write(page + 0x264, kind);
        vm::write(page + 0x2D0, suites);
        // CyclesPerYield: contended spin locks divide by it.
        vm::write(page + 0x2D6, 140u16);
        vm::write(page + 0x268, 1u8);
        vm::write(page + 0x26A, arch::PROCESSOR_ARCHITECTURE);
        vm::write(page + 0x26C, [10u32, 0]);
        for f in arch::processor_features() {
            vm::write(page + 0x274 + f as u64, 1u8);
        }
        // The session at the console is that of the user.
        vm::write(page + ACTIVE_CONSOLE, 1u32);
        // NXSupportPolicy: always on, as pages of data cannot be executed by any process.
        vm::write(page + 0x2D5, 1u8);
        // ComPlusPackage: not known here, so that readers look in the registry.
        vm::write(page + 0x2E0, u32::MAX);
        let pages = nt::sysinfo::memory_pages();
        vm::write(page + 0x2E8, pages.min(u32::MAX.into()) as u32);
        vm::write(page + 0x310, pages);
        // The flag of systems that can have several sessions, as all but the smallest editions:
        // programs and drivers choose names of objects by it. And what administrators are to be
        // asked for.
        vm::write(page + 0x2F0, 0x100 | nt::registry::approval());
        // The performance counter has the unit of the clocks. Time since a tick is counted as
        // (counter << shift) * increment >> 64, with both for the system and the interrupt time.
        vm::write(page + 0x300, 10_000_000u64);
        vm::write(page + 0x358, [1u64 << 63; 2]);
        vm::write(page + 0x368, [1u8; 2]);
        vm::write(page + 0x330, 0x7C5A_91E3u32);
        // UnparkedProcessorCount
        vm::write(page + 0x36A, nt::sysinfo::processors() as u16);
        vm::write(page + 0x3C0, nt::sysinfo::processors());
        vm::write(page + 0x3C4, 1u8);
        vm::write(page + (arch::ENTRY_SLOT - SHARED_DATA), arch::entry());
    }
    let _ = kernel().shared.set((fd, page));
    tick();
    Ok(())
}

/// Writes a KSYSTEM_TIME. Some readers compare both high parts, others read the first two parts
/// at once and would find a time that is minutes off if these were written one by one.
///
/// # Safety
/// `at` is in the kernel's mapping of the shared page.
unsafe fn put_time(at: u64, v: u64) {
    unsafe {
        vm::write(at + 8, (v >> 32) as u32);
        std::sync::atomic::fence(Release);
        arch::write_at_once(at, v);
    }
}

/// When the clocks change next, in the shared page.
const ZONE_UNTIL: u64 = 0x3D0;

/// Writes what holds of the time zone at a time, and until when.
pub fn set_zone(now: u64) {
    let Some(&(_, page)) = kernel().shared.get() else { return };
    let z = nt::zone::at(now);
    // TimeZoneBiasStamp: readers wait while it is odd, and read again if it has changed.
    let stamp = unsafe { &*((page + 0x25C) as *const AtomicU32) };
    while stamp.try_update(Acquire, Relaxed, |n| (n & 1 == 0).then(|| n.wrapping_add(1))).is_err() {
        std::hint::spin_loop();
    }
    std::sync::atomic::fence(Release);
    unsafe {
        put_time(page + 0x20, z.bias as u64);
        vm::write(page + 0x240, z.id);
        vm::write(page + 0x3C8, z.from);
        vm::write(page + ZONE_UNTIL, z.until);
    }
    stamp.fetch_add(1, Release);
}

/// The time since the start and the time of day. The host adjusts the rate of both clocks alike,
/// so that what is between them stays, unless someone sets the time. It is only taken anew
/// then, since reading one after the other errs a little each time, and time would go back.
fn both_clocks(known: &mut u64) -> (u64, u64) {
    // In units of 100 ns.
    const ERROR: u64 = 10;
    let up = uptime();
    let between = fs::nt_time(std::time::SystemTime::now()) - up;
    if *known == 0 || uptime() - up <= ERROR && between.abs_diff(*known) > 2 * ERROR {
        *known = between;
    }
    (up, up + *known)
}

/// The time of day in the shared page: a guest that reads it there and asks for it elsewhere must
/// not see it go back.
pub fn time_of_day() -> u64 {
    let Some(&(_, page)) = kernel().shared.get() else { return fs::nt_time(std::time::SystemTime::now()) };
    let _known = kernel().clocks.lock();
    unsafe { vm::read::<u32>(page + 0x14) as u64 | (vm::read::<u32>(page + 0x18) as u64) << 32 }
}

/// Brings the clocks in the shared page up to date.
pub fn tick() {
    let Some(&(_, page)) = kernel().shared.get() else { return };
    let mut known = kernel().clocks.lock();
    let (up, now) = both_clocks(&mut known);
    let put = |at, v| unsafe { put_time(page + at, v) };
    // TimeUpdateLock: odd while the clocks and what the counter was then do not fit together.
    let lock = unsafe { &*((page + 0x340) as *const AtomicU64) };
    // Whoever wrote last may have died over it.
    let n = lock.load(Relaxed) & !1;
    lock.store(n + 1, Relaxed);
    std::sync::atomic::fence(Release);
    put(0x08, up);
    put(0x14, now);
    for at in [0x348, 0x350] {
        unsafe { ((page + at) as *mut u64).write_volatile(up) };
    }
    put(0x320, up / u64::from(crate::tick::COARSEST));
    lock.store(n + 2, Release);
    drop(known);
    // Before the first time that is zero.
    if now >= unsafe { vm::read(page + ZONE_UNTIL) } {
        set_zone(now);
    }
}

fn environment() -> Vec<u16> {
    let cpus = nt::sysinfo::processors().to_string();
    let vars = [
        ("ComSpec", r"C:\Windows\System32\cmd.exe"),
        ("NUMBER_OF_PROCESSORS", &cpus),
        ("OS", "Windows_NT"),
        ("Path", r"C:\Windows\System32;C:\Windows"),
        ("PATHEXT", ".COM;.EXE;.BAT;.CMD"),
        ("PROCESSOR_ARCHITECTURE", arch::PROCESSOR_ARCHITECTURE_NAME),
        ("SystemDrive", "C:"),
        ("SystemRoot", r"C:\Windows"),
        ("TEMP", r"C:\Windows\Temp"),
        ("TMP", r"C:\Windows\Temp"),
        ("windir", r"C:\Windows"),
    ];
    const NAME: &str = r"\Registry\Machine\System\CurrentControlSet\Control\ComputerName\ComputerName";
    let name = nt::registry::text(NAME, "ComputerName");
    let mut e: Vec<u16> = vec![];
    // Programs such as shutdown.exe do not run without the last one.
    for (k, v) in vars.into_iter().chain(name.as_deref().map(|n| ("COMPUTERNAME", n))) {
        e.extend(format!("{k}={v}\0").encode_utf16());
    }
    e.push(0);
    e
}

/// Quotes an argument the way the C runtime parses it.
fn quote(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) { a.into() } else { format!("\"{}\"", a.replace('"', "\\\"")) }
}

/// RTL_USER_PROCESS_PARAMETERS, with its strings behind it.
fn parameters(exe: &str, args: &[String]) -> Result<u64> {
    const SIZE: usize = 0x448;
    let dos = exe.trim_start_matches(r"\??\");
    let line = std::iter::once(quote(dos)).chain(args.iter().cloned()).collect::<Vec<_>>().join(" ");
    let env = environment();
    let strings = [
        // Offset, text, capacity in bytes if more than the text.
        (0x38, r"C:\", 0x208),
        (0x50, "", 0),
        (0x60, dos, 0),
        (0x70, line.as_str(), 0),
        (0xB0, dos, 0),
        (0xC0, r"WinSta0\Default", 0),
        (0xD0, "", 0),
        (0xE0, "", 0),
    ];
    let total = SIZE + env.len() * 2 + strings.iter().map(|s| s.1.len() * 2 + s.2 + 16).sum::<usize>();
    let base = kernel::vm().alloc(0, total as u64, PAGE_READWRITE)?;
    let mut at = base + SIZE as u64;
    let mut store = |w: &[u16], room: usize| {
        let p = at;
        unsafe { std::ptr::copy_nonoverlapping(w.as_ptr(), p as *mut u16, w.len()) };
        at = align_up(at + room.max(w.len() * 2) as u64, 8);
        p
    };
    unsafe {
        vm::write(base, [align_up(total as u64, PAGE) as u32, SIZE as u32]);
        // Normalised: the strings are pointers, not offsets.
        vm::write(base + 0x08, 1u32);
        // No console.
        vm::write(base + 0x10, u64::MAX);
        vm::write(base + 0x20, [4u64, 8, 12]);
        for (off, text, room) in strings {
            let mut w: Vec<u16> = text.encode_utf16().collect();
            let n = w.len() as u16 * 2;
            w.push(0);
            let p = store(&w, room);
            vm::write(base + off, [n, if room == 0 { n + 2 } else { room as u16 }]);
            vm::write(base + off + 8, p);
        }
        let p = store(&env, 0);
        // ntdll moves this many bytes to its heap; the environment goes on its own.
        vm::write(base + 0x04, (p - base) as u32);
        vm::write(base + 0x80, p);
        vm::write(base + 0x3F0, env.len() as u64 * 2);
        // One loader thread: no worker pool is needed to load DLLs.
        vm::write(base + 0x40C, 1u32);
    }
    Ok(base)
}

/// The API set schema is a section of a DLL that is never loaded as such.
pub fn api_sets() -> Result<Vec<u8>> {
    let host = fs::resolve(r"\??\C:\Windows\System32\apisetschema.dll")?;
    let file = host.read().map_err(|_| OBJECT_NAME_NOT_FOUND)?;
    let pe = Pe::parse(&file)?;
    let s = pe.sections.iter().find(|s| s.name == ".apiset").ok_or(INVALID_IMAGE_FORMAT)?;
    Ok(file.get(s.raw as usize..(s.raw + s.raw_size) as usize).ok_or(INVALID_IMAGE_FORMAT)?.to_vec())
}

fn map_api_sets() -> Result<u64> {
    let at = map_table("", || {
        let data = api_sets()?;
        let fd = section::memfd(align_up(data.len() as u64, PAGE))?;
        let file = std::fs::File::from(fd);
        file.write_all_at(&data, 0).map_err(|_| NO_MEMORY)?;
        Ok((file.into(), data.len() as u64))
    })?;
    Ok(at.0)
}

fn new_peb(image: u64, pe: &Pe, params: u64) -> Result<u64> {
    // The second page is for that of 32 bits.
    let peb = kernel::vm().alloc(0, if nt::narrow::here() { 2 * PAGE } else { PAGE }, PAGE_READWRITE)?;
    unsafe {
        // The bit field: relocated image, protected process, and whether that is the light form,
        // packaged, in an app container. kernelbase answers from here whether there is one.
        // user32 tells win32k what it finds here, which refuses a process that is wrong.
        let protected = match me().protection & 7 {
            0 => 0,
            1 => 0x42,
            _ => 0x02,
        };
        let token = me().token.lock().clone();
        let packaged = u8::from(nt::claims::app(&token.state.lock().claims).is_some());
        let confined = u8::from(token.package.is_some());
        vm::write(peb + 0x03, u8::from(image != pe.base) << 2 | protected | packaged << 4 | confined << 5);
        vm::write(peb + 0x08, u64::MAX);
        vm::write(peb + 0x10, image);
        vm::write(peb + 0x20, params);
        if !alone() {
            vm::write(peb + 0x68, map_api_sets()?);
            for (off, n) in [(0xA0, "C_1252.NLS"), (0xA8, "C_437.NLS"), (0xB0, "l_intl.nls")] {
                vm::write(peb + off, map_nls(n)?.0);
            }
        }
        vm::write(peb + 0xB8, nt::sysinfo::processors());
        vm::write(peb + 0xC0, -25_920_000_000_000i64);
        // Heap segment reserve and commit, decommit thresholds.
        vm::write(peb + 0xC8, [0x10_0000u64, 0x2000, 0x1_0000, 0x1000]);
        // The heap list fills the rest of the page.
        vm::write(peb + 0xEC, ((PAGE - 0x900) / 8) as u32);
        vm::write(peb + 0xF0, peb + 0x900);
        vm::write(peb + 0x118, [10u32, 0, BUILD, 2]);
        vm::write(peb + 0x128, [u32::from(pe.subsystem), pe.subsystem_version.0.into()]);
        vm::write(peb + 0x130, u32::from(pe.subsystem_version.1));
        vm::write(peb + 0x2C0, me().session.load(Relaxed));
    }
    if nt::narrow::here() {
        nt::narrow::fill_peb(peb)?;
    }
    if nt::hybrid::here() {
        nt::hybrid::fill_peb(peb)?;
    }
    Ok(peb)
}

/// Fills the empty address space of a new process. Returns how its first thread starts and
/// the program's entry point.
pub fn populate(plan: Plan) -> Result<(arch::Start, u64)> {
    let p = me();
    {
        let fd = &kernel().shared.get().ok_or(UNSUCCESSFUL)?.0;
        let mut vm = kernel::vm();
        vm.reserve(SHARED_DATA, PAGE, PAGE_READONLY, MEM_PRIVATE, u64::MAX, 0)?;
        vm.map_file(SHARED_DATA, PAGE, fd.as_raw_fd(), 0, PAGE_READONLY)?;
    }
    if plan.system {
        let teb = thread::new_teb(0, (0, 0, 0))?;
        return Ok((arch::Start { pc: 0, sp: 0, args: [0; 2], teb }, 0));
    }
    nt::narrow::begin(&plan.exe)?;
    nt::hybrid::begin(&plan.exe)?;
    let (image, _) = section::map_fresh(&section::image(&plan.host)?, &plan.path)?;
    p.image.store(image, Release);
    if let Some((system, _)) = SYSTEM.get() {
        let (ntdll, _) = section::map_fresh(system, NTDLL)?;
        p.ntdll.store(ntdll, Release);
        if nt::narrow::begun() {
            nt::narrow::map_system((ntdll, &system.pe))?;
        }
    }
    let peb = new_peb(image, &plan.exe, (plan.params)()?)?;
    p.peb.store(peb, Release);
    let entry = image + u64::from(plan.exe.entry);
    let own = nt::narrow::peb(p);
    let first = thread::prepare(peb, entry, if own == 0 { peb } else { own }, (plan.exe.stack_reserve, plan.exe.stack_commit))?;
    // InitialThread, for which the loader puts the start of .NET in the place of the entry point.
    thread::set_flags(first.teb, 0x400);
    Ok((first, entry))
}

/// The object directories the NT kernel makes itself. The rest is made by the session
/// manager, for which `alone` stands in when a program runs without one.
fn namespace(alone: bool) {
    let mut t = tables();
    let mut dirs = vec![
        r"\", r"\??", r"\GLOBAL??", r"\Device", r"\Driver", r"\FileSystem", r"\ObjectTypes",
        r"\KernelObjects", r"\Callback", r"\Security", r"\NLS", r"\ArcName",
        r"\DriverStore", r"\DriverStore\Nodes", r"\UMDFCommunicationPorts",
    ];
    if alone {
        dirs.extend([
            r"\KnownDlls", r"\KnownDlls32", r"\BaseNamedObjects", r"\BaseNamedObjects\Restricted", r"\Windows", r"\RPC Control",
            r"\Sessions", r"\Sessions\0", r"\Sessions\0\BaseNamedObjects", r"\Sessions\0\DosDevices",
        ]);
    }
    for d in dirs {
        t.found(Object::Directory { path: d.into() }, d);
    }
    // The disk that names of files lead to; `fs` opens what is on it.
    t.found(Object::Opaque("Device"), r"\Device\HarddiskVolume1");
    let lasting = fs::VOLUME.replace(r"\??", r"\GLOBAL??");
    let mut links = vec![
        (r"\SystemRoot", r"\Device\HarddiskVolume1\Windows"),
        (r"\DosDevices", r"\??"),
        (r"\??\C:", nt::mount::DEVICE),
        (r"\GLOBAL??\C:", nt::mount::DEVICE),
        (fs::VOLUME, nt::mount::DEVICE),
        (&lasting, nt::mount::DEVICE),
    ];
    if alone {
        links.extend([
            (r"\KnownDlls\KnownDllPath", r"C:\Windows\System32"),
            (r"\KnownDlls32\KnownDllPath", r"C:\Windows\SysWOW64"),
            (r"\BaseNamedObjects\Global", r"\BaseNamedObjects"),
            (r"\BaseNamedObjects\Local", r"\BaseNamedObjects"),
        ]);
    }
    for (from, to) in links {
        t.found(Object::Link { target: to.into() }, from);
    }
    nt::disk::names(&mut t);
    for c in crate::km::callback::OURS {
        t.found(Object::Opaque(crate::km::callback::KIND), c);
    }
    for (port, name) in nt::alpc::services() {
        t.found(Object::Port(port), name);
    }
    // Events of the kernel. Memory is always neither short nor used up.
    for (name, signaled) in [
        (r"\Security\LSA_AUTHENTICATION_INITIALIZED", false),
        // The link tracking service sets it when its port is ready.
        (r"\Security\TRKWKS_EVENT", false),
        (r"\KernelObjects\LowMemoryCondition", false),
        (r"\KernelObjects\HighMemoryCondition", true),
        (r"\KernelObjects\LowPagedPoolCondition", false),
        (r"\KernelObjects\HighPagedPoolCondition", true),
        (r"\KernelObjects\LowNonPagedPoolCondition", false),
        (r"\KernelObjects\HighNonPagedPoolCondition", true),
        (r"\KernelObjects\LowCommitCondition", false),
        (r"\KernelObjects\HighCommitCondition", false),
        (r"\KernelObjects\MaximumCommitCondition", false),
        (r"\KernelObjects\MemoryErrors", false),
        (r"\KernelObjects\SystemErrorPortReady", false),
        (r"\KernelObjects\SuperfetchScenarioNotify", false),
        (r"\KernelObjects\SuperfetchParametersChanged", false),
        (r"\KernelObjects\BootLoaderTraceReady", false),
        (r"\KernelObjects\PhysicalMemoryChange", false),
    ] {
        t.found(Object::Event { manual: true, signaled }, name);
    }
    t.found(Object::Opaque("Partition"), r"\KernelObjects\MemoryPartition0");
}

/// NAME@SECONDS[:SIGNAL], the time counting from when there is a process of that name.
fn kill(what: &str) {
    let (name, when) = what.split_once('@').unwrap_or((what, "0"));
    let (seconds, signal) = when.split_once(':').unwrap_or((when, ""));
    let tail = format!("\\{}", name.to_lowercase());
    let find = || loop {
        let (t, is) = (crate::ob::tables(), |p: &kernel::Process| p.path.to_lowercase().ends_with(&tail));
        // The host's number is there from when it runs until it is gone.
        let found = t.processes.values().find(|p| is(p) && p.host.load(Acquire) != 0).cloned();
        drop(t);
        match found {
            Some(p) => break p,
            None => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    };
    find();
    std::thread::sleep(std::time::Duration::from_secs(seconds.parse().unwrap_or(0)));
    // By now it may be another one.
    let p = find();
    say!("wkernel: ends process {:#x}, {}", p.pid, p.path);
    match (signal.parse(), p.host.load(Acquire)) {
        (Ok(_), 0) => {}
        (Ok(s), host) => _ = unsafe { libc::kill(host as i32, s) },
        _ => _ = nt::process::end(&p, 0xDEAD, true),
    }
}

/// A process that nobody in the guest has started.
fn plan(program: &str, args: Vec<String>, first: bool) -> Result<Plan> {
    let (host, path) = locate(program)?;
    let exe = section::image(&host)?;
    if !nt::narrow::runs(&exe.pe) {
        return Err(INVALID_IMAGE_FORMAT);
    }
    // The session manager starts copies of itself by the name it was given.
    let line = if first { r"\SystemRoot\System32\smss.exe".into() } else { path.clone() };
    // It is a protected process, light, of signer WinTcb.
    let protection = if first { 0x61 } else { 0 };
    Ok(Plan {
        host,
        path,
        exe: exe.pe.clone(),
        file: exe.key(),
        parent: None,
        inherit: false,
        system: false,
        suspended: true,
        session: 0,
        protection,
        token: Arc::new(nt::token::Token::system()).of_process(protection),
        policies: Default::default(),
        params: Box::new(move || {
            std_handles()?;
            parameters(&line, &args)
        }),
    })
}

/// Has Windows shut down, by the program that it has for that; the process.
pub fn shut_down() -> Result<Arc<kernel::Process>> {
    let args = ["/s", "/f", "/t", "0"].map(String::from).to_vec();
    let (p, t) = kernel::spawn(plan(r"C:\Windows\System32\shutdown.exe", args, false)?)?;
    thread::resume(&t);
    Ok(p)
}

pub fn start(o: &Options) -> Result<Infallible> {
    let net = o.net;
    fs::set_root(&o.root.canonicalize().map_err(|_| OBJECT_PATH_NOT_FOUND)?);
    if let Some(c) = &o.changes {
        fs::keep_apart(c).map_err(|e| from_errno(e.raw_os_error().unwrap_or(0))).inspect_err(|_| say!("wkernel: {} cannot take the changes, or is in use", c.display()))?;
    }
    if let Some(f) = &o.files {
        catalog::load(f).inspect_err(|_| say!("wkernel: {} is not a table of files", f.display()))?;
    }
    BARE.store(o.bare, Relaxed);
    let args = o.args.clone();
    let (victim, input) = (o.kill.clone(), o.input.clone());
    let vnc = o.vnc.clone();
    if net {
        nt::adapter::find();
    }
    let own = nt::afd::user_namespace();
    let program = o.program.clone();
    kernel::run(move || {
        crate::nt::afd::prepare(net, own);
        let first = program.to_lowercase().ends_with("smss.exe");
        namespace(!first);
        nt::disk::report();
        nt::pnp::report_processors();
        nt::pnp::report_adapter();
        let plan = plan(&program, args, first)?;
        if crate::km::loaded() {
            crate::km::work::start_system()?;
        }
        if let Some(v) = victim {
            kernel::host_thread(1 << 20, move || kill(&v));
        }
        if let Some(path) = input {
            nt::input::start(path);
        }
        if let Some(at) = vnc {
            crate::vnc::start(&at);
        }
        let (p, t) = kernel::spawn(plan)?;
        thread::resume(&t);
        Ok(p)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The low half starts anew every seven minutes.
    #[test]
    fn nobody_finds_half_a_time() {
        let time = |high: u32| u64::from(high) << 32 | u64::from(!high);
        let fits = move |v: u64| v == time((v >> 32) as u32);
        #[repr(align(16))]
        struct Page([u64; 8]);
        let at = Box::leak(Box::new(Page([0; 8]))).0.as_ptr() as u64 + 0x14;
        let done = &*Box::leak(Box::new(std::sync::atomic::AtomicBool::new(false)));
        let seen = &*Box::leak(Box::new(std::sync::atomic::AtomicU32::new(0)));
        // What is next to it stays.
        unsafe { vm::write(at - 4, 7u32) };
        unsafe { put_time(at, time(0)) };
        let reader = std::thread::spawn(move || {
            let mut wrong = [0; 2];
            while !done.load(Relaxed) {
                // At once, and in parts.
                wrong[0] += i32::from(!fits(unsafe { vm::read(at) }));
                let high: u32 = unsafe { vm::read(at + 4) };
                std::sync::atomic::fence(Acquire);
                let low: u32 = unsafe { vm::read(at) };
                std::sync::atomic::fence(Acquire);
                if high == unsafe { vm::read(at + 8) } {
                    wrong[1] += i32::from(!fits(u64::from(high) << 32 | u64::from(low)));
                    seen.fetch_add(1, Relaxed);
                }
            }
            wrong
        });
        // On a busy host the reader may begin late.
        for i in 0.. {
            unsafe { put_time(at, time(i)) };
            if i > 2_000_000 && (seen.load(Relaxed) > 1000 || reader.is_finished()) {
                break;
            }
        }
        done.store(true, Relaxed);
        assert_eq!(reader.join().unwrap(), [0, 0]);
        assert_eq!(unsafe { vm::read::<[u32; 2]>(at - 8) }, [0, 7]);
    }
}

//! NT system calls. Handlers are registered by name; the numbers come from the guest's own
//! ntdll, since they change with every build of Windows.
pub mod access;
pub mod adapter;
pub mod afd;
mod ancillary;
pub mod device_security;
pub mod file_security;
pub mod security;
pub mod sddl;
pub mod alpc;
pub mod apphive;
pub mod atom;
pub mod caches;
pub mod condrv;
pub mod devquery;
pub mod disk;
pub mod driverdb;
pub mod exception;
pub mod file;
pub mod filters;
pub mod input;
pub mod io;
pub mod memory;
mod message;
pub mod licence;
mod misc;
pub mod mount;
pub mod firewall;
pub mod follow;
pub mod wfp;
pub mod wnf;
pub mod wmi;
pub mod claims;
pub mod cng;
pub mod counterset;
pub mod echo;
pub mod etw;
pub mod hybrid;
pub mod job;
pub mod narrow;
pub mod news;
pub mod rpc;
pub mod nsi;
pub mod firmware;
pub mod keywatch;
pub mod usage;
pub mod uuid;
pub mod pnp;
pub mod policy;
pub mod watch;
pub mod pipe;
pub mod pcw;
pub mod pool;
mod power;
pub mod process;
pub mod quota;
pub mod redirector;
pub mod registry;
pub mod reparse;
pub mod rights;
pub mod section;
pub mod swdevice;
mod sync;
pub use sync::deadline;
pub mod sysinfo;
pub mod thread;
pub mod token;
pub mod unload;
pub mod zone;

use crate::{arch, arch::Frame, guard::boundary, kernel, log, ob, pe::Pe, status::*, vm};
use std::{collections::HashMap, sync::OnceLock};

pub type Handler = fn(&mut Cx) -> Result<Status>;

struct Service {
    name: String,
    handler: Option<Handler>,
}
static SERVICES: OnceLock<Vec<Option<Service>>> = OnceLock::new();

/// A system call in progress.
pub struct Cx<'a> {
    pub frame: &'a mut Frame,
    pub name: &'static str,
    /// The frame has been replaced; there is no status to return.
    pub replaced: bool,
}

impl Cx<'_> {
    pub fn a(&self, i: usize) -> u64 {
        self.frame.arg(i)
    }
    pub fn d(&self, i: usize) -> u32 {
        self.frame.arg(i) as u32
    }
    /// Writes through a pointer argument, if there is one.
    pub fn put<T>(&self, i: usize, v: T) {
        put(self.a(i), v)
    }
    /// The value a pointer argument points to.
    pub fn at<T: Copy>(&self, i: usize) -> Result<T> {
        match self.a(i) {
            0 => Err(ACCESS_VIOLATION),
            p => Ok(unsafe { vm::read(p) }),
        }
    }
}

pub fn put<T>(p: u64, v: T) {
    if p != 0 {
        unsafe { vm::write(p, v) }
    }
}

/// Fills an IO_STATUS_BLOCK. Programs may look at the status without waiting for anything, and then
/// have to find the rest done.
pub fn put_status(iosb: u64, status: Status, info: u64) {
    if iosb != 0 {
        put(iosb + 8, info);
        std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
        put(iosb, u64::from(status));
    }
}

/// Copies an information class's result out, with the length rules most of them share.
pub fn reply(buf: u64, len: u32, ret_len: u64, data: &[u8]) -> Result<Status> {
    put(ret_len, data.len() as u32);
    if (len as usize) < data.len() {
        return Err(INFO_LENGTH_MISMATCH);
    }
    unsafe { vm::store(buf, data) };
    Ok(SUCCESS)
}

/// Builds the little-endian layouts of NT structures.
#[derive(Default)]
pub struct Blob(pub Vec<u8>);
impl Blob {
    pub fn b(mut self, v: u8) -> Self {
        self.0.push(v);
        self
    }
    pub fn w(mut self, v: u16) -> Self {
        self.0.extend(v.to_le_bytes());
        self
    }
    pub fn d(mut self, v: u32) -> Self {
        self.0.extend(v.to_le_bytes());
        self
    }
    pub fn q(mut self, v: u64) -> Self {
        self.0.extend(v.to_le_bytes());
        self
    }
    /// Fills up to where the next member is.
    pub fn at(self, place: usize) -> Self {
        let n = place - self.0.len();
        self.zero(n)
    }
    pub fn zero(mut self, n: usize) -> Self {
        self.0.resize(self.0.len() + n, 0);
        self
    }
    pub fn bytes(mut self, b: &[u8]) -> Self {
        self.0.extend(b);
        self
    }
    pub fn wide(mut self, s: &str) -> Self {
        self.0.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
        self
    }
}

/// The text of a UNICODE_STRING.
pub fn ustr(p: u64) -> String {
    if p == 0 {
        return String::new();
    }
    let (len, buf) = unsafe { (vm::read::<u16>(p) / 2, vm::read::<u64>(p + 8)) };
    if buf == 0 {
        return String::new();
    }
    String::from_utf16_lossy(&unsafe { vm::elements::<u16>(buf, len.into()) })
}

pub struct Attributes {
    pub root: u64,
    pub name: String,
    pub flags: u32,
    /// Points to a security descriptor.
    pub security: u64,
    /// Points to the SECURITY_QUALITY_OF_SERVICE.
    pub quality: u64,
}
impl Attributes {
    pub const OPENIF: u32 = 0x80;

    /// What concerns the handle: whether it is inherited, and whose it is.
    pub fn handle(&self) -> u32 {
        self.flags & (ob::INHERIT | ob::KERNEL)
    }

    pub fn read(p: u64) -> Self {
        if p == 0 {
            return Attributes { root: 0, name: String::new(), flags: 0, security: 0, quality: 0 };
        }
        unsafe {
            Attributes {
                root: vm::read(p + 8),
                name: ustr(vm::read(p + 16)),
                // Only drivers may have handles of the kernel's.
                flags: vm::read::<u32>(p + 24) & if crate::km::is_caller() { !0 } else { !ob::KERNEL },
                security: vm::read(p + 32),
                quality: vm::read(p + 40),
            }
        }
    }
    /// The security descriptor, if there is one.
    pub fn descriptor(&self) -> Option<security::Descriptor> {
        (self.security != 0).then(|| unsafe { security::Descriptor::read(self.security) })
    }
    /// The part of the full name that is from the directory the name is relative to.
    pub fn base<'a>(&self, full: &'a str) -> &'a str {
        if self.root == 0 { "" } else { full.strip_suffix(&self.name).map_or("", |b| b.trim_end_matches('\\')) }
    }
    /// The full object name, or `None` for an unnamed object.
    pub fn full(&self) -> Result<Option<String>> {
        use crate::ob::{self, Object};
        if self.root == 0 {
            return Ok((!self.name.is_empty()).then(|| self.name.clone()));
        }
        let base = match ob::get(self.root)? {
            Object::Directory { path } => path,
            Object::File(f) => f.path.clone(),
            Object::Driver(_) => {
                let mut t = ob::tables();
                let id = t.handle(ob::holder(), self.root)?.id;
                t.name_of(id)
            }
            _ => return Err(OBJECT_TYPE_MISMATCH),
        };
        Ok(Some(if self.name.is_empty() {
            base
        } else {
            format!("{}\\{}", base.trim_end_matches('\\'), self.name)
        }))
    }
}

/// The system calls by name.
fn handlers() -> HashMap<&'static str, Handler> {
    let tables: &[&[(&str, Handler)]] = &[
        alpc::TABLE,
        atom::TABLE,
        memory::TABLE,
        file::TABLE,
        etw::TABLE,
        firmware::TABLE,
        io::TABLE,
        keywatch::TABLE,
        licence::TABLE,
        misc::TABLE,
        uuid::TABLE,
        wnf::TABLE,
        power::TABLE,
        job::TABLE,
        watch::TABLE,
        pipe::TABLE,
        pool::TABLE,
        process::TABLE,
        registry::TABLE,
        section::TABLE,
        sync::TABLE,
        sysinfo::TABLE,
        thread::TABLE,
        access::TABLE,
        security::TABLE,
        token::TABLE,
    ];
    tables.iter().copied().flatten().copied().collect()
}

/// Without ntdll nobody says which number a system call has. Those that our own test program makes
/// are in a file that it is built with.
pub fn init_alone() {
    let handlers = handlers();
    let mut services: Vec<Option<Service>> = vec![];
    for (name, n) in own_calls() {
        services.resize_with(services.len().max(n + 1), || None);
        services[n] = Some(Service { name: name.into(), handler: handlers.get(name).copied() });
    }
    let _ = SERVICES.set(services);
}
fn own_calls() -> impl Iterator<Item = (&'static str, usize)> {
    include_str!("../../tests/guest/bare.h").lines().filter_map(|l| {
        let (name, n) = l.strip_prefix("CALL(")?.strip_suffix(')')?.split_once(", ")?;
        Some((name, n.parse().ok()?))
    })
}

pub fn init(ntdll: &Pe, image: &[u8]) -> Result<()> {
    let handlers = handlers();
    let mut services: Vec<Option<Service>> = vec![];
    for (name, rva) in ntdll.exports(image)? {
        if !name.starts_with("Nt") {
            continue;
        }
        let Some(n) = image.get(rva as usize..).and_then(arch::decode_stub) else { continue };
        let n = n as usize;
        if n >= services.len() {
            services.resize_with(n + 1, || None);
        }
        let handler = handlers.get(name.as_str()).copied();
        services[n] = Some(Service { name, handler });
    }
    let _ = SERVICES.set(services);
    Ok(())
}

/// The command line of the calling process, as the program sees it.
fn command() -> String {
    let peb = kernel::me().peb.load(std::sync::atomic::Ordering::Relaxed);
    // The system process has none.
    if peb == 0 {
        return String::new();
    }
    unsafe {
        // PEB, RTL_USER_PROCESS_PARAMETERS, CommandLine
        let parameters: u64 = vm::read(peb + 0x20);
        if parameters == 0 { String::new() } else { ustr(parameters + 0x70) }
    }
}

/// The name of a system call.
pub fn name(number: u32) -> String {
    if let Some(n) = crate::win32k::name(number).filter(|_| number & crate::win32k::TABLE_BIT != 0) {
        return n.into();
    }
    if let Some(n) = crate::gpu::name(number).filter(|_| number & crate::gpu::TABLE_BIT != 0) {
        return n.into();
    }
    match SERVICES.get().and_then(|s| s.get(number as usize)?.as_ref()) {
        Some(s) => s.name.clone(),
        None => format!("system call {number:#x}"),
    }
}

/// The number of a system call.
pub fn number(name: &str) -> Option<u32> {
    let s = SERVICES.get()?;
    s.iter().position(|s| s.as_ref().is_some_and(|s| s.name == name)).map(|n| n as u32)
}

pub fn dispatch(frame: &mut Frame) {
    let (number, begun) = (frame.syscall_number(), crate::clock::begin());
    crate::km::set_guest(true);
    serve(frame);
    crate::km::set_guest(false);
    crate::clock::end(begun, number, frame);
    crate::km::tidy(true);
    if kernel::thread().called.load(std::sync::atomic::Ordering::Acquire) != 0 {
        crate::km::run_calls();
    }
    if kernel::thread().apc_due.load(std::sync::atomic::Ordering::Relaxed) {
        thread::deliver_apc(frame);
    }
    thread::check(frame);
}

/// Serves a system call, up to the return to whoever made it. If memory that it names is not
/// there, that is its result.
pub fn serve(frame: &mut Frame) {
    if let Err(s) = boundary(&mut || call(frame)) {
        note!("the system call ends with {s:#x}");
        frame.set_ret(s.into());
    }
}
fn call(frame: &mut Frame) {
    log::look(command);
    let n = frame.syscall_number();
    if n & crate::win32k::TABLE_BIT != 0 {
        return crate::win32k::dispatch(&mut Cx { frame, name: "", replaced: false }, n);
    }
    if n & crate::gpu::TABLE_BIT != 0 {
        return crate::gpu::dispatch(frame, n);
    }
    let service = SERVICES.get().and_then(|s| s.get(n as usize)?.as_ref());
    let Some(service) = service else {
        if crate::boot::alone() {
            say!("wkernel: system call {n:#x} at {:#x} is none of the test program's; others need ntdll.dll", frame.pc());
            process::exit(NOT_IMPLEMENTED);
        }
        gap!("unknown system call {n:#x} at {:#x}", frame.pc());
        frame.set_ret(NOT_IMPLEMENTED.into());
        return;
    };
    let mut cx = Cx { frame, name: &service.name, replaced: false };
    let args = log::trace().then(|| {
        let a: Vec<_> = (0..6).map(|i| format!("{:x}", cx.a(i))).collect();
        format!("[{:x}:{:x}] {}({})", kernel::me().pid, kernel::tid(), service.name, a.join(", "))
    });
    if let Some(a) = &args {
        log::line(format_args!("{a}\n"));
        if log::wants_callers(&service.name, command) {
            crate::boot::trace_callers(cx.frame.sp());
        }
    }
    ob::missed();
    let status = match service.handler {
        Some(h) => h(&mut cx).unwrap_or_else(|s| s),
        None => {
            gap!("{} is not implemented, called from {}", service.name, crate::boot::symbol(cx.frame.caller()));
            if log::strict() {
                process::exit(NOT_IMPLEMENTED);
            }
            NOT_IMPLEMENTED
        }
    };
    if !cx.replaced {
        if args.is_some() && status != SUCCESS {
            log::line(format_args!("    [{:x}] {} = {status:#010x}\n", kernel::tid(), service.name));
        }
        frame.set_ret(status.into());
        if status == INVALID_HANDLE && policy::checks_handles() && ob::missed() {
            exception::raise_later(frame, status);
        }
    }
    if log::wants_follow(&service.name, command) {
        follow::begin(frame);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_calls_of_our_own_program_are_served() {
        let (all, known) = (super::own_calls().collect::<Vec<_>>(), super::handlers());
        assert_eq!(all.len(), 11);
        assert!(all.iter().all(|(name, _)| known.contains_key(name)), "{all:?}");
    }
}

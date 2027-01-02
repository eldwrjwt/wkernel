//! What the host's Vulkan says of its GPU before the system starts, for the adapter that guests
//! see (`km::miniport`). A process of its own asks: a library leaves threads, locks and
//! descriptors behind, and here only the answer is wanted.
use libc::c_void;
use std::{
    ffi::{CStr, CString},
    io::Read,
    os::fd::AsRawFd,
    process::{Child, Command, Stdio},
    sync::{Mutex, OnceLock},
};

/// A GPU of the host's, with the numbers Vulkan has for it.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Device {
    pub vendor: u32,
    pub device: u32,
    /// Of a real PCI device, as the host's system knows them: revision, and the vendor's own
    /// numbers for the card, device in the upper half.
    pub revision: u8,
    pub subsystem: u32,
    /// The largest heap of memory.
    pub memory: u64,
    pub name: String,
}

/// The option under which this program is started for that.
pub const OPTION: &str = "--gpu-of";

static ASKED: Mutex<Option<Child>> = Mutex::new(None);
static FOUND: OnceLock<Option<Device>> = OnceLock::new();

/// Starts to ask the library, which may take a while to load.
pub fn ask(library: &str) {
    let mut c = Command::new("/proc/self/exe");
    c.args([OPTION, library]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    match c.spawn() {
        Ok(c) => *ASKED.lock().unwrap() = Some(c),
        Err(e) => say!("wkernel: cannot ask the host's Vulkan: {e}"),
    }
}

/// What the program does that was started for this.
pub fn tell(library: &str) {
    if let Some(d) = CString::new(library).ok().and_then(|l| query(&l)) {
        println!("{} {} {} {} {} {}", d.vendor, d.device, d.revision, d.subsystem, d.memory, d.name);
    }
}

/// Waits for the answer. To be called before there is a second process, as all of them want it.
pub fn answer(library: &str) {
    let Some(mut child) = ASKED.lock().unwrap().take() else { return };
    let mut line = String::new();
    if let Some(mut from) = child.stdout.take() {
        // A library that does not come back is none.
        let mut p = libc::pollfd { fd: from.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        if unsafe { libc::poll(&mut p, 1, 20_000) } > 0 {
            let _ = from.read_to_string(&mut line);
        }
    }
    let _ = (child.kill(), child.wait());
    let found = parse(&line);
    match &found {
        Some(d) => note!("the host's GPU: {d:x?}"),
        None => say!("wkernel: the host's Vulkan has no device to offer, so guests get no adapter for it"),
    }
    if found.is_some() {
        super::time::start(library);
    }
    let _ = FOUND.set(found);
}

/// The GPU that guests get, if there is one.
pub fn device() -> Option<&'static Device> {
    FOUND.get()?.as_ref()
}

fn parse(line: &str) -> Option<Device> {
    let mut w = line.splitn(6, ' ');
    let mut n = || w.next()?.parse::<u64>().ok();
    let (vendor, device, revision, subsystem, memory) = (n()?, n()?, n()?, n()?, n()?);
    let name = w.next()?.trim().to_owned();
    Some(Device {
        vendor: vendor as u32,
        device: device as u32,
        revision: revision as u8,
        subsystem: subsystem as u32,
        memory,
        name,
    })
}

/// VkInstanceCreateInfo, with a VkApplicationInfo that asks for version 1.1.
#[repr(C)]
struct InstanceInfo {
    kind: u32,
    next: u64,
    flags: u32,
    application: *const ApplicationInfo,
    lists: [u64; 4],
}
#[repr(C)]
struct ApplicationInfo {
    kind: u32,
    next: u64,
    name: u64,
    version: u32,
    engine: u64,
    engine_version: u32,
    api: u32,
}
/// VkPhysicalDeviceProperties2 and what is of interest in it.
#[repr(C)]
struct Properties {
    kind: u32,
    next: *mut c_void,
    api: u32,
    driver: u32,
    vendor: u32,
    device: u32,
    /// Integrated 1, discrete 2, virtual 3, processor 4.
    class: u32,
    name: [u8; 256],
    cache: [u8; 16],
    limits: [u32; 107],
    /// Of its clock, in ns.
    period: f32,
    /// More than Vulkan has.
    rest: [u64; 128],
}
/// VkPhysicalDevicePCIBusInfoPropertiesEXT
#[repr(C)]
#[derive(Default)]
struct Place {
    kind: u32,
    next: u64,
    at: [u32; 4],
}
/// VkPhysicalDeviceMemoryProperties
#[repr(C)]
struct Memory {
    types: u32,
    each: [[u32; 2]; 32],
    heaps: u32,
    heap: [[u64; 2]; 16],
}

pub(super) type Get = unsafe extern "C" fn(u64, *const libc::c_char) -> *mut c_void;

/// The library with an instance, and the best of its GPUs.
pub(super) struct Found {
    pub get: Get,
    pub instance: u64,
    pub gpu: u64,
    pub names: Vec<[u8; 260]>,
    /// Of its clock, in ns.
    pub period: f32,
    device: Device,
}

fn query(library: &CStr) -> Option<Device> {
    find(library).map(|f| f.device)
}

/// Asks the library, in a process that ends after this or has nothing else to do.
pub(super) fn find(library: &CStr) -> Option<Found> {
    unsafe {
        let lib = libc::dlopen(library.as_ptr(), libc::RTLD_NOW);
        if lib.is_null() {
            return None;
        }
        let get = libc::dlsym(lib, c"vkGetInstanceProcAddr".as_ptr());
        if get.is_null() {
            return None;
        }
        let get: Get = std::mem::transmute(get);
        let find = |i: u64, n: &CStr| Some(get(i, n.as_ptr())).filter(|p| !p.is_null());
        let application =
            ApplicationInfo { kind: 0, next: 0, name: 0, version: 0, engine: 0, engine_version: 0, api: 1 << 22 | 1 << 12 };
        let info = InstanceInfo { kind: 1, next: 0, flags: 0, application: &application, lists: [0; 4] };
        let create: unsafe extern "C" fn(*const InstanceInfo, u64, *mut u64) -> i32 =
            std::mem::transmute(find(0, c"vkCreateInstance")?);
        let mut i = 0;
        if create(&info, 0, &mut i) != 0 {
            return None;
        }
        let list: unsafe extern "C" fn(u64, *mut u32, *mut u64) -> i32 =
            std::mem::transmute(find(i, c"vkEnumeratePhysicalDevices")?);
        let (mut n, mut all) = (16, [0u64; 16]);
        if list(i, &mut n, all.as_mut_ptr()) < 0 {
            return None;
        }
        let properties: unsafe extern "C" fn(u64, *mut Properties) =
            std::mem::transmute(find(i, c"vkGetPhysicalDeviceProperties2")?);
        let extensions: unsafe extern "C" fn(u64, u64, *mut u32, *mut [u8; 260]) -> i32 =
            std::mem::transmute(find(i, c"vkEnumerateDeviceExtensionProperties")?);
        let memory: unsafe extern "C" fn(u64, *mut Memory) =
            std::mem::transmute(find(i, c"vkGetPhysicalDeviceMemoryProperties")?);
        let mut best: Option<(u32, Found)> = None;
        for d in &all[..n as usize] {
            let mut p: Properties = std::mem::zeroed();
            p.kind = 1_000_059_001;
            properties(*d, &mut p);
            // The order in which DXVK takes them; in a class, the library's.
            let rank = [0, 3, 4, 2, 1].get(p.class as usize).copied().unwrap_or(0);
            if best.as_ref().is_some_and(|b| b.0 >= rank) {
                continue;
            }
            let mut count = 0;
            extensions(*d, 0, &mut count, std::ptr::null_mut());
            let mut names = vec![[0u8; 260]; count as usize];
            extensions(*d, 0, &mut count, names.as_mut_ptr());
            let card = names.iter().any(|n| n.starts_with(b"VK_EXT_pci_bus_info\0")).then(|| {
                let mut place = Place { kind: 1_000_212_000, ..Default::default() };
                p.next = (&raw mut place).cast();
                properties(*d, &mut p);
                card(place.at)
            });
            let (revision, subsystem) = card.unwrap_or_default();
            let mut m: Memory = std::mem::zeroed();
            memory(*d, &mut m);
            let device = Device {
                vendor: p.vendor,
                device: p.device,
                revision,
                subsystem,
                memory: m.heap[..m.heaps.min(16) as usize].iter().map(|h| h[0]).max().unwrap_or(0),
                name: CStr::from_bytes_until_nul(&p.name).ok()?.to_string_lossy().into(),
            };
            best = Some((rank, Found { get, instance: i, gpu: *d, names, period: p.period, device }));
        }
        best.map(|b| b.1)
    }
}

/// The revision and the vendor's own numbers of a PCI device, which Vulkan does not tell.
fn card([domain, bus, device, function]: [u32; 4]) -> (u8, u32) {
    let of = |n: &str| {
        let file = format!("/sys/bus/pci/devices/{domain:04x}:{bus:02x}:{device:02x}.{function}/{n}");
        let text = std::fs::read_to_string(file).ok()?;
        u32::from_str_radix(text.trim().strip_prefix("0x")?, 16).ok()
    };
    let n = |s| of(s).unwrap_or(0);
    (n("revision") as u8, n("subsystem_device") << 16 | n("subsystem_vendor") & 0xFFFF)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers() {
        let d = parse("65541 0 0 0 1024 llvmpipe (LLVM 15.0.7, 256 bits)").unwrap();
        assert_eq!((d.vendor, d.memory, d.name.as_str()), (0x10005, 1024, "llvmpipe (LLVM 15.0.7, 256 bits)"));
        assert_eq!(parse(""), None);
        assert_eq!(parse("1 2 3"), None);
    }

    #[test]
    fn layout() {
        use std::mem::offset_of;
        assert_eq!((offset_of!(Properties, api), offset_of!(Properties, name), offset_of!(Properties, period)), (16, 36, 736));
        assert_eq!((size_of::<InstanceInfo>(), size_of::<ApplicationInfo>(), size_of::<Place>()), (64, 48, 32));
        assert_eq!((offset_of!(Memory, heaps), offset_of!(Memory, heap), size_of::<Memory>()), (260, 264, 520));
        // VkPhysicalDeviceProperties has 824 bytes.
        assert!(size_of::<Properties>() >= 16 + 824);
    }
}

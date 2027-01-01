//! The display adapter for the host's GPU: a driver for dxgkrnl, render only, and the device it
//! drives. It is there so that programs find an adapter with the host's name and numbers, and by
//! it the user-mode driver, which does all the work through the host's Vulkan. Nothing is drawn
//! here, so there are no commands but the memory manager's own.
//!
//! The device is on a PCI bus, as dxgkrnl takes no other adapter with numbers. That bus is
//! virtual, like that of hypervisors: nothing is behind the device but its configuration space.
//! Its numbers are those of the host's GPU, and it pretends to be no other card.
//!
//! All declarations are from Microsoft's public documentation. What that does not say was seen
//! while Microsoft's own drivers ran here, and is marked as observed.
use super::{ex, image, io, pnp, state};
use crate::{
    gpu::{self, host},
    lock::Mutex,
    nt::registry::registry,
    status::*,
    vm,
};
use std::{
    mem::offset_of,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::*},
};
use wk_registry::{CreateOptions, utf16};

const SERVICE: &str = "WkGpu";

/// What all processes know of the adapter.
#[derive(Default)]
pub struct State {
    /// What dxgkrnl has given us to call: DXGKRNL_INTERFACE.
    interface: AtomicU64,
    /// Work that is done and not yet reported.
    done: Mutex<Vec<Done>>,
    /// The last work that is done.
    fence: AtomicU32,
}
#[derive(Clone, Copy)]
enum Done {
    Work(u32),
    /// It was asked to stop what it does, which is nothing any more.
    Stopped(u32),
}
fn own() -> &'static State {
    &state().miniport
}

// The device.

/// The numbers of the device. Those that Khronos gives to makers who have none of PCI's are
/// above 0xFFFF, and PCI has room for the lower half.
fn numbers(d: &host::Device) -> [u16; 4] {
    [d.vendor as u16, d.device as u16, d.subsystem as u16, (d.subsystem >> 16) as u16]
}
/// The names by which drivers are found for it, the most exact first.
pub fn hardware(d: &host::Device) -> Vec<String> {
    let [vendor, device, sub_vendor, sub_device] = numbers(d);
    let of = format!(r"PCI\VEN_{vendor:04X}&DEV_{device:04X}");
    let sub = format!("{of}&SUBSYS_{sub_device:04X}{sub_vendor:04X}");
    let revision = format!("&REV_{:02X}", d.revision);
    vec![format!("{sub}{revision}"), sub, format!("{of}{revision}"), of]
}
/// The configuration space: a display controller that is none for a screen.
fn space(d: &host::Device) -> [u8; 256] {
    let [vendor, device, sub_vendor, sub_device] = numbers(d);
    let mut s = [0; 256];
    for (at, n) in [(0, vendor), (2, device), (0x2C, sub_vendor), (0x2E, sub_device)] {
        s[at..at + 2].copy_from_slice(&n.to_le_bytes());
    }
    // Class 3 is display, in which 2 is a 3D controller.
    s[8..12].copy_from_slice(&[d.revision, 0, 2, 3]);
    s
}

/// BUS_INTERFACE_STANDARD
#[repr(C)]
struct Bus {
    size: u16,
    version: u16,
    context: u64,
    /// Count users, translate an address, get a DMA adapter, write and read.
    calls: [u64; 6],
}
/// The class of that interface.
const BUS: [u8; 16] = [0x80, 0x82, 0x6B, 0x49, 0x25, 0x6F, 0xD0, 0x11, 0xBE, 0xAF, 0x08, 0, 0x2B, 0xE2, 0x09, 0x2F];

/// IRP_MN_QUERY_INTERFACE to the device of the bus. `args`: class, size and version, where to.
pub fn interface(args: u64) -> Option<Status> {
    let (class, size, to): (u64, u16, u64) = unsafe { (vm::read(args), vm::read(args + 8), vm::read(args + 0x10)) };
    let class: [u8; 16] = unsafe { vm::read(class) };
    if class != BUS {
        note!("no interface {} of the PCI device", pnp::braces(&class));
        return None;
    }
    if usize::from(size) < size_of::<Bus>() {
        return Some(INVALID_PARAMETER);
    }
    let calls = [count, count, none, none, write, read].map(image_of);
    unsafe { vm::write(to, Bus { size: size_of::<Bus>() as u16, version: 1, context: 0, calls }) };
    extern "efiapi" fn count(_c: u64, _kind: u32, _to: u64, _at: u32, _n: u32) -> u32 {
        0
    }
    /// No address of this bus leads anywhere, and no device on it reads memory.
    extern "efiapi" fn none(_c: u64, _kind: u32, _to: u64, _at: u32, _n: u32) -> u32 {
        0
    }
    /// What is written stays without effect.
    extern "efiapi" fn write(_c: u64, kind: u32, _from: u64, at: u32, n: u32) -> u32 {
        if kind == 0 { n.min(256u32.saturating_sub(at)) } else { 0 }
    }
    extern "efiapi" fn read(_c: u64, kind: u32, to: u64, at: u32, n: u32) -> u32 {
        let Some(d) = host::device().filter(|_| kind == 0) else { return 0 };
        let s = space(d);
        let Some(from) = s.get(at as usize..) else { return 0 };
        let part = &from[..from.len().min(n as usize)];
        unsafe { vm::store(to, part) };
        part.len() as u32
    }
    Some(SUCCESS)
}
fn image_of(f: extern "efiapi" fn(u64, u32, u64, u32, u32) -> u32) -> u64 {
    image::callable(f as *const ())
}

/// What a setup would write: the device with its driver, and the driver's own key. Nothing of it
/// stays in the system's files.
fn install(d: &host::Device, device: &str, class: &str) -> std::result::Result<(), wk_registry::Error> {
    const SET: &str = r"\Registry\Machine\SYSTEM\CurrentControlSet";
    let text = |s: &str| (1, s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>());
    let list = |l: &[String]| (7, l.iter().flat_map(|s| s.encode_utf16().chain([0])).chain([0]).flat_map(u16::to_le_bytes).collect());
    let number = |n: u32| (4, n.to_le_bytes().to_vec());
    let names = hardware(d);
    let keys: [(String, Vec<(&str, (u32, Vec<u8>))>); 4] = [
        (format!(r"Services\{SERVICE}"), vec![("Type", number(1)), ("Start", number(3)), ("ErrorControl", number(0))]),
        (
            format!(r"Enum\{device}"),
            vec![
                ("DeviceDesc", text(&d.name)),
                ("HardwareID", list(&names)),
                ("Service", text(SERVICE)),
                ("ClassGUID", text(pnp::DISPLAY.1)),
                ("Driver", text(class)),
                ("ConfigFlags", number(0)),
            ],
        ),
        // For settings, which drivers expect to find.
        (format!(r"Enum\{device}\Device Parameters"), vec![]),
        (
            format!(r"Control\Class\{class}"),
            vec![
                // For Direct3D 9, 10 and 11. Without a name dxgkrnl takes no adapter that draws.
                ("UserModeDriverName", list(&[gpu::DRIVER; 3].map(String::from))),
                ("DriverDesc", text(&d.name)), ("ProviderName", text("wkernel")), ("MatchingDeviceId", text(&names[3])),
            ],
        ),
    ];
    let mut r = registry();
    let o = CreateOptions { volatile: true, ..Default::default() };
    for (key, values) in keys {
        let mut k = r.open_key(None, &utf16(SET), false)?;
        for part in key.split('\\') {
            k = r.create_key(Some(k), &utf16(part), &o)?.0;
        }
        for (name, (kind, data)) in values {
            r.set_value(k, &utf16(name), kind, &data)?;
        }
    }
    Ok(())
}

/// Makes the device and its driver, if the host has a GPU for guests. dxgkrnl is there.
pub fn add() {
    let Some(d) = host::device() else { return };
    let driver = io::plain_driver(SERVICE, refuse);
    let device = format!(r"{}\0", hardware(d)[0]);
    let Ok(class) = pnp::add_display(driver, SERVICE, &device) else { return gap!("no device for the host's GPU") };
    if let Err(e) = install(d, &device, &class) {
        return gap!("the adapter of the host's GPU has no keys: {e:?}");
    }
    let r = register(driver);
    note!("the driver of the host's GPU is registered: {r:#x}");
}
extern "efiapi" fn refuse(_device: u64, p: u64) -> Status {
    io::finish(p, INVALID_DEVICE_REQUEST);
    INVALID_DEVICE_REQUEST
}

// The driver.

/// The version of DRIVER_INITIALIZATION_DATA, and the control code of dxgkrnl's device that
/// returns the address of DxgkInitialize. Both observed from BasicRender.sys.
const VERSION: u32 = 0x11007;
const INITIALIZE: u32 = 0x23_0047;
/// DXGKDDI_WDDMv2: the first that lets a GPU use the addresses of processes. Ours does: the host's
/// Vulkan runs in them. Concluded from 0x3200 for 3.2, observed from BasicRender.sys.
const WDDM: u32 = 0x2000;

/// Gives dxgkrnl our functions.
fn register(driver: u64) -> Status {
    let (mut name, mut key) = ([0u64; 2], [0u64; 2]);
    io::string(name.as_mut_ptr() as u64, r"\Device\DxgKrnl");
    io::string(key.as_mut_ptr() as u64, &format!(r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\{SERVICE}"));
    let (mut file, mut device) = (0, 0);
    let r = io::IoGetDeviceObjectPointer(name.as_ptr() as u64, 0, &mut file, &mut device);
    if r != SUCCESS {
        return r;
    }
    let mut initialize = 0u64;
    let r = io::internal_control(device, INITIALIZE, &raw mut initialize as u64, 8);
    if r != SUCCESS || initialize == 0 {
        return if r == SUCCESS { NOT_SUPPORTED } else { r };
    }
    // A version, and a function in each place after it. More than there are.
    let table = ex::zeroed(8 * 256);
    unsafe { vm::write(table, VERSION) };
    for (i, f) in functions() {
        unsafe { vm::write(table + 8 * i, image::callable(f)) };
    }
    let r = super::enter(initialize, [driver, key.as_ptr() as u64, table, 0]) as Status;
    ex::free(table);
    r
}

/// The functions of a render-only driver by their places in DRIVER_INITIALIZATION_DATA.
fn functions() -> [(u64, *const ()); 50] {
    let (yes, no) = (yes as *const (), no as *const ());
    [
        (1, add_device as *const ()),
        (2, start_device as *const ()),
        // StopDevice, RemoveDevice, DispatchIoRequest
        (3, yes),
        (4, yes),
        (5, no),
        (6, interrupt as *const ()),
        (7, report as *const ()),
        // QueryChildRelations, QueryChildStatus, QueryDeviceDescriptor: it has no screens.
        (8, yes),
        (9, no),
        (10, no),
        // SetPowerState, NotifyAcpiEvent, ResetDevice, Unload, QueryInterface, ControlEtwLogging
        (11, yes),
        (12, yes),
        (13, yes),
        (14, yes),
        (15, no),
        (16, yes),
        (17, about as *const ()),
        (18, create_device as *const ()),
        // CreateAllocation, DestroyAllocation, DescribeAllocation, GetStandardAllocationDriverData:
        // memory is the host's Vulkan's.
        (19, no),
        (20, no),
        (21, no),
        (22, no),
        // Patch
        (25, yes),
        (26, submit as *const ()),
        (27, preempt as *const ()),
        (28, paging as *const ()),
        // ResetFromTimeout, RestartFromTimeout, Escape, CollectDbgInfo
        (32, yes),
        (33, yes),
        (34, no),
        (35, yes),
        (36, current_fence as *const ()),
        // ControlInterrupt, DestroyDevice, OpenAllocation, CloseAllocation, Render, Present
        (48, yes),
        (50, yes),
        (51, no),
        (52, no),
        (53, no),
        (54, no),
        (58, create_context as *const ()),
        // DestroyContext, RenderKm
        (59, yes),
        (68, no),
        (72, dependent as *const ()),
        (73, engine_status as *const ()),
        (74, reset_engine as *const ()),
        // CancelCommand
        (78, yes),
        (83, node as *const ()),
        // CalibrateGpuClock
        (87, no),
        (90, submit_virtual as *const ()),
        (96, create_process as *const ()),
        // DestroyProcess
        (97, yes),
        // SetStablePowerState: it has one.
        (102, yes),
    ]
}
extern "efiapi" fn yes() -> Status {
    SUCCESS
}
extern "efiapi" fn no() -> Status {
    NOT_SUPPORTED
}

/// What stands for the adapter, a device and a context: there is one, and it is never looked at.
const HANDLE: u64 = 1;

extern "efiapi" fn add_device(_physical: u64, out: u64) -> Status {
    unsafe { vm::write(out, HANDLE) };
    SUCCESS
}

/// The functions of DXGKRNL_INTERFACE by their places, and the handle of the adapter.
const INTERFACE_HANDLE: u64 = 1;
const QUEUE_DPC: u64 = 6;
const NOTIFY_INTERRUPT: u64 = 16;
const NOTIFY_DPC: u64 = 17;

extern "efiapi" fn start_device(_a: u64, _info: u64, interface: u64, sources: u64, children: u64) -> Status {
    let size = u64::from(unsafe { vm::read::<u32>(interface) });
    let copy = ex::zeroed(size.max(8 * (NOTIFY_DPC + 1)));
    unsafe {
        vm::copy(copy, interface, size as usize);
        vm::write(sources, 0u32);
        vm::write(children, 0u32);
    }
    own().interface.store(copy, Release);
    SUCCESS
}
/// Calls dxgkrnl.
fn tell(what: u64, arg: u64) {
    let i = own().interface.load(Acquire);
    if i != 0 {
        let (f, handle): (u64, u64) = unsafe { (vm::read(i + 8 * what), vm::read(i + 8 * INTERFACE_HANDLE)) };
        super::enter(f, [handle, arg, 0, 0]);
    }
}

/// There is no interrupt that could be ours.
extern "efiapi" fn interrupt() -> u8 {
    0
}

/// DXGKARGCB_NOTIFY_INTERRUPT_DATA
#[repr(C)]
#[derive(Default)]
struct Notice {
    kind: u32,
    unused: u32,
    /// Fences, then the node and the engine, which are 0 here.
    numbers: [u32; 32],
    flags: [u32; 2],
}
const DMA_COMPLETED: u32 = 1;
const DMA_PREEMPTED: u32 = 2;

/// The DPC: reports what has been done since the last time.
extern "efiapi" fn report() {
    let done = std::mem::take(&mut *own().done.lock());
    for d in done {
        let mut n = Notice::default();
        match d {
            Done::Work(fence) => {
                own().fence.store(fence, Release);
                n.kind = DMA_COMPLETED;
                n.numbers[0] = fence;
            }
            Done::Stopped(fence) => {
                n.kind = DMA_PREEMPTED;
                n.numbers[..2].copy_from_slice(&[fence, own().fence.load(Acquire)]);
            }
        }
        tell(NOTIFY_INTERRUPT, &raw const n as u64);
    }
    tell(NOTIFY_DPC, 0);
}
fn finished(d: Done) {
    own().done.lock().push(d);
    tell(QUEUE_DPC, 0);
}

/// DXGKARG_SUBMITCOMMAND
#[repr(C)]
struct Submit {
    context: u64,
    segment: u32,
    address: u64,
    size: u32,
    start: u32,
    end: u32,
    private: u64,
    private_size: u32,
    private_start: u32,
    private_end: u32,
    fence: u32,
}
/// The memory manager's work consists of nothing that is left to do.
extern "efiapi" fn submit(_a: u64, p: u64) -> Status {
    finished(Done::Work(unsafe { vm::read(p + offset_of!(Submit, fence) as u64) }));
    SUCCESS
}
/// DXGKARG_SUBMITCOMMANDVIRTUAL
extern "efiapi" fn submit_virtual(_a: u64, p: u64) -> Status {
    finished(Done::Work(unsafe { vm::read(p + 0x28) }));
    SUCCESS
}
extern "efiapi" fn preempt(_a: u64, p: u64) -> Status {
    finished(Done::Stopped(unsafe { vm::read(p) }));
    SUCCESS
}
extern "efiapi" fn current_fence(_a: u64, p: u64) -> Status {
    unsafe { vm::write(p, own().fence.load(Acquire)) };
    SUCCESS
}

/// DXGKARG_BUILDPAGINGBUFFER: the operation comes after two buffers and their sizes.
extern "efiapi" fn paging(_a: u64, p: u64) -> Status {
    let operation: u32 = unsafe { vm::read(p + 0x1C) };
    match operation {
        // Discard, map into and unmap from the aperture: no GPU looks through it.
        2 | 5 | 6 => SUCCESS,
        _ => {
            gap!("the host's GPU is to do paging operation {operation}");
            NOT_SUPPORTED
        }
    }
}

/// DXGKARG_CREATEPROCESS: our handle comes after theirs.
extern "efiapi" fn create_process(_a: u64, p: u64) -> Status {
    unsafe { vm::write(p + 8, HANDLE) };
    SUCCESS
}
extern "efiapi" fn create_device(_a: u64, p: u64) -> Status {
    unsafe { vm::write(p, HANDLE) };
    SUCCESS
}

/// DXGKARG_CREATECONTEXT, with DXGK_CONTEXTINFO in its end.
#[repr(C)]
struct CreateContext {
    context: u64,
    node: u32,
    affinity: u32,
    flags: u32,
    private: u64,
    private_size: u32,
    /// Of a buffer for commands: its size, segments, and that of private data with it.
    buffer: u32,
    segments: u32,
    buffer_private: u32,
    allocations: u32,
    patches: u32,
    rest: [u32; 3],
}
extern "efiapi" fn create_context(_d: u64, p: u64) -> Status {
    unsafe {
        vm::write(p + offset_of!(CreateContext, context) as u64, HANDLE);
        // The driver sees to the memory it uses, whose addresses are the process's.
        let virtual_addresses = vm::read::<u32>(p + offset_of!(CreateContext, flags) as u64) & 4 != 0;
        let caps = if virtual_addresses { 2 | 4 } else { 0 };
        vm::write(p + offset_of!(CreateContext, buffer) as u64, [0x1000u32, 0, 0, 16, 16, 0, caps]);
    }
    SUCCESS
}

/// DXGKARG_QUERYDEPENDENTENGINEGROUP: an engine depends on itself only.
extern "efiapi" fn dependent(_a: u64, p: u64) -> Status {
    unsafe { vm::write(p + 8, 1u64) };
    SUCCESS
}
/// DXGKARG_QUERYENGINESTATUS: it answers.
extern "efiapi" fn engine_status(_a: u64, p: u64) -> Status {
    unsafe { vm::write(p + 8, 1u32) };
    SUCCESS
}
extern "efiapi" fn reset_engine(_a: u64, p: u64) -> Status {
    unsafe { vm::write(p + 8, own().fence.load(Acquire)) };
    SUCCESS
}

/// The node's metadata: its kind, a name, flags, and what kinds of page tables it has.
extern "efiapi" fn node(_a: u64, _node: u32, out: u64) -> Status {
    /// Observed for the kind 3D.
    const THREE_D: u32 = 1;
    unsafe {
        vm::write(out, THREE_D);
        vm::write(out + 4, [0u16; 32]);
        vm::store(out + 4, &utf16("3D"));
        vm::write(out + 0x44, 0u32);
        vm::write(out + 0x48, [0u8, 1]);
    }
    SUCCESS
}

/// DXGK_DRIVERCAPS
#[repr(C)]
struct Caps {
    highest: u64,
    slots: u32,
    aperture_limit: u64,
    pointer: [u32; 3],
    interrupt_message: u32,
    swizzling: u32,
    overlays: u32,
    gamma: u32,
    presentation: u32,
    flips: u32,
    flip: u32,
    scheduling: u32,
    memory: u32,
    paging_node: u32,
    nodes: u32,
    reserved: [u32; 64],
    wddm: u32,
    /// Two structures the documentation only names. Their size was observed.
    deprecated: [u32; 47],
    preemption: [u32; 2],
    /// Not VGA, rotation, reset by engine, direct flip, overlay, power, removal, discrete.
    supports: [u8; 8],
    planes: u32,
    integrated: u8,
    addresses: [u64; 2],
    more: [u8; 4],
    queued: u32,
    misc: u32,
}
/// Knows several engines and preemption, and can take a command back.
const SCHEDULING: u32 = 1 | 1 << 2 | 1 << 4;

/// FlipOnVSyncMmIo, which dxgkrnl demands of every driver of this version, also where nothing is
/// ever shown.
const FLIP: u32 = 1 << 1;
/// Work is interrupted between buffers of commands. Observed: the last of these kinds is 500.
const WHOLE_BUFFERS: u32 = 100;
/// Takes virtual addresses, which are those of the processor: it needs no page tables of its own.
const MEMORY: u32 = 1 << 5 | 1 << 7;

/// DXGKARG_QUERYADAPTERINFO
#[derive(Clone, Copy)]
#[repr(C)]
struct About {
    kind: u32,
    input: u64,
    input_size: u32,
    output: u64,
    output_size: u32,
}

/// The one segment: system memory through an aperture, which the processor sees too, and its
/// caches are kept right. Where the aperture is has no meaning.
const SEGMENT_FLAGS: u32 = 1 | 1 << 2 | 1 << 4;
const APERTURE: u64 = 0xC000_0000;

extern "efiapi" fn about(_a: u64, p: u64) -> Status {
    let q: About = unsafe { vm::read(p) };
    let size = (host::device().map_or(0, |d| d.memory)).max(1 << 20) & !(vm::PAGE - 1);
    match q.kind {
        1 if q.output_size as usize >= offset_of!(Caps, more) => {
            let mut c: Caps = unsafe { std::mem::zeroed() };
            c.highest = !0;
            c.aperture_limit = size;
            c.scheduling = SCHEDULING;
            c.flip = FLIP;
            c.preemption = [WHOLE_BUFFERS; 2];
            c.memory = MEMORY;
            c.nodes = 1;
            c.wddm = WDDM;
            // Resets by engine
            c.supports[2] = 1;
            let bytes = unsafe { std::slice::from_raw_parts((&raw const c).cast::<u8>(), size_of::<Caps>()) };
            unsafe { vm::store(q.output, &bytes[..bytes.len().min(q.output_size as usize)]) };
            SUCCESS
        }
        // DXGK_QUERYSEGMENTOUT4: first how many, then each, a DXGK_SEGMENTDESCRIPTOR4.
        11 => {
            let to: u64 = unsafe { vm::read(q.output + 8) };
            unsafe { vm::write(q.output, 1u32) };
            if to != 0 {
                unsafe {
                    // The segment for paging, its size, that of private data, and that of each.
                    vm::write(q.output + 0x10, [1u32, 0x1000, 0]);
                    vm::write(q.output + 0x20, 0x68u64);
                    vm::fill(to, 0x68);
                    vm::write::<[u64; 4]>(to, [SEGMENT_FLAGS.into(), APERTURE, size, size]);
                }
            }
            SUCCESS
        }
        _ => {
            note!("dxgkrnl asks the host's GPU for {}", q.kind);
            NOT_SUPPORTED
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_of_the_device() {
        // The processor as a GPU, whose maker has a number of Khronos's.
        let mut d = host::Device { vendor: 0x1_0005, ..Default::default() };
        assert_eq!(hardware(&d)[0], r"PCI\VEN_0005&DEV_0000&SUBSYS_00000000&REV_00");
        d = host::Device { vendor: 0x1234, device: 0x5678, revision: 0x9A, subsystem: 0xABCD_EF01, ..Default::default() };
        assert_eq!(hardware(&d)[1], r"PCI\VEN_1234&DEV_5678&SUBSYS_ABCDEF01");
        assert_eq!(hardware(&d)[3], r"PCI\VEN_1234&DEV_5678");
        let s = space(&d);
        assert_eq!((&s[..4], &s[8..12], &s[0x2C..0x30]), (&[0x34, 0x12, 0x78, 0x56][..], &[0x9A, 0, 2, 3][..], &[1, 0xEF, 0xCD, 0xAB][..]));
    }

    #[test]
    fn layouts() {
        // As observed from BasicRender.sys.
        assert_eq!((offset_of!(Caps, nodes), offset_of!(Caps, wddm)), (0x4C, 0x150));
        assert_eq!((offset_of!(Caps, preemption), offset_of!(Caps, supports)), (0x210, 0x218));
        assert!(size_of::<Caps>() <= 0x250);
        assert_eq!((offset_of!(Submit, fence), offset_of!(CreateContext, buffer)), (0x3C, 0x24));
        assert_eq!((size_of::<Bus>(), size_of::<About>()), (0x40, 0x28));
    }

    #[test]
    fn each_function_once() {
        assert!(functions().is_sorted_by(|a, b| a.0 < b.0));
    }
}

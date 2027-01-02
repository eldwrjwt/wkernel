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
    gpu::{self, host, share},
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
    done: Mutex<Finished>,
    /// The last work that is done.
    fence: AtomicU32,
}
#[derive(Clone, Copy, Debug, PartialEq)]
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
    let list = |l: &[String]| (7, l.iter().flat_map(|s| s.encode_utf16().chain([0])).chain([0]).flat_map(u16::to_le_bytes).collect());
    let names = hardware(d);
    let keys: [Key; 4] = [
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
                // Without a name dxgkrnl takes no adapter that draws.
                ("UserModeDriverName", list(&gpu::drivers())),
                ("DriverDesc", text(&d.name)), ("ProviderName", text("wkernel")), ("MatchingDeviceId", text(&names[3])),
            ],
        ),
    ];
    keep(&keys)
}
/// A key under the control set, and its values with their kinds.
pub type Key<'a> = (String, Vec<(&'a str, (u32, Vec<u8>))>);
pub fn number(n: u32) -> (u32, Vec<u8>) {
    (4, n.to_le_bytes().to_vec())
}
pub fn text(s: &str) -> (u32, Vec<u8>) {
    (1, s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect())
}
/// Writes such keys for as long as the system runs.
pub fn keep(keys: &[Key]) -> std::result::Result<(), wk_registry::Error> {
    const SET: &str = r"\Registry\Machine\SYSTEM\CurrentControlSet";
    let mut r = registry();
    let o = CreateOptions { volatile: true, ..Default::default() };
    for (key, values) in keys {
        let mut k = r.open_key(None, &utf16(SET), false)?;
        for part in key.split('\\') {
            k = r.create_key(Some(k), &utf16(part), &o)?.0;
        }
        for (name, (kind, data)) in values {
            r.set_value(k, &utf16(name), *kind, data)?;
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
    let r = register(driver, SERVICE, INITIALIZE, &functions());
    note!("the driver of the host's GPU is registered: {r:#x}");
}
pub extern "efiapi" fn refuse(_device: u64, p: u64) -> Status {
    io::finish(p, INVALID_DEVICE_REQUEST);
    INVALID_DEVICE_REQUEST
}

// The driver.

/// The version of DRIVER_INITIALIZATION_DATA and of KMDDOD_INITIALIZATION_DATA, and the control code
/// of dxgkrnl's device that returns the address of DxgkInitialize. Observed from BasicRender.sys and
/// BasicDisplay.sys.
const VERSION: u32 = 0x11007;
const INITIALIZE: u32 = 0x23_0047;
/// DXGKDDI_WDDMv2: the first that lets a GPU use the addresses of processes. Ours does: the host's
/// Vulkan runs in them. Concluded from 0x3200 for 3.2, observed from BasicRender.sys.
const WDDM: u32 = 0x2000;

/// Gives dxgkrnl the functions of a driver of ours, through the function that it returns for `code`.
pub fn register(driver: u64, service: &str, code: u32, functions: &[(u64, *const ())]) -> Status {
    let (mut name, mut key) = ([0u64; 2], [0u64; 2]);
    io::string(name.as_mut_ptr() as u64, r"\Device\DxgKrnl");
    io::string(key.as_mut_ptr() as u64, &format!(r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\{service}"));
    let (mut file, mut device) = (0, 0);
    let r = io::IoGetDeviceObjectPointer(name.as_ptr() as u64, 0, &mut file, &mut device);
    if r != SUCCESS {
        return r;
    }
    let mut initialize = 0u64;
    let r = io::internal_control(device, code, &raw mut initialize as u64, 8);
    if r != SUCCESS || initialize == 0 {
        return if r == SUCCESS { NOT_SUPPORTED } else { r };
    }
    // A version, and a function in each place after it. More than there are.
    let table = ex::zeroed(8 * 256);
    unsafe { vm::write(table, VERSION) };
    for &(i, f) in functions {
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
        (19, create_allocation as *const ()),
        (20, destroy_allocation as *const ()),
        (21, describe_allocation as *const ()),
        (22, standard_allocation as *const ()),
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
        // ControlInterrupt, DestroyDevice
        (48, yes),
        (50, yes),
        (51, open_allocation as *const ()),
        (52, close_allocation as *const ()),
        // Render
        (53, no),
        (54, present as *const ()),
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
        (87, calibrate as *const ()),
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

/// What was done and is still to be reported, and whether somebody reports.
#[derive(Default)]
struct Finished {
    done: Vec<Done>,
    reporting: bool,
}
impl Finished {
    /// All there is, for a thread that wants to report or goes on with it. If it gets nothing, it is done.
    fn next(&mut self, goes_on: bool) -> Vec<Done> {
        if self.reporting && !goes_on {
            return vec![];
        }
        self.reporting = !self.done.is_empty();
        std::mem::take(&mut self.done)
    }
}
/// The DPC: reports what has been done since the last time. Several threads may run it at once, but dxgkrnl
/// takes the last fence it hears of for the last that was reached. So one of them reports for all.
extern "efiapi" fn report() {
    let mut goes_on = false;
    loop {
        let done = own().done.lock().next(goes_on);
        if done.is_empty() {
            return;
        }
        goes_on = true;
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
}
fn finished(d: Done) {
    own().done.lock().done.push(d);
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

/// The clock of the GPU beside that of the processor, for timestamps. All nodes have the same.
/// Observed: dxgkrnl asks when a program does. What it takes are the ticks in a second, those of the GPU
/// and those of KeQueryPerformanceCounter; the flags after them were 0.
extern "efiapi" fn calibrate(_a: u64, _node: u32, _engine: u32, p: u64) -> Status {
    let Some(t) = gpu::time::now() else { return NOT_SUPPORTED };
    unsafe { vm::write(p, [t.frequency, t.gpu, crate::kernel::uptime_at(t.host)]) };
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

// Memory. That of the host's Vulkan is not seen here. What is: surfaces that another adapter reads,
// the one with the screen. Our driver copies a picture there, and that adapter shows it. And images
// that several devices use, whose memory `gpu::share` keeps for as long as the allocation is there.

/// A surface for two adapters: rows of pixels in system memory. Also what our driver in the
/// process is told of it, in this form.
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(C)]
struct Surface {
    width: u32,
    height: u32,
    pitch: u32,
    size: u32,
    /// D3DDDIFORMAT
    format: u32,
}
impl Surface {
    /// As the documentation demands it for two adapters: rows begin at multiples of 128 bytes, and
    /// their number is a multiple of 4. None: not possible.
    fn new(width: u32, height: u32, format: u32) -> Option<Self> {
        /// The largest texture of Direct3D 11.
        const MOST: u32 = 16384;
        let pixel = match format {
            // A8R8G8B8, X8R8G8B8, A2B10G10R10, A8B8G8R8, X8B8G8R8
            21 | 22 | 31..=33 => 4,
            // A16B16G16R16F
            113 => 8,
            _ => return None,
        };
        if !(1..=MOST).contains(&width) || !(1..=MOST).contains(&height) {
            return None;
        }
        let pitch = (width * pixel).next_multiple_of(128);
        Some(Self { width, height, pitch, size: pitch.checked_mul(height.next_multiple_of(4))?, format })
    }
    /// What a program wrote may come here, so it is taken only if it is what we would have said.
    fn told(at: u64, size: u32) -> Option<Self> {
        let s: Self = (size as usize == size_of::<Self>()).then(|| unsafe { vm::read(at) })?;
        (Self::new(s.width, s.height, s.format) == Some(s)).then_some(s)
    }
    /// The bits from which red, green and blue begin, and how many each has.
    fn colours(&self) -> Option<([u32; 3], u32)> {
        match self.format {
            21 | 22 => Some(([16, 8, 0], 8)),
            32 | 33 => Some(([0, 8, 16], 8)),
            31 => Some(([0, 10, 20], 10)),
            _ => None,
        }
    }
}

/// What our driver in the process tells of a shared image. The rest is for the driver where it is opened.
#[derive(Clone, Copy)]
#[repr(C)]
struct Image {
    /// `gpu::share`'s.
    number: i32,
    width: u32,
    height: u32,
    rest: [u32; 9],
}
/// What our handles are, of allocations and of each time that one is open.
#[derive(Clone, Copy)]
#[repr(C)]
struct Memory {
    /// All zero if it is an image, which the processor does not see.
    surface: Surface,
    /// 0 if it is a surface.
    image: i32,
    /// The host process that has the image open.
    who: u32,
}
impl Memory {
    fn told(at: u64, size: u32) -> Option<Self> {
        if size as usize == size_of::<Image>() {
            let i: Image = unsafe { vm::read(at) };
            let surface = Surface { width: 0, height: 0, pitch: 0, size: 0, format: 0 };
            return (i.number > 0).then_some(Self { surface, image: i.number, who: 0 });
        }
        Some(Self { surface: Surface::told(at, size)?, image: 0, who: 0 })
    }
    /// Our handle, or 0.
    fn keep(self) -> u64 {
        let h = ex::zeroed(size_of::<Self>() as u64);
        if h != 0 {
            unsafe { vm::write(h, self) };
        }
        h
    }
    /// What `keep` has given is not needed any more.
    fn drop(handle: u64) {
        ex::free(handle);
    }
}

/// DXGKARG_CREATEALLOCATION
#[derive(Clone, Copy)]
#[repr(C)]
struct CreateAllocation {
    private: u64,
    private_size: u32,
    count: u32,
    allocations: u64,
    resource: u64,
    flags: u32,
}
/// DXGK_ALLOCATIONINFO
#[derive(Clone, Copy)]
#[repr(C)]
struct Allocation {
    private: u64,
    private_size: u32,
    alignment: u32,
    size: u64,
    size_swizzled: u64,
    bank: u32,
    /// Segments: the one it is best in, sets of those for reading and for writing, for eviction.
    preferred: u32,
    segments: [u32; 3],
    renaming: u32,
    handle: u64,
    flags: u32,
    hint: u64,
    priority: u32,
}
/// The processor sees it, and may keep it in its caches.
const VISIBLE_AND_CACHED: u32 = 1 | 1 << 2;
/// D3DDDI_ALLOCATIONPRIORITY_NORMAL
const NORMAL: u32 = 0x7800_0000;

extern "efiapi" fn create_allocation(_a: u64, p: u64) -> Status {
    let c: CreateAllocation = unsafe { vm::read(p) };
    let infos = (0..u64::from(c.count)).map(|i| c.allocations + i * size_of::<Allocation>() as u64);
    let memory = |i: u64| {
        let a: Allocation = unsafe { vm::read(i) };
        Some((a, Memory::told(a.private, a.private_size)?))
    };
    if !infos.clone().all(|i| memory(i).is_some()) {
        note!("an allocation that is neither a surface for two adapters nor a shared image");
        return INVALID_PARAMETER;
    }
    for (n, i) in infos.clone().enumerate() {
        let made = memory(i).ok_or(INVALID_PARAMETER).and_then(|(a, m)| {
            let handle = m.keep();
            if handle == 0 {
                return Err(NO_MEMORY);
            }
            if m.image != 0 && !share::attach(m.image) {
                Memory::drop(handle);
                return Err(INVALID_PARAMETER);
            }
            Ok((a, m, handle))
        });
        let (mut a, m, handle) = match made {
            Ok(m) => m,
            Err(e) => {
                infos.take(n).for_each(|i| destroyed(unsafe { vm::read(i + offset_of!(Allocation, handle) as u64) }));
                return e;
            }
        };
        a.handle = handle;
        // An image has its memory elsewhere, but nothing is no size.
        a.size = u64::from(m.surface.size.max(1)).next_multiple_of(vm::PAGE);
        (a.alignment, a.size_swizzled, a.bank, a.renaming, a.hint) = (0, 0, 0, 0, 0);
        (a.preferred, a.segments, a.priority) = (1, [1, 1, 0], NORMAL);
        a.flags |= VISIBLE_AND_CACHED;
        unsafe { vm::write(i, a) };
    }
    if c.resource == 0 {
        unsafe { vm::write(p + offset_of!(CreateAllocation, resource) as u64, HANDLE) };
    }
    SUCCESS
}
fn destroyed(handle: u64) {
    let m: Memory = unsafe { vm::read(handle) };
    if m.image != 0 {
        share::free(m.image);
    }
    Memory::drop(handle);
}
fn closed(handle: u64) {
    let m: Memory = unsafe { vm::read(handle) };
    if m.image != 0 {
        share::close(m.image, m.who);
    }
    Memory::drop(handle);
}
/// DXGKARG_DESTROYALLOCATION: a number, and a list of handles.
fn each_handle(p: u64, f: fn(u64)) -> Status {
    let (count, list): (u32, u64) = unsafe { (vm::read(p), vm::read(p + 8)) };
    (0..u64::from(count)).for_each(|i| f(unsafe { vm::read(list + 8 * i) }));
    SUCCESS
}
extern "efiapi" fn destroy_allocation(_a: u64, p: u64) -> Status {
    each_handle(p, destroyed)
}
/// DXGKARG_DESCRIBEALLOCATION: our handle, then its size, format, samples and refresh rate.
extern "efiapi" fn describe_allocation(_a: u64, p: u64) -> Status {
    unsafe {
        let Memory { surface: s, .. } = vm::read(vm::read(p));
        vm::write(p + 8, [s.width, s.height, s.format, 1, 0, 0, 0, 0]);
    }
    SUCCESS
}

/// DXGKARG_GETSTANDARDALLOCATIONDRIVERDATA: what dxgkrnl itself makes.
#[derive(Clone, Copy)]
#[repr(C)]
struct Standard {
    kind: u32,
    data: u64,
    private: u64,
    private_size: u32,
    resource: u64,
    resource_size: u32,
}
/// D3DKMDT_GDISURFACEDATA
#[derive(Clone, Copy)]
#[repr(C)]
struct GdiSurface {
    width: u32,
    height: u32,
    format: u32,
    kind: u32,
    flags: u32,
    /// The answer.
    pitch: u32,
}
extern "efiapi" fn standard_allocation(_a: u64, p: u64) -> Status {
    /// The kind, and that of the surface: of GDI, a texture for two adapters. Observed.
    const STAGING: u32 = 3;
    const GDI: u32 = 4;
    const TWO_ADAPTERS: u32 = 7;
    let s: Standard = unsafe { vm::read(p) };
    let about = |kind| {
        note!("dxgkrnl wants standard memory of kind {kind:?} from the host's GPU");
        NOT_SUPPORTED
    };
    if s.kind != GDI && s.kind != STAGING {
        return about((s.kind, 0));
    }
    // First without a buffer, for the size.
    if s.private == 0 {
        unsafe {
            vm::write(p + offset_of!(Standard, private_size) as u64, size_of::<Surface>() as u32);
            vm::write(p + offset_of!(Standard, resource_size) as u64, 0u32);
        }
        return SUCCESS;
    }
    let (surface, pitch) = if s.kind == STAGING {
        // D3DKMDT_STAGINGSURFACEDATA: width, height, and the pitch is the answer. It is A8R8G8B8.
        let [width, height]: [u32; 2] = unsafe { vm::read(s.data) };
        (Surface::new(width, height, 21), 8)
    } else {
        let g: GdiSurface = unsafe { vm::read(s.data) };
        if g.kind != TWO_ADAPTERS {
            return about((g.kind, g.format));
        }
        (Surface::new(g.width, g.height, g.format), offset_of!(GdiSurface, pitch) as u64)
    };
    let Some(surface) = surface else { return about((s.kind, 0)) };
    if (s.private_size as usize) < size_of::<Surface>() {
        return BUFFER_TOO_SMALL;
    }
    unsafe {
        vm::write(s.private, surface);
        vm::write(s.data + pitch, surface.pitch);
    }
    SUCCESS
}
/// DXGKARG_OPENALLOCATION: a number, and DXGK_OPENALLOCATIONINFO for each. Who may open them is
/// dxgkrnl's to decide, and has been by now.
extern "efiapi" fn open_allocation(_d: u64, p: u64) -> Status {
    const READ_ONLY: u32 = 2;
    let (count, list): (u32, u64) = unsafe { (vm::read(p), vm::read(p + 8)) };
    let flags: u32 = unsafe { vm::read(p + 0x1C) };
    let infos = (0..u64::from(count)).map(|i| list + 0x20 * i);
    let open = |i: u64| {
        let mut m = Memory::told(unsafe { vm::read(i + 8) }, unsafe { vm::read(i + 0x10) }).ok_or(INVALID_PARAMETER)?;
        if m.image != 0 {
            // Vulkan takes memory for reading and writing alike, so that is more than was allowed.
            if flags & READ_ONLY != 0 {
                note!("a shared image is opened for reading only");
                return Err(ACCESS_DENIED);
            }
            m.who = share::open(m.image).ok_or(INVALID_PARAMETER)?;
        }
        match m.keep() {
            0 => {
                if m.image != 0 {
                    share::close(m.image, m.who);
                }
                Err(NO_MEMORY)
            }
            handle => Ok(handle),
        }
    };
    for (n, i) in infos.clone().enumerate() {
        match open(i) {
            Ok(handle) => unsafe { vm::write(i + 0x18, handle) },
            Err(e) => {
                infos.take(n).for_each(|i| closed(unsafe { vm::read(i + 0x18) }));
                return e;
            }
        }
    }
    SUCCESS
}
/// DXGKARG_CLOSEALLOCATION, like the one for destroying.
extern "efiapi" fn close_allocation(_d: u64, p: u64) -> Status {
    each_handle(p, closed)
}

/// DXGKARG_PRESENT
#[derive(Clone, Copy)]
#[repr(C)]
struct Present {
    /// Where commands go, and after the call where they end.
    commands: u64,
    size: u32,
    private: u64,
    private_size: u32,
    /// For each allocation: our handle and where it is. The second is the source, the third the target.
    allocations: u64,
    patches: u64,
    patches_size: u32,
    pass: u32,
    color: u32,
    /// Left, top, right, bottom.
    to: [i32; 4],
    from: [i32; 4],
    count: u32,
    parts: u64,
    interval: u32,
    flags: u32,
}
impl Surface {
    /// Copies a part, which is inside of both. `x` and `y` are where it is in this one.
    fn copy_part(&self, from: &[u8], (x, y): (usize, usize), to: &Surface, out: &mut [u8], part: [usize; 4]) -> Option<()> {
        let [left, top, right, bottom] = part;
        let (source, target) = (self.colours()?, to.colours().filter(|c| c.1 == 8)?);
        for row in 0..bottom - top {
            let from = from.get((y + row) * self.pitch as usize + 4 * x..)?.get(..4 * (right - left))?;
            let out = out.get_mut((top + row) * to.pitch as usize + 4 * left..)?.get_mut(..4 * (right - left))?;
            if source == target {
                out.copy_from_slice(from);
                continue;
            }
            for (from, out) in from.chunks_exact(4).zip(out.chunks_exact_mut(4)) {
                let pixel = u32::from_le_bytes(from.try_into().ok()?);
                let colour = |i: usize| (pixel >> (source.0[i] + source.1 - 8) & 0xFF) << target.0[i];
                out.copy_from_slice(&(0xFF00_0000 | colour(0) | colour(1) | colour(2)).to_le_bytes());
            }
        }
        Some(())
    }
}

/// A picture that dxgkrnl shows in a window by itself: it has it copied to memory of its own, and
/// goes on with the processor. So the copy is made here and now, and nothing is left for an engine
/// but to say that it is done. Our driver in the process has waited for the GPU before it asks.
extern "efiapi" fn present(_context: u64, p: u64) -> Status {
    /// Blt alone, of the kinds and options.
    const BLT: u32 = 1;
    /// What the buffer of commands is given, as an empty one would not be sent.
    const NOTHING: u32 = 8;
    let c: Present = unsafe { vm::read(p) };
    if c.flags != BLT || c.size < NOTHING {
        note!("the host's GPU is to present with flags {:#x}", c.flags);
        return NOT_SUPPORTED;
    }
    let [_, source, target]: [[u64; 4]; 3] = unsafe { vm::read(c.allocations) };
    if source[0] == 0 || target[0] == 0 {
        return INVALID_PARAMETER;
    }
    if [source, target].iter().any(|a| unsafe { vm::read::<Memory>(a[0]) }.image != 0) {
        note!("dxgkrnl wants to show a shared image");
        return NOT_SUPPORTED;
    }
    let bytes = |a: [u64; 4]| unsafe {
        let Memory { surface: s, .. } = vm::read(a[0]);
        (s, std::slice::from_raw_parts_mut(a[1] as *mut u8, s.size as usize))
    };
    let ((from, source), (to, target)) = (bytes(source), bytes(target));
    for i in 0..u64::from(c.count) {
        let r: [i32; 4] = unsafe { vm::read(c.parts + 16 * i) };
        // It is not made larger or smaller.
        let moved = |n: usize| usize::try_from(i64::from(r[n]) - i64::from(c.to[n]) + i64::from(c.from[n])).ok();
        let part = r.map(|v| usize::try_from(v).unwrap_or(usize::MAX));
        let size = |r: [i32; 4]| (i64::from(r[2]) - i64::from(r[0]), i64::from(r[3]) - i64::from(r[1]));
        let same_size = size(c.to) == size(c.from);
        let (Some(x), Some(y), true) = (moved(0), moved(1), same_size) else { return NOT_SUPPORTED };
        let fits = part[0] <= part[2] && part[1] <= part[3] && part[2] <= to.width as usize && part[3] <= to.height as usize;
        if !fits || x + part[2] - part[0] > from.width as usize || y + part[3] - part[1] > from.height as usize {
            return INVALID_PARAMETER;
        }
        if from.copy_part(source, (x, y), &to, target, part).is_none() {
            return NOT_SUPPORTED;
        }
    }
    unsafe { vm::write(p, c.commands + u64::from(NOTHING)) };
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
        // Observed: with those, the buffer for commands has to be in a segment.
        vm::write(p + offset_of!(CreateContext, buffer) as u64, [0x1000u32, u32::from(virtual_addresses), 0, 16, 16, 0, caps]);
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
/// And makes surfaces for two adapters, CrossAdapterResource: by that dxgi knows that our pictures
/// can be shown by the adapter with the screen.
const MEMORY: u32 = 1 << 4 | 1 << 5 | 1 << 7;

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
    fn one_thread_reports() {
        let (a, b) = (Done::Work(1), Done::Work(2));
        let mut f = Finished { done: vec![a], ..Default::default() };
        assert_eq!(f.next(false), [a]);
        f.done.push(b);
        assert_eq!(f.next(false), []);
        assert_eq!((f.next(true), f.next(true)), (vec![b], vec![]));
        f.done.push(a);
        assert_eq!(f.next(false), [a]);
    }
    #[test]
    fn layouts() {
        // As observed from BasicRender.sys.
        assert_eq!((offset_of!(Caps, nodes), offset_of!(Caps, wddm)), (0x4C, 0x150));
        assert_eq!((offset_of!(Caps, preemption), offset_of!(Caps, supports)), (0x210, 0x218));
        assert!(size_of::<Caps>() <= 0x250);
        assert_eq!((offset_of!(Submit, fence), offset_of!(CreateContext, buffer)), (0x3C, 0x24));
        assert_eq!((size_of::<Bus>(), size_of::<About>()), (0x40, 0x28));
        assert_eq!((size_of::<Allocation>(), offset_of!(Allocation, handle), offset_of!(Allocation, priority)), (0x58, 0x38, 0x50));
        assert_eq!((offset_of!(Present, to), offset_of!(Present, parts), offset_of!(Present, flags)), (0x3C, 0x60, 0x6C));
        assert_eq!((offset_of!(CreateAllocation, resource), offset_of!(Standard, resource_size)), (0x18, 0x28));
    }

    #[test]
    fn surfaces_for_two_adapters() {
        let s = Surface::new(1001, 701, 21).unwrap();
        assert_eq!((s.pitch, s.size), (4096, 4096 * 704));
        assert_eq!(Surface::new(1, 1, 113).map(|s| (s.pitch, s.size)), Some((128, 512)));
        assert!([(0, 1, 21), (1, 16385, 21), (1, 1, 20), (u32::MAX, 1, 21)].iter().all(|&(w, h, f)| Surface::new(w, h, f).is_none()));
    }

    #[test]
    fn allocations() {
        let good = Surface::new(64, 64, 21).unwrap();
        let create = |s: &Surface, size: u32| {
            let mut a: Allocation = unsafe { std::mem::zeroed() };
            (a.private, a.private_size) = (s as *const _ as u64, size);
            let c = CreateAllocation { private: 0, private_size: 0, count: 1, allocations: &raw mut a as u64, resource: 0, flags: 0 };
            (create_allocation(0, &raw const c as u64), a)
        };
        let size = size_of::<Surface>() as u32;
        // No more memory than the rows have, and no rows outside of it.
        for bad in [Surface { size: 4096, ..good }, Surface { pitch: 1 << 20, ..good }, Surface { height: 1 << 20, ..good }] {
            assert_eq!(create(&bad, size).0, INVALID_PARAMETER);
        }
        assert_eq!(create(&good, size - 4).0, INVALID_PARAMETER);
    }

    #[test]
    fn parts_of_pictures() {
        let (from, to) = (Surface::new(4, 4, 31).unwrap(), Surface::new(4, 4, 21).unwrap());
        let mut source = vec![0; from.size as usize];
        let pixel = 0x3FFu32 | 0x200 << 10 | 0x004 << 20;
        source[2 * 128 + 4..][..4].copy_from_slice(&pixel.to_le_bytes());
        let mut target = vec![0x11; to.size as usize];
        from.copy_part(&source, (1, 2), &to, &mut target, [3, 0, 4, 2]).unwrap();
        // As blue, green, red.
        assert_eq!((&target[8..16], &target[128 + 12..][..4]), (&[0x11, 0x11, 0x11, 0x11, 1, 0x80, 0xFF, 0xFF][..], &[0, 0, 0, 0xFF][..]));
        assert_eq!(&target[2 * 128 + 12..][..4], &[0x11; 4]);
        to.copy_part(&target, (3, 0), &to, &mut source, [0, 0, 1, 1]).unwrap();
        assert_eq!(&source[..4], &[1, 0x80, 0xFF, 0xFF]);
        assert!(Surface::new(4, 4, 113).unwrap().copy_part(&source, (0, 0), &to, &mut target, [0, 0, 1, 1]).is_none());
    }

    #[test]
    fn each_function_once() {
        assert!(functions().is_sorted_by(|a, b| a.0 < b.0));
    }
}

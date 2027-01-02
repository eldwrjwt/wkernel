//! A display driver of our own for the screen, display-only: dxgkrnl gives it pictures in system
//! memory and it copies them to the screen. Unlike BasicDisplay.sys it has a monitor that can be
//! unplugged, so that the screen can change its size while Windows runs.
//!
//! What a driver that draws as well would replace: the table with which it registers, `present`,
//! where it would show a surface instead of copying one, and `about`. The monitor and the modes
//! would stay.
//!
//! All declarations are from Microsoft's public documentation. What that does not say was seen
//! while Microsoft's own drivers ran here, and is marked as observed.
use super::{
    ex, io,
    image,
    miniport::{self, keep, number, text},
    monitor::{Monitor, Plug},
    pnp, state, work,
};
use crate::{
    kernel::kernel,
    lock::Bell,
    screen::{self, Canvas},
    status::*,
    vm,
};
use std::{
    sync::atomic::{AtomicU64, Ordering::*},
    time::Instant,
};

pub const SERVICE: &str = "WkDisplay";

#[derive(Default)]
pub struct State {
    /// What dxgkrnl has given us to call: DXGKRNL_INTERFACE.
    interface: AtomicU64,
    plug: Plug,
    /// Where the screen's memory is mapped, and where in it the pictures go.
    memory: AtomicU64,
    canvas: Canvas,
    /// There is something for `follow` to do.
    bell: Bell,
}
fn own() -> &'static State {
    &state().display
}

/// What stands for the adapter: there is one, and it is never looked at.
const HANDLE: u64 = 1;
/// The one source of pictures, and the one target, where the monitor is.
const SOURCE: u32 = 0;
const TARGET: u32 = 0;

/// What a setup would write. Nothing of it stays in the system's files.
fn install(device: &str, class: &str) -> std::result::Result<(), wk_registry::Error> {
    const NAME: &str = "wkernel screen";
    keep(&[
        (format!(r"Services\{SERVICE}"), vec![("Type", number(1)), ("Start", number(3)), ("ErrorControl", number(0))]),
        (
            format!(r"Enum\{device}"),
            vec![
                ("DeviceDesc", text(NAME)),
                ("Service", text(SERVICE)),
                ("ClassGUID", text(pnp::DISPLAY.1)),
                ("Driver", text(class)),
                ("ConfigFlags", number(0)),
            ],
        ),
        (format!(r"Enum\{device}\Device Parameters"), vec![]),
        (format!(r"Control\Class\{class}"), vec![("DriverDesc", text(NAME)), ("ProviderName", text("wkernel"))]),
    ])
}

/// Makes the device and its driver, in place of BasicDisplay.sys. dxgkrnl is there.
pub fn add() {
    own().plug.put(Some(Monitor { size: screen::size(), refresh: REFRESH, dpi: screen::dpi() }));
    let driver = io::plain_driver(SERVICE, miniport::refuse);
    let device = format!(r"ROOT\{SERVICE}\0000");
    let Ok(class) = pnp::add_display(driver, SERVICE, &device) else { return gap!("no device for the screen") };
    if let Err(e) = install(&device, &class) {
        return gap!("the screen's adapter has no keys: {e:?}");
    }
    let r = miniport::register(driver, SERVICE, pnp::TAKES_SCREENS, &functions());
    note!("the driver of the screen is registered: {r:#x}");
}

const REFRESH: u32 = 60_000;
/// Another monitor is to take the place of this one.
pub fn change(size: (u32, u32), dpi: u32) {
    own().plug.wish(Monitor { size, refresh: REFRESH, dpi }, Instant::now());
    own().bell.ring();
}
/// Does what has its time, as long as the system runs.
pub fn follow() -> ! {
    let own = own();
    loop {
        let (n, now) = (own.bell.count(), Instant::now());
        let (next, again) = own.plug.next(now);
        if let Some(m) = next {
            work::push((image::callable(replug as *const ()), [m.size.0.into(), m.size.1.into(), m.refresh.into(), m.dpi.into()]));
        }
        let whole = pnp::frames().draw(|| own.canvas.tick(&kernel().screen_size, now));
        own.bell.sleep(n, [again, whole].into_iter().flatten().min());
    }
}
extern "efiapi" fn replug(w: u64, h: u64, refresh: u64, dpi: u64) {
    let m = Monitor { size: (w as u32, h as u32), refresh: refresh as u32, dpi: dpi as u32 };
    // Windows has not asked yet.
    if own().interface.load(Acquire) == 0 {
        return own().plug.put(Some(m));
    }
    note!("another monitor: {m:?}");
    for m in [None, Some(m)] {
        own().plug.put(m);
        // DXGK_CHILD_STATUS: StatusConnection, of which child, and whether it is there.
        let s = [1u32, TARGET, m.is_some().into(), 0];
        let r = call(INDICATE_CHILD_STATUS, [&raw const s as u64, 0, 0]);
        if r != SUCCESS {
            gap!("Windows does not hear of a monitor: {r:#x}");
        }
    }
}

/// The functions of DXGKRNL_INTERFACE that are used, by their places.
const INDICATE_CHILD_STATUS: u64 = 4;
const QUERY_VIDPN_INTERFACE: u64 = 18;
/// Its size, as far as it is used.
const INTERFACE: u64 = 8 * 19;
/// Calls a function that takes the handle which the interface has for us, in its second place.
fn call(what: u64, [a, b, c]: [u64; 3]) -> Status {
    let i = own().interface.load(Acquire);
    let (f, handle): (u64, u64) = unsafe { (vm::read(i + 8 * what), vm::read(i + 8)) };
    super::enter(f, [handle, a, b, c]) as Status
}

/// By their places in KMDDOD_INITIALIZATION_DATA.
fn functions() -> [(u64, *const ()); 30] {
    let (yes, no) = (yes as *const (), no as *const ());
    [
        (1, add_device as *const ()),
        (2, start_device as *const ()),
        // StopDevice, RemoveDevice, DispatchIoRequest, InterruptRoutine, DpcRoutine
        (3, yes),
        (4, yes),
        (5, no),
        (6, not_ours as *const ()),
        (7, yes),
        (8, children as *const ()),
        (9, child_status as *const ()),
        (10, descriptor as *const ()),
        // SetPowerState, NotifyAcpiEvent, ResetDevice, Unload, QueryInterface
        (11, yes),
        (12, yes),
        (13, yes),
        (14, yes),
        (15, no),
        (17, about as *const ()),
        // SetPointerPosition, SetPointerShape, Escape, CollectDbgInfo
        (19, yes),
        (20, no),
        (21, no),
        (22, yes),
        (23, is_supported as *const ()),
        (24, recommend as *const ()),
        (25, enumerate as *const ()),
        (26, visible as *const ()),
        (27, commit as *const ()),
        // UpdateActiveVidPnPresentPath, RecommendMonitorModes
        (28, yes),
        (29, yes),
        (31, capability as *const ()),
        (32, present as *const ()),
        (33, release as *const ()),
    ]
}
extern "efiapi" fn yes() -> Status {
    SUCCESS
}
extern "efiapi" fn no() -> Status {
    NOT_SUPPORTED
}
extern "efiapi" fn not_ours() -> u8 {
    0
}
extern "efiapi" fn add_device(_physical: u64, out: u64) -> Status {
    unsafe { vm::write(out, HANDLE) };
    SUCCESS
}
extern "efiapi" fn start_device(_a: u64, _info: u64, interface: u64, sources: u64, children: u64) -> Status {
    let size = u64::from(unsafe { vm::read::<u32>(interface) });
    let copy = ex::zeroed(size.max(INTERFACE));
    unsafe {
        vm::copy(copy, interface, size as usize);
        vm::write(sources, 1u32);
        vm::write(children, 1u32);
    }
    own().interface.store(copy, Release);
    let at = pnp::map_screen();
    own().memory.store(at, Release);
    if at == 0 { NO_MEMORY } else { SUCCESS }
}

/// DXGK_CHILD_DESCRIPTOR: TypeVideoOutput; built in, as it is this machine's only screen; no sensor
/// of how it is turned; and it tells by itself when a monitor comes or goes. Windows does not
/// believe that a screen is as small as a phone's unless it is built in, and then does not choose
/// its scale by it (observed).
extern "efiapi" fn children(_a: u64, to: u64, _size: u32) -> Status {
    // D3DKMDT_VOT_INTERNAL
    const BUILT_IN: u32 = 0x8000_0000;
    const INTERRUPTIBLE: u32 = 4;
    unsafe { vm::write(to, [1u32, BUILT_IN, 0, 0, INTERRUPTIBLE, 0, TARGET]) };
    SUCCESS
}
extern "efiapi" fn child_status(_a: u64, p: u64, _gently: u8) -> Status {
    let kind: u32 = unsafe { vm::read(p) };
    let there = own().plug.now().is_some();
    // StatusConnection
    if kind != 1 {
        return NOT_SUPPORTED;
    }
    unsafe { vm::write(p + 8, u8::from(there)) };
    SUCCESS
}
/// DXGK_DEVICE_DESCRIPTOR: a part of the EDID, from where and how much.
extern "efiapi" fn descriptor(_a: u64, _child: u32, p: u64) -> Status {
    const NO_DESCRIPTOR: Status = 0xC01D_0001;
    const NO_MORE: Status = 0xC01D_0008;
    let ([at, n], to): ([u32; 2], u64) = unsafe { (vm::read(p), vm::read(p + 8)) };
    let Some(m) = own().plug.now() else { return NO_DESCRIPTOR };
    let b = m.edid();
    let Some(part) = b.get(at as usize..).filter(|p| !p.is_empty()) else { return NO_MORE };
    unsafe { vm::store(to, &part[..part.len().min(n as usize)]) };
    SUCCESS
}

extern "efiapi" fn about(_a: u64, p: u64) -> Status {
    let (kind, out, size): (u32, u64, u32) = unsafe { (vm::read(p), vm::read(p + 24), vm::read(p + 32)) };
    if kind != 1 || size < 0x21A {
        return NOT_SUPPORTED;
    }
    unsafe {
        vm::fill(out, size as usize);
        vm::write(out, !0u64);
        // WDDMVersion: 1.2, the first with drivers of this kind. There is no pointer of its own, so
        // it comes in the picture. SupportNonVGA: it gives the screen back as it is.
        vm::write(out + 0x150, 0x1200u32);
        vm::write(out + 0x218, 1u8);
    }
    SUCCESS
}

// Modes.

/// D3DKMDT_VIDPN_SOURCE_MODE: graphics; what is drawn and seen; the line; A8R8G8B8, sRGB, direct.
#[derive(Clone, Copy)]
#[repr(C)]
struct SourceMode {
    id: u32,
    kind: u32,
    size: (u32, u32),
    seen: (u32, u32),
    line: u32,
    format: [u32; 3],
}
/// D3DKMDT_VIDPN_TARGET_MODE with D3DKMDT_VIDEO_SIGNAL_INFO in it.
#[derive(Clone, Copy)]
#[repr(C)]
struct TargetMode {
    id: u32,
    signal: Signal,
    preference: u32,
    /// From WDDM 2.9 on: the lowest rate of a monitor with a variable one.
    lowest: (u32, u32),
}
#[derive(Clone, Copy)]
#[repr(C)]
struct Signal {
    standard: u32,
    total: (u32, u32),
    active: (u32, u32),
    vertical: (u32, u32),
    horizontal: (u32, u32),
    clock: u64,
    order: u32,
}
const _: () = assert!(std::mem::offset_of!(TargetMode, signal) == 8 && std::mem::offset_of!(TargetMode, preference) == 64);
/// A handle with its table of functions, as all objects of the VidPN manager come.
#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Of {
    handle: u64,
    table: u64,
}
impl Of {
    fn call(&self, n: u64, [a, b, c]: [u64; 3]) -> Status {
        super::enter(unsafe { vm::read(self.table + 8 * n) }, [self.handle, a, b, c]) as Status
    }
}
/// A VidPN: its table begins with a version.
fn vidpn(handle: u64) -> std::result::Result<Of, Status> {
    let mut table = 0u64;
    let query: u64 = unsafe { vm::read(own().interface.load(Acquire) + 8 * QUERY_VIDPN_INTERFACE) };
    match super::enter(query, [handle, 1, &raw mut table as u64, 0]) as Status {
        SUCCESS => Ok(Of { handle, table: table + 8 }),
        e => Err(e),
    }
}
/// Functions of a VidPN, for sources and, after them, for targets.
const TOPOLOGY: u64 = 0;
const ACQUIRE: [u64; 2] = [1, 6];
const RELEASE: [u64; 2] = [2, 7];
const CREATE: [u64; 2] = [3, 8];
const ASSIGN: [u64; 2] = [4, 9];
/// Of a set of modes, which are the same for both.
const PINNED: u64 = 3;
const RELEASE_MODE: u64 = 4;
const NEW_MODE: u64 = 5;
const ADD_MODE: u64 = 6;

/// What is pinned of the modes of the source or the target.
fn pinned<T: Copy>(v: &Of, side: usize, id: u32) -> std::result::Result<Option<T>, Status> {
    let mut set = Of::default();
    let r = v.call(ACQUIRE[side], [id.into(), &raw mut set.handle as u64, &raw mut set.table as u64]);
    if r != SUCCESS {
        return Err(r);
    }
    let mut mode = 0u64;
    let r = set.call(PINNED, [&raw mut mode as u64, 0, 0]);
    let m = (r == SUCCESS && mode != 0).then(|| unsafe { vm::read::<T>(mode) });
    if m.is_some() {
        set.call(RELEASE_MODE, [mode, 0, 0]);
    }
    v.call(RELEASE[side], [id.into(), set.handle, 0]);
    Ok(m)
}
/// Gives the source or the target a set with this mode only.
fn only<T>(v: &Of, side: usize, id: u32, mode: impl FnOnce(u32) -> T) -> Status {
    let mut set = Of::default();
    let r = v.call(CREATE[side], [id.into(), &raw mut set.handle as u64, &raw mut set.table as u64]);
    if r != SUCCESS {
        return r;
    }
    let mut at = 0u64;
    let mut r = set.call(NEW_MODE, [&raw mut at as u64, 0, 0]);
    if r == SUCCESS {
        // The identifier is theirs.
        unsafe { vm::write(at, mode(vm::read(at))) };
        r = set.call(ADD_MODE, [at, 0, 0]);
        if r != SUCCESS {
            set.call(RELEASE_MODE, [at, 0, 0]);
        }
    }
    if r == SUCCESS {
        r = v.call(ASSIGN[side], [id.into(), set.handle, 0]);
    }
    if r != SUCCESS {
        v.call(RELEASE[side], [id.into(), set.handle, 0]);
    }
    r
}

/// DXGKARG_ISSUPPORTEDVIDPN: with one source and one target whatever gets here can be.
extern "efiapi" fn is_supported(_a: u64, p: u64) -> Status {
    unsafe { vm::write(p + 8, 1u8) };
    SUCCESS
}
extern "efiapi" fn recommend(_a: u64, _p: u64) -> Status {
    // STATUS_GRAPHICS_NO_RECOMMENDED_FUNCTIONAL_VIDPN
    0xC01E_0323
}
/// DXGKARG_ENUMVIDPNCOFUNCMODALITY: what goes with what is pinned already.
extern "efiapi" fn enumerate(_a: u64, p: u64) -> Status {
    let (handle, pivot): (u64, u32) = unsafe { (vm::read(p), vm::read(p + 8)) };
    let r = modes(handle, pivot);
    r.inspect_err(|e| gap!("no modes for the screen: {e:#x}")).err().unwrap_or(SUCCESS)
}
fn modes(handle: u64, pivot: u32) -> std::result::Result<(), Status> {
    const SOURCES: u32 = 1;
    const TARGETS: u32 = 2;
    const SCALING: u32 = 3;
    const ROTATION: u32 = 4;
    const UNPINNED: u32 = 254;
    let ok = |r| if r == SUCCESS { Ok(()) } else { Err(r) };
    let v = vidpn(handle)?;
    let mut t = Of::default();
    ok(v.call(TOPOLOGY, [&raw mut t.handle as u64, &raw mut t.table as u64, 0]))?;
    // The one path, from its source and its target: AcquirePathInfo.
    let mut path = 0u64;
    if t.call(4, [SOURCE.into(), TARGET.into(), &raw mut path as u64]) != SUCCESS {
        return Ok(());
    }
    let Some(m) = own().plug.now() else { return Ok(()) };
    let free = |side| match side {
        0 => pinned::<SourceMode>(&v, 0, SOURCE).map(|m| m.is_none()),
        _ => pinned::<TargetMode>(&v, 1, TARGET).map(|m| m.is_none()),
    };
    let mut r = Ok(());
    if pivot != SOURCES && free(0).unwrap_or_else(|e| (r = Err(e), false).1) {
        let mode = |id| SourceMode { id, kind: 1, size: m.size, seen: m.size, line: 4 * m.size.0, format: [21, 2, 1] };
        r = r.and(ok(only(&v, 0, SOURCE, mode)));
    }
    if pivot != TARGETS && free(1).unwrap_or_else(|e| (r = Err(e), false).1) {
        // D3DKMDT_FREQUENCY_NOTSPECIFIED: nothing is scanned out, and Windows takes no numbers from
        // a driver that only shows (observed, and so the value and that the last is left as it was).
        const OPEN: (u32, u32) = (!1, !1);
        let mode = |id| TargetMode {
            id,
            // D3DKMDT_VSS_OTHER, progressive
            signal: Signal { standard: 255, total: m.size, active: m.size, vertical: OPEN, horizontal: OPEN, clock: OPEN.0.into(), order: 1 },
            // Preferred
            preference: 1,
            lowest: (!0, !0),
        };
        r = r.and(ok(only(&v, 1, TARGET, mode)));
    }
    // Neither made larger nor turned by us: how it is now, and what there is.
    let mut way: [u32; 4] = unsafe { vm::read(path + 12) };
    if pivot != SCALING && way[0] == UNPINNED {
        way[1] = 1;
    }
    if pivot != ROTATION && way[2] == UNPINNED {
        // Not turned, and counted from there: without the second no rotation gets pinned (observed).
        way[3] = 1 | 1 << 4;
    }
    unsafe { vm::write(path + 12, way) };
    // UpdatePathSupportInfo, ReleasePathInfo
    r = r.and(ok(t.call(7, [path, 0, 0])));
    t.call(8, [path, 0, 0]);
    r
}
/// DXGKARG_COMMITVIDPN
extern "efiapi" fn commit(_a: u64, p: u64) -> Status {
    let handle: u64 = unsafe { vm::read(p) };
    match vidpn(handle).and_then(|v| pinned::<SourceMode>(&v, 0, SOURCE)) {
        Ok(Some(m)) => {
            note!("Windows shows {:?} now", m.size);
            pnp::frames().draw(|| {
                let Some((at, n)) = own().canvas.begin(&kernel().screen_size, m.size) else { return };
                // What was there is of another size. Its memory goes back to the host.
                let how = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
                if unsafe { libc::fallocate(kernel().screen.load(Acquire), how, at as i64, n as i64) } != 0 {
                    gap!("the screen's memory is not emptied");
                }
            });
            SUCCESS
        }
        // Without a monitor. The last picture stays.
        Ok(None) => SUCCESS,
        Err(e) => e,
    }
}
extern "efiapi" fn visible(_a: u64, _p: u64) -> Status {
    SUCCESS
}
/// DXGKARG_QUERYVIDPNHWCAPABILITY: nothing that is done to a picture is done here.
extern "efiapi" fn capability(_a: u64, p: u64) -> Status {
    unsafe { vm::write(p + 8, 0u32) };
    SUCCESS
}
/// Whoever takes the screen after us gets to know how it is: DXGK_DISPLAY_INFORMATION.
extern "efiapi" fn release(_a: u64, _target: u32, p: u64) -> Status {
    let (at, (w, h)) = own().canvas.place();
    unsafe {
        vm::write(p, [w, h, 4 * w, 21]);
        vm::write(p + 16, pnp::SCREEN + at as u64);
        vm::write(p + 24, [TARGET, 0]);
    }
    SUCCESS
}

/// DXGKARG_PRESENT_DISPLAYONLY
#[derive(Clone, Copy)]
#[repr(C)]
struct Present {
    source: u32,
    from: u64,
    bytes: u32,
    pitch: i32,
    flags: u32,
    moves: u32,
    moved: u64,
    parts: u32,
    part: u64,
}
extern "efiapi" fn present(_a: u64, p: u64) -> Status {
    let d: Present = unsafe { vm::read(p) };
    let (at, (w, h)) = own().canvas.place();
    let (at, w, h) = (own().memory.load(Acquire) + at as u64, w as i32, h as i32);
    if d.bytes != 4 || d.from == 0 {
        return INVALID_PARAMETER;
    }
    // What has moved is at its new place in the picture already. D3DKMT_MOVE_RECT begins with
    // where it comes from.
    let moved = (0..u64::from(d.moves)).map(|i| d.moved + 24 * i + 8);
    pnp::frames().draw(|| {
        for r in moved.chain((0..u64::from(d.parts)).map(|i| d.part + 16 * i)) {
            let [left, top, right, bottom]: [i32; 4] = unsafe { vm::read(r) };
            let (left, top, right, bottom) = (left.max(0), top.max(0), right.min(w), bottom.min(h));
            if left >= right {
                continue;
            }
            for y in top..bottom {
                let from = d.from.wrapping_add_signed(i64::from(y) * i64::from(d.pitch)) + 4 * left as u64;
                unsafe { vm::copy(at + 4 * (y as u64 * w as u64 + left as u64), from, 4 * (right - left) as usize) };
            }
        }
        if own().canvas.drawn(&kernel().screen_size, Instant::now()) {
            own().bell.ring();
        }
    });
    SUCCESS
}

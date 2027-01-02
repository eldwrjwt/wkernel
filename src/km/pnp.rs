//! Devices that nobody plugs in: drivers report them, get them started, and tell others of
//! what can be done with them. Also the screen, a part of memory that we say is the one the
//! firmware has set up.
use super::{Out as _, ex, exports, image, io, miniport, mm, obj, state, work};
use crate::{
    screen::Frames,
    kernel::kernel,
    lock::Mutex,
    nt::{
        devquery::Query,
        driverdb::{self, Place},
        input::{KINDS, Kind, answer},
        registry, section,
        swdevice::{self, Software},
        ustr,
    },
    ob::{Object, tables},
    status::*,
    vm::{self, PAGE},
};
use std::{
    os::fd::AsRawFd,
    sync::{
        Weak,
        atomic::{AtomicU64, Ordering::*},
    },
};

/// Something a device offers, for others to find.
struct Interface {
    class: [u8; 16],
    link: String,
    device: u64,
    on: bool,
}
struct Listener {
    class: [u8; 16],
    call: u64,
    context: u64,
}
/// A device that a driver has reported.
#[derive(Clone)]
struct Node {
    device: u64,
    driver: u64,
    /// The driver's name.
    name: String,
    /// Its place among all devices: what reports it, what it is, and which one of those.
    instance: String,
    class: Class,
    started: bool,
}
/// A class of devices for setup: its name and its GUID.
pub type Class = (&'static str, &'static str);
pub const DISPLAY: Class = ("Display", "{4d36e968-e325-11ce-bfc1-08002be10318}");
const KEYBOARD: Class = ("Keyboard", "{4d36e96b-e325-11ce-bfc1-08002be10318}");
const MOUSE: Class = ("Mouse", "{4d36e96f-e325-11ce-bfc1-08002be10318}");
#[derive(Default)]
pub struct Pnp {
    /// The driver of devices that are only reported.
    root: AtomicU64,
    nodes: Mutex<Vec<Node>>,
    interfaces: Mutex<Vec<Interface>>,
    listeners: Mutex<Vec<Listener>>,
    /// Devices that programs have made, and those that the kernel itself has.
    software: Mutex<Vec<Software>>,
    /// Those who look for devices.
    queries: Mutex<Vec<Weak<Query>>>,
    extensions: Mutex<Vec<(u64, u64, u64)>>,
    /// The section behind the screen.
    screen: AtomicU64,
    frames: Frames,
    /// What `counted` stands for: dxgkrnl's function that takes the table of a driver for screens
    /// only, and that driver's functions that draw to the screen.
    takes: AtomicU64,
    draws: [AtomicU64; DRAWS.len()],
}
/// Devices by instance, each with the name of its driver, if it has one.
pub fn devices() -> Vec<(String, String)> {
    let of = |n: &Node| (n.instance.to_uppercase(), n.name.clone());
    let mut all: Vec<_> = pnp().nodes.lock().iter().map(of).collect();
    all.extend(pnp().software.lock().iter().map(|d| (d.name.clone(), d.driver.into())));
    all
}
/// The class of a device by its instance.
pub fn class_of(name: &str) -> Option<Class> {
    let of_driver = pnp().nodes.lock().iter().find(|n| n.instance.eq_ignore_ascii_case(name)).map(|n| n.class);
    of_driver.or_else(|| crate::nt::swdevice::with(name, |d| d.class).flatten())
}
/// What the setup of a device has called it.
fn description(instance: &str) -> Option<String> {
    let text = registry::text(&format!(r"\Registry\Machine\System\CurrentControlSet\Enum\{instance}"), "DeviceDesc")?;
    Some(readable(&text).into())
}
/// The text itself in `@file,%name%;text`.
fn readable(text: &str) -> &str {
    text.strip_prefix('@').and_then(|t| t.split_once(';')).map_or(text, |t| t.1)
}
/// What devices offer of a class, as programs open it, and whether it can be used now.
pub fn offers(class: &[u8; 16]) -> Vec<(String, bool)> {
    interfaces().into_iter().filter(|i| i.1 == *class).map(|i| (i.0, i.2)).collect()
}
/// All that devices offer, and the classes.
pub fn interfaces() -> Vec<(String, [u8; 16], bool)> {
    let of = |i: &Interface| (i.link.replacen(r"\??\", r"\\?\", 1), i.class, i.on);
    let mut all: Vec<_> = pnp().interfaces.lock().iter().map(of).collect();
    let software = pnp().software.lock();
    all.extend(software.iter().flat_map(|d| &d.interfaces).map(|i| (i.link.clone(), i.class, i.on)));
    all
}
pub fn software() -> &'static Mutex<Vec<Software>> {
    &pnp().software
}
pub fn queries() -> &'static Mutex<Vec<Weak<Query>>> {
    &pnp().queries
}
fn pnp() -> &'static Pnp {
    &state().pnp
}

/// Where drivers are told that the screen is.
pub const SCREEN: u64 = 0x8000_0000;

const PNP: u8 = 0x1B;
const START_DEVICE: u8 = 0;
const QUERY_RELATIONS: u8 = 7;
const QUERY_INTERFACE: u8 = 8;
const QUERY_CAPABILITIES: u8 = 9;
const DEVICE_CONTROL: u8 = 14;

/// GUID_BUS_TYPE_PCI
const PCI: [u8; 16] = [0xB0, 0xDF, 0xEB, 0xC8, 0x10, 0xB5, 0xD0, 0x11, 0x80, 0xE5, 0, 0xA0, 0xC9, 0x25, 0x42, 0xE3];
/// What dxgkrnl is told of the device that has the firmware's screen: of the kinds of bus it knows,
/// the one whose devices need nothing but the memory of the screen.
const ONLY_MEMORY: [u8; 16] =
    [0x6B, 0x83, 0x5B, 0xB9, 0x4E, 0x23, 0x57, 0x48, 0xA1, 0xF8, 0xD0, 0xD9, 0xA9, 0xBE, 0xC1, 0xC5];

fn guid(p: u64) -> [u8; 16] {
    unsafe { vm::read(p) }
}
pub fn braces(g: &[u8; 16]) -> String {
    let n = |r: std::ops::Range<usize>| g[r].iter().rev().map(|b| format!("{b:02x}")).collect::<String>();
    let m = |r: std::ops::Range<usize>| g[r].iter().map(|b| format!("{b:02x}")).collect::<String>();
    format!("{{{}-{}-{}-{}-{}}}", n(0..4), n(4..6), n(6..8), m(8..10), m(10..16))
}

/// Requests to the device under all others, which only exists.
extern "efiapi" fn root(device: u64, p: u64) -> Status {
    let (major, minor, args) = io::current(p);
    let status = match (major, minor) {
        (PNP, START_DEVICE | 1..=6 | 0x17) => SUCCESS,
        (PNP, QUERY_CAPABILITIES) => {
            let c: u64 = unsafe { vm::read(args) };
            // Unique and silently installed.
            unsafe { vm::write(c + 4, 0x60u32) };
            SUCCESS
        }
        (PNP, QUERY_INTERFACE) if on_pci(device) => miniport::interface(args).unwrap_or_else(|| io::status(p)),
        (PNP | 0x17, _) => io::status(p),
        _ => SUCCESS,
    };
    if major == PNP {
        note!("request {minor:#x} to the root's device: {status:#x}");
    }
    io::finish(p, status);
    status
}

/// Starts devices that have been reported since the last time.
pub fn start() {
    loop {
        let next = pnp().nodes.lock().iter_mut().find(|n| !n.started).map(|n| {
            n.started = true;
            n.clone()
        });
        let Some(n) = next else { return };
        let extension: u64 = unsafe { vm::read(n.driver + io::driver::EXTENSION) };
        let add: u64 = unsafe { vm::read(extension + 8) };
        if add == 0 {
            gap!("the driver of {} takes no devices", n.name);
            continue;
        }
        let r = super::enter(add, [n.driver, n.device, 0, 0]) as Status;
        note!("device {} is added: {r:#x}", n.name);
        if r == SUCCESS {
            let top = io::top(n.device);
            let r = io::ask(top, PNP, START_DEVICE, |_| {});
            note!("device {} starts: {r:#x}", n.name);
        }
    }
}

/// Adds a display adapter, to be started.
fn add(driver: u64, name: &str, instance: String) -> Result<u64> {
    if pnp().root.load(Acquire) == 0 {
        pnp().root.store(io::plain_driver("PnpManager", root), Release);
    }
    let (mut device, mut at) = (0, [0u64; 2]);
    let n = pnp().nodes.lock().len();
    io::string(at.as_mut_ptr() as u64, &format!(r"\Device\{n:08x}"));
    let r = io::IoCreateDevice(pnp().root.load(Acquire), 0, at.as_ptr() as u64, 4, 0x80, 0, &mut device);
    if r != SUCCESS {
        return Err(r);
    }
    pnp().nodes.lock().push(Node { device, driver, name: name.into(), instance: instance.clone(), class: DISPLAY, started: false });
    if let Some(id) = instance.strip_suffix(r"\0000") {
        let key = class_key(&pnp().nodes.lock(), device).ok_or(NOT_FOUND)?;
        if let Err(e) = driverdb::set_up(&[id.into()], &instance, Some(Place { class: DISPLAY.1, service: name, key: &key })) {
            note!("nothing is known of {instance}: {e:#x}");
        }
    }
    Ok(device)
}
/// The same on a PCI bus; the name of its driver's key among those of classes.
pub fn add_display(driver: u64, name: &str, instance: &str) -> Result<String> {
    let device = add(driver, name, instance.into())?;
    class_key(&pnp().nodes.lock(), device).ok_or(NOT_FOUND)
}
/// A device on no bus.
fn in_root(name: &str) -> String {
    format!(r"ROOT\{name}\0000")
}
fn on_pci(device: u64) -> bool {
    pnp().nodes.lock().iter().any(|n| n.device == device && n.instance.starts_with(r"PCI\"))
}
fn class_key(nodes: &[Node], device: u64) -> Option<String> {
    let n = nodes.iter().find(|n| n.device == device)?;
    let place = nodes.iter().filter(|m| m.class == n.class).position(|m| m.device == device)?;
    Some(format!(r"{}\{place:04}", n.class.1))
}

/// The key that keeps settings of a device, or of its driver.
fn key_of(device: u64, software: bool) -> Option<String> {
    let nodes = pnp().nodes.lock();
    let n = nodes.iter().find(|n| n.device == device)?;
    let set = r"\Registry\Machine\SYSTEM\CurrentControlSet";
    Some(if software {
        format!(r"{set}\Control\Class\{}", class_key(&nodes, device)?)
    } else {
        format!(r"{set}\Enum\{}\Device Parameters", n.instance)
    })
}

fn announce(l: &Listener, link: &str, later: bool) {
    // DEVICE_INTERFACE_CHANGE_NOTIFICATION, which nobody frees.
    const ARRIVAL: [u8; 16] =
        [0x04, 0x40, 0x3A, 0xCB, 0xF0, 0x46, 0xD0, 0x11, 0xB0, 0x8F, 0, 0x60, 0x97, 0x13, 0x05, 0x3F];
    let n = ex::zeroed(0x40);
    unsafe {
        vm::write(n, [1u16, 0x30]);
        vm::write(n + 4, ARRIVAL);
        vm::write(n + 0x14, l.class);
        vm::write(n + 0x28, n + 0x30);
    }
    io::string(n + 0x30, link);
    let what = (l.call, [n, l.context, 0, 0]);
    if later {
        work::push(what)
    } else {
        super::enter(what.0, what.1);
    }
}

/// Notes what a device offers, which is not in use yet; its link.
fn interface(device: u64, class: [u8; 16], reference: &str) -> Option<String> {
    let name = pnp().nodes.lock().iter().find(|n| n.device == device)?.instance.to_uppercase().replace('\\', "#");
    let mut path = format!(r"\??\{name}#{}", braces(&class));
    if !reference.is_empty() {
        path = format!(r"{path}\{reference}");
    }
    note!("interface {path}");
    let mut all = pnp().interfaces.lock();
    if !all.iter().any(|i| i.link == path) {
        all.push(Interface { class, link: path.clone(), device, on: false });
    }
    Some(path)
}

/// Requests to the keyboard and the mouse. Files of theirs are served by `nt::input`.
extern "efiapi" fn input(device: u64, p: u64) -> Status {
    let (major, minor, args) = io::current(p);
    let status = match (major, minor) {
        // TargetDeviceRelation: DEVICE_RELATIONS with the device itself, for the caller to free.
        (PNP, QUERY_RELATIONS) if unsafe { vm::read::<u32>(args) } == 4 => {
            let list = ex::zeroed(0x10);
            obj::ObfReferenceObject(device);
            unsafe { vm::write(list, [1, device]) };
            io::inform(p, list);
            SUCCESS
        }
        (PNP | 0x17, _) => io::status(p),
        (DEVICE_CONTROL, _) => {
            let kind = KINDS.into_iter().find(|k| kernel().input.objects[*k as usize].load(Acquire) == device);
            kind.map_or(INVALID_DEVICE_REQUEST, |k| io::buffered(p, |code, input| answer(k, code, input)))
        }
        _ => SUCCESS,
    };
    io::finish(p, status);
    status
}

/// Adds the keyboard and the mouse.
pub fn add_input() {
    // GUID_DEVINTERFACE_KEYBOARD, GUID_DEVINTERFACE_MOUSE
    const TAIL: [u8; 12] = [0xEF, 0x56, 0xD1, 0x11, 0xBC, 0x8C, 0, 0xA0, 0xC9, 0x14, 0x05, 0xDD];
    let with = |head: [u8; 4]| std::array::from_fn(|i| if i < 4 { head[i] } else { TAIL[i - 4] });
    for (kind, name, about, class, head) in [
        (Kind::Keyboard, "kbdclass", "wkernel keyboard", KEYBOARD, [0xC3, 0x96, 0x4B, 0x88]),
        (Kind::Mouse, "mouclass", "wkernel mouse", MOUSE, [0x4C, 0xE4, 0x8D, 0x37]),
    ] {
        let driver = io::plain_driver(name, input);
        let (mut device, mut path) = (0, [0u64; 2]);
        io::string(path.as_mut_ptr() as u64, kind.device());
        // FILE_DEVICE_KEYBOARD, FILE_DEVICE_MOUSE
        let code = [0xB, 0xF][kind as usize];
        let r = io::IoCreateDevice(driver, 0, path.as_ptr() as u64, code, 0, 0, &mut device);
        if r != SUCCESS {
            gap!("no {kind:?}: {r:#x}");
            continue;
        }
        kernel().input.objects[kind as usize].store(device, Release);
        pnp().nodes.lock().push(Node { device, driver, name: name.into(), instance: in_root(name), class, started: true });
        if let Err(e) = swdevice::describe(&in_root(name), &format!(r"ROOT\{name}"), name, class, &[("DeviceDesc", about), ("Mfg", "wkernel")]) {
            note!("{about} is not in the registry: {e:#x}");
        }
        if let Some(link) = interface(device, with(head), "") {
            switch(&link, true);
        }
    }
}

fn switch(link: &str, on: bool) -> Status {
    let mut all = pnp().interfaces.lock();
    let Some(i) = all.iter_mut().find(|i| i.link.eq_ignore_ascii_case(link)) else { return OBJECT_NAME_NOT_FOUND };
    if i.on == on {
        return SUCCESS;
    }
    i.on = on;
    note!("interface {link} is {}", if on { "on" } else { "off" });
    let (class, device) = (i.class, i.device);
    drop(all);
    if on {
        let mut t = tables();
        let name = t.by_body(device).map(|d| t.name_of(d)).unwrap_or_default();
        let at = t.follow(link, false);
        if t.lookup(&at).is_none() {
            t.found(Object::Link { target: name }, &at);
        }
        drop(t);
        for l in pnp().listeners.lock().iter().filter(|l| l.class == class) {
            announce(l, link, true);
        }
    }
    SUCCESS
}

/// Maps the screen for a driver of ours.
pub fn map_screen() -> u64 {
    map_io(SCREEN, crate::screen::room())
}
pub fn frames() -> &'static Frames {
    &pnp().frames
}

/// The section behind the screen, as drivers know it.
fn screen() -> u64 {
    let at = &pnp().screen;
    if at.load(Acquire) == 0 {
        let Ok(s) = section::anonymous(crate::screen::room()) else { return 0 };
        let mut t = tables();
        if at.load(Acquire) == 0 {
            if let Some(fd) = &s.memfd {
                crate::screen::watch(fd.as_raw_fd(), crate::screen::size(), &pnp().frames);
                kernel().screen.store(fd.as_raw_fd(), Release);
            }
            let id = t.add(Object::Section(s.into()), None);
            at.store(t.body(id), Release);
        }
    }
    at.load(Acquire)
}

/// The control code of dxgkrnl's device that returns the function to which a driver for screens only
/// gives its table. Observed from BasicDisplay.sys.
pub const TAKES_SCREENS: u32 = 0x23_0043;

/// DxgkDdiSetPointerPosition, DxgkDdiSetPointerShape, DxgkDdiSetVidPnSourceVisibility and
/// DxgkDdiPresentDisplayOnly, by their places in KMDDOD_INITIALIZATION_DATA.
const DRAWS: [u64; 4] = [19, 20, 26, 32];

/// Completes that request, when pictures of the screen are wanted: the driver gets to us first.
/// BasicDisplay.sys draws before it returns, and nothing else says when a frame begins and ends.
pub extern "efiapi" fn counted(_device: u64, _p: u64, out: u64) -> Status {
    extern "efiapi" fn take(driver: u64, key: u64, table: u64, d: u64) -> Status {
        let ours = [draw::<0> as *const (), draw::<1> as *const (), draw::<2> as *const (), draw::<3> as *const ()];
        for ((own, n), f) in pnp().draws.iter().zip(DRAWS).zip(ours) {
            let at = table + 8 * n;
            let theirs = unsafe { vm::read(at) };
            if theirs != 0 && own.compare_exchange(0, theirs, AcqRel, Relaxed).is_ok() {
                unsafe { vm::write(at, image::callable(f)) };
            }
        }
        super::enter(pnp().takes.load(Acquire), [driver, key, table, d]) as Status
    }
    extern "efiapi" fn draw<const N: usize>(adapter: u64, p: u64) -> Status {
        pnp().frames.draw(|| super::enter(pnp().draws[N].load(Acquire), [adapter, p, 0, 0])) as Status
    }
    unsafe {
        pnp().takes.store(vm::read(out), Release);
        vm::write(out, image::callable(take as *const ()));
    }
    SUCCESS
}

fn map_io(at: u64, size: u64) -> u64 {
    if !(SCREEN..SCREEN + crate::screen::room()).contains(&at) {
        gap!("a driver maps the hardware at {at:#x}+{size:#x}");
        return 0;
    }
    let (mut base, mut n) = (0, size + (at & (PAGE - 1)));
    let r = mm::map_view(screen(), &mut base, &mut n, (at - SCREEN) & !(PAGE - 1));
    note!("the screen from {at:#x} is at {base:#x}: {r:#x}");
    if r == SUCCESS { base + (at & (PAGE - 1)) } else { 0 }
}

exports! { TABLE:
    IoReportRootDevice(driver: u64) -> Status {
        let path = ustr(driver + io::driver::NAME);
        let name = path.rsplit('\\').next().unwrap_or_default().to_owned();
        note!("driver {name} reports a device");
        add(driver, &name, in_root(&name)).err().unwrap_or(SUCCESS)
    }
    IoAttachDeviceToDeviceStack(new: u64, under: u64) -> u64 { io::attach(new, under) }
    IoDetachDevice(under: u64) { io::detach(under) }
    IoInvalidateDeviceRelations(_d: u64, _kind: u32) {}
    IoInvalidateDeviceState(_d: u64) {}

    IoAllocateDriverObjectExtension(driver: u64, id: u64, size: u32, out: *mut u64) -> Status {
        let mut all = pnp().extensions.lock();
        if all.iter().any(|e| (e.0, e.1) == (driver, id)) { return OBJECT_NAME_COLLISION }
        let at = ex::zeroed(size.into());
        all.push((driver, id, at));
        unsafe { out.put(at) };
        SUCCESS
    }
    IoGetDriverObjectExtension(driver: u64, id: u64) -> u64 {
        pnp().extensions.lock().iter().find(|e| (e.0, e.1) == (driver, id)).map_or(0, |e| e.2)
    }

    IoRegisterDeviceInterface(device: u64, class: u64, reference: u64, link: u64) -> Status {
        match interface(device, guid(class), &ustr(reference)) {
            Some(path) => { io::string(link, &path); SUCCESS }
            None => INVALID_DEVICE_REQUEST,
        }
    }
    IoSetDeviceInterfaceState(link: u64, on: u8) -> Status { switch(&ustr(link), on != 0) }
    IoGetDeviceInterfaces(class: u64, device: u64, flags: u32, out: *mut u64) -> Status {
        let class = guid(class);
        let all = pnp().interfaces.lock();
        // DEVICE_INTERFACE_INCLUDE_NONACTIVE
        let found = all.iter().filter(|i| i.class == class && (i.on || flags & 1 != 0) && (device == 0 || device == i.device));
        let mut text: Vec<u16> = found.flat_map(|i| i.link.encode_utf16().chain([0]).collect::<Vec<_>>()).collect();
        text.extend([0, 0]);
        let at = ex::zeroed(2 * text.len() as u64);
        unsafe {
            vm::store(at, &text);
            out.put(at);
        }
        SUCCESS
    }
    IoRegisterPlugPlayNotification(kind: u32, flags: u32, class: u64, _driver: u64, call: u64, context: u64, out: *mut u64) -> Status {
        unsafe { out.put(1) };
        // EventCategoryDeviceInterfaceChange
        if kind != 2 { return SUCCESS }
        let class = guid(class);
        note!("{} listens for interfaces {}", crate::boot::symbol(call), braces(&class));
        let l = Listener { class, call, context };
        let links: Vec<String> = pnp().interfaces.lock().iter().filter(|i| i.on && i.class == class).map(|i| i.link.clone()).collect();
        if flags & 1 != 0 {
            links.iter().for_each(|n| announce(&l, n, false));
        }
        pnp().listeners.lock().push(l);
        SUCCESS
    }
    IoUnregisterPlugPlayNotification(_e: u64) -> Status { SUCCESS }
    IoUnregisterPlugPlayNotificationEx(_e: u64) -> Status { SUCCESS }

    IoOpenDeviceRegistryKey(device: u64, kind: u32, access: u32, out: *mut u64) -> Status {
        // PLUGPLAY_REGKEY_DRIVER is 2.
        let Some(path) = key_of(device, kind & 2 != 0) else { return OBJECT_NAME_NOT_FOUND };
        match super::reg::handle(&path, access) {
            Ok(h) => { unsafe { out.put(h) }; SUCCESS }
            Err(e) => { note!("no key {path}: {e:#x}"); e }
        }
    }
    IoGetDeviceProperty(device: u64, property: u32, len: u32, buf: u64, used: *mut u32) -> Status {
        let node = pnp().nodes.lock().iter().find(|n| n.device == device).cloned();
        let Some(n) = node else { return INVALID_DEVICE_REQUEST };
        let bus = crate::gpu::host::device().filter(|_| n.instance.starts_with(r"PCI\"));
        let screen = n.name == "BasicDisplay";
        // PCI's kind of bus, by its GUID; number 0; and the first place on it, with the function in
        // the lower half.
        let plain = match (bus, property) {
            (Some(_), 0xC) => Some(PCI.to_vec()),
            (Some(_), 0xE) => Some(vec![0; 4]),
            (Some(_), 0x10) => Some(vec![0, 0, 1, 0]),
            // Without it dxgkrnl removes a device that shows pictures as soon as it has it (observed).
            (None, 0xC) if screen || n.name == super::display::SERVICE => Some(ONLY_MEMORY.to_vec()),
            _ => None,
        };
        if let Some(data) = plain {
            unsafe { used.put(data.len() as u32) };
            if (len as usize) < data.len() { return BUFFER_TOO_SMALL }
            unsafe { vm::store(buf, &data) };
            return SUCCESS;
        }
        let text = match property {
            // Description, hardware ID, class and its GUID, physical device object, enumerator.
            // dxgkrnl takes root devices with Microsoft's names, compared byte by byte, for adapters
            // without a screen. This one has the screen, so its name is in lower case, which is the
            // same name for everybody else.
            1 if screen => "ROOT\\basicdisplay\0".into(),
            1 => bus.map_or_else(|| format!("ROOT\\{}\0", n.name), |d| miniport::hardware(d).join("\0") + "\0"),
            5 => n.class.0.into(),
            6 => n.class.1.into(),
            0 => description(&n.instance).unwrap_or_else(|| n.name.clone()),
            0xB => {
                let mut t = tables();
                t.by_body(device).map(|d| t.name_of(d)).unwrap_or_default()
            }
            0xF => n.instance.split('\\').next().unwrap_or_default().into(),
            // There is no bus, so it has neither a kind nor a number, and no address on it.
            0xC | 0xE | 0x10 => {
                unsafe { used.put(0) };
                return OBJECT_NAME_NOT_FOUND;
            }
            _ => {
                note!("property {property:#x} of {} is not known", n.name);
                unsafe { used.put(0) };
                return OBJECT_NAME_NOT_FOUND;
            }
        };
        let w: Vec<u16> = text.encode_utf16().chain([0]).collect();
        let need = 2 * w.len() as u32;
        unsafe { used.put(need) };
        if len < need { return BUFFER_TOO_SMALL }
        unsafe { vm::store(buf, &w) };
        SUCCESS
    }

    MmMapIoSpace(at: u64, size: u64, _cache: u32) -> u64 { map_io(at, size) }
    MmMapIoSpaceEx(at: u64, size: u64, _protect: u32) -> u64 { map_io(at, size) }
    MmUnmapIoSpace(at: u64, _size: u64) { mm::MmUnmapViewInSystemSpace(at & !(PAGE - 1)); }
    // Memory has no other address than its own.
    MmGetPhysicalAddress(at: u64) -> u64 { at }
    MmIsAddressValid(at: u64) -> u8 { image::at(at).is_some().into() }
}

/// The hardware's own functions, by HalDispatchTable: there is no hardware.
pub fn init() {
    extern "efiapi" fn none() -> Status {
        NOT_SUPPORTED
    }
    if let Some(t) = image::export("ntoskrnl.exe", "HalDispatchTable") {
        for i in 1..23 {
            unsafe { vm::write(t + 8 * i, image::callable(none as *const ())) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::readable;

    #[test]
    fn descriptions() {
        assert_eq!(readable("@basicrender.inf,%basicrender%;Microsoft Basic Render Driver"), "Microsoft Basic Render Driver");
        assert_eq!(readable("A device; its name"), "A device; its name");
        assert_eq!(readable("@no text"), "@no text");
    }
}

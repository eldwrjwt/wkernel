//! Devices of drivers and requests to them. A request is carried out by the thread that
//! makes it, as far down as drivers call each other.
use super::{Out as _, ex, exports, image, ke, obj, pnp, ps};
use crate::{
    kernel::kernel,
    nt::registry,
    ob::{Object, tables},
    status::*,
    vm,
};

/// Fields of DRIVER_OBJECT.
pub mod driver {
    pub const DEVICE: u64 = 8;
    pub const START: u64 = 0x18;
    pub const SIZE: u64 = 0x20;
    pub const SECTION: u64 = 0x28;
    pub const EXTENSION: u64 = 0x30;
    pub const NAME: u64 = 0x38;
    pub const HARDWARE: u64 = 0x48;
    pub const INIT: u64 = 0x58;
    pub const MAJOR: u64 = 0x70;
    pub const LENGTH: u64 = 0x150;
}
/// Fields of DEVICE_OBJECT.
mod device {
    pub const DRIVER: u64 = 8;
    pub const NEXT: u64 = 0x10;
    pub const ATTACHED: u64 = 0x18;
    pub const FLAGS: u64 = 0x30;
    pub const CHARACTERISTICS: u64 = 0x34;
    pub const EXTENSION: u64 = 0x40;
    pub const TYPE: u64 = 0x48;
    pub const STACK: u64 = 0x4C;
    pub const LENGTH: u64 = 0x150;
}
/// Fields of IRP.
mod irp {
    pub const FLAGS: u64 = 0x10;
    pub const BUFFER: u64 = 0x18;
    pub const STATUS: u64 = 0x30;
    pub const INFORMATION: u64 = 0x38;
    pub const MODE: u64 = 0x40;
    pub const COUNT: u64 = 0x42;
    pub const LOCATION: u64 = 0x43;
    pub const USER_STATUS: u64 = 0x48;
    pub const USER_EVENT: u64 = 0x50;
    pub const USER_BUFFER: u64 = 0x70;
    pub const THREAD: u64 = 0x98;
    pub const STACK: u64 = 0xB8;
    pub const LENGTH: u64 = 0xD0;
}
/// Fields of IO_STACK_LOCATION.
mod stack {
    pub const MAJOR: u64 = 0;
    pub const MINOR: u64 = 1;
    pub const ARGUMENTS: u64 = 8;
    pub const CONTROL: u64 = 3;
    pub const OUT_LENGTH: u64 = 8;
    pub const IN_LENGTH: u64 = 0x10;
    pub const CODE: u64 = 0x18;
    pub const INPUT: u64 = 0x20;
    pub const DEVICE: u64 = 0x28;
    pub const FILE: u64 = 0x30;
    pub const ROUTINE: u64 = 0x38;
    pub const CONTEXT: u64 = 0x40;
    pub const LENGTH: u64 = 0x48;
}
/// The output comes from the system buffer and is to be copied, as in IRP_INPUT_OPERATION.
const COPY_BACK: u32 = 0x40;

fn get<T: Copy>(p: u64, at: u64) -> T {
    unsafe { vm::read(p + at) }
}
fn set<T>(p: u64, at: u64, v: T) {
    unsafe { vm::write(p + at, v) }
}

pub fn string(p: u64, s: &str) {
    let w: Vec<u16> = s.encode_utf16().collect();
    let at = ex::zeroed(2 * w.len() as u64 + 2);
    unsafe { vm::store(at, &w) };
    set(p, 0, [2 * w.len() as u16, 2 * w.len() as u16 + 2]);
    set(p, 8, at);
}

/// A DRIVER_OBJECT for a loaded image, and the path of its key.
pub fn new_driver(d: &image::Driver) -> (u64, u64) {
    let o = ex::zeroed(driver::LENGTH + 0x100);
    let name = d.name.trim_end_matches(".sys");
    let key = format!(r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\{name}");
    // Drivers compare names of each other, and some of them mind the case.
    let name = &registry::spelling(&key).unwrap_or_else(|| name.into());
    set(o, 0, [4u16, driver::LENGTH as u16]);
    set(o, driver::START, d.base);
    set(o, driver::SIZE, d.pe.image_size);
    set(o, driver::SECTION, d.base);
    set(o, driver::INIT, d.base + u64::from(d.pe.entry));
    string(o + driver::NAME, &format!(r"\Driver\{name}"));
    let extension = o + driver::LENGTH;
    set(o, driver::EXTENSION, extension);
    set(extension, 0, o);
    // The name of the service, and where the hardware is described.
    string(extension + 0x18, name);
    let path = ex::zeroed(0x20);
    string(path, r"\REGISTRY\MACHINE\HARDWARE\DESCRIPTION\SYSTEM");
    set(o, driver::HARDWARE, path);
    for i in 0..28 {
        set(o, driver::MAJOR + 8 * i, image::callable(refuse as *const ()));
    }
    let path = ex::zeroed(0x20);
    string(path, &key);
    (o, path)
}

/// What a driver does with requests it has set no function for.
extern "efiapi" fn refuse(_device: u64, p: u64) -> Status {
    set(p, irp::STATUS, INVALID_DEVICE_REQUEST);
    complete(p);
    INVALID_DEVICE_REQUEST
}

fn new_irp(device: u64) -> u64 {
    let n: u8 = get::<u8>(device, device::STACK).max(1);
    let len = irp::LENGTH + stack::LENGTH * (u64::from(n) + 1);
    let p = ex::zeroed(len);
    init_irp(p, len as u16, n);
    p
}
fn init_irp(p: u64, len: u16, n: u8) {
    set(p, 0, [6u16, len]);
    set(p, irp::COUNT, [n, n + 1]);
    set(p, irp::STACK, p + irp::LENGTH + stack::LENGTH * u64::from(n));
    set(p, 0x20, [p + 0x20, p + 0x20]);
}
/// The part of a request for the driver that is called next.
fn next(p: u64) -> u64 {
    get::<u64>(p, irp::STACK) - stack::LENGTH
}

fn call(device: u64, p: u64) -> Status {
    let s = next(p);
    set(p, irp::LOCATION, get::<u8>(p, irp::LOCATION) - 1);
    set(p, irp::STACK, s);
    set(s, stack::DEVICE, device);
    let f: u64 = get(get(device, device::DRIVER), driver::MAJOR + 8 * u64::from(get::<u8>(s, stack::MAJOR)));
    super::enter(f, [device, p, 0, 0]) as Status
}

fn complete(p: u64) {
    let status: Status = get(p, irp::STATUS);
    let (n, mut at): (u8, u8) = (get(p, irp::COUNT), get(p, irp::LOCATION));
    // Up through those who passed it on.
    while at <= n {
        let s: u64 = get(p, irp::STACK);
        let (control, f, context): (u8, u64, u64) =
            (get(s, stack::CONTROL), get(s, stack::ROUTINE), get(s, stack::CONTEXT));
        set(p, irp::STACK, s + stack::LENGTH);
        at += 1;
        set(p, irp::LOCATION, at);
        let wanted = if status >> 31 == 0 { 0x40 } else { 0x80 };
        if f != 0 && control & wanted != 0 {
            let device = if at <= n { get(s + stack::LENGTH, stack::DEVICE) } else { 0 };
            // STATUS_MORE_PROCESSING_REQUIRED
            if super::enter(f, [device, p, context, 0]) as Status == 0xC000_0016 {
                return;
            }
        }
    }
    let (buffer, to, n): (u64, u64, u64) = (get(p, irp::BUFFER), get(p, irp::USER_BUFFER), get(p, irp::INFORMATION));
    let flags: u32 = get(p, irp::FLAGS);
    if buffer != 0 && flags & COPY_BACK != 0 && status >> 30 != 3 && to != 0 {
        unsafe { vm::copy(to, buffer, n as usize) };
    }
    let (block, event): (u64, u64) = (get(p, irp::USER_STATUS), get(p, irp::USER_EVENT));
    if block != 0 {
        set(block, 0, u64::from(status));
        set(block, 8, n);
    }
    // IRP_DEALLOCATE_BUFFER
    if flags & 0x20 != 0 {
        ex::free(buffer);
    }
    ex::free(p);
    if event != 0 {
        ke::KeSetEvent(event, 0, 0);
    }
}

/// A DRIVER_OBJECT without an image, which does the same with all requests.
pub fn plain_driver(name: &str, f: extern "efiapi" fn(u64, u64) -> Status) -> u64 {
    let o = ex::zeroed(driver::LENGTH + 0x100);
    set(o, 0, [4u16, driver::LENGTH as u16]);
    set(o, driver::EXTENSION, o + driver::LENGTH);
    set(o + driver::LENGTH, 0, o);
    string(o + driver::NAME, &format!(r"\Driver\{name}"));
    for i in 0..28 {
        set(o, driver::MAJOR + 8 * i, image::callable(f as *const ()));
    }
    o
}
/// What a request asks of the driver that has it: the codes, and where the arguments are.
pub fn current(p: u64) -> (u8, u8, u64) {
    let s: u64 = get(p, irp::STACK);
    (get(s, stack::MAJOR), get(s, stack::MINOR), s + stack::ARGUMENTS)
}
pub fn status(p: u64) -> Status {
    get(p, irp::STATUS)
}
pub fn finish(p: u64, status: Status) {
    set(p, irp::STATUS, status);
    complete(p);
}

/// Sets what else there is to say about the result.
pub fn inform(p: u64, information: u64) {
    set(p, irp::INFORMATION, information);
}
/// Serves a device control whose input and output are in the system buffer.
pub fn buffered(p: u64, f: impl FnOnce(u32, &[u8]) -> Result<Vec<u8>>) -> Status {
    let (s, b): (u64, u64) = (get(p, irp::STACK), get(p, irp::BUFFER));
    let (input, room): (u32, u32) = (get(s, stack::IN_LENGTH), get(s, stack::OUT_LENGTH));
    let input = if b == 0 { &[] } else { unsafe { vm::slice(b, input as usize) } };
    match f(get(s, stack::CODE), input) {
        Ok(data) if data.len() > room as usize => BUFFER_TOO_SMALL,
        Ok(data) => {
            unsafe { vm::store(b, &data) };
            inform(p, data.len() as u64);
            SUCCESS
        }
        Err(e) => e,
    }
}

/// The device that gets requests for another first.
pub fn top(mut d: u64) -> u64 {
    loop {
        match get::<u64>(d, device::ATTACHED) {
            0 => return d,
            up => d = up,
        }
    }
}
/// Puts a device above all that are above another; the one that then is right below.
pub fn attach(new: u64, under: u64) -> u64 {
    let below = top(under);
    set(below, device::ATTACHED, new);
    set(new, device::STACK, get::<u8>(below, device::STACK) + 1);
    below
}
pub fn detach(under: u64) {
    set(under, device::ATTACHED, 0u64);
}

/// Makes a request of the system, and waits until it is carried out.
pub fn ask(device: u64, major: u8, minor: u8, fill: impl FnOnce(u64)) -> Status {
    let p = new_irp(device);
    let s = next(p);
    set(s, stack::MAJOR, [major, minor]);
    // The result of those nobody knows.
    set(p, irp::STATUS, NOT_SUPPORTED);
    let block = ex::zeroed(0x40);
    let event = block + 0x10;
    ke::KeInitializeEvent(event, 0, 0);
    set(p, irp::USER_STATUS, block);
    set(p, irp::USER_EVENT, event);
    set(p, irp::THREAD, ps::current_thread());
    fill(s + stack::ARGUMENTS);
    call(device, p);
    ke::KeWaitForSingleObject(event, 0, 0, 0, std::ptr::null());
    let r = get(block, 0);
    ex::free(block);
    r
}

/// The device a path names.
fn find(name: &str) -> Option<u64> {
    let mut t = tables();
    let id = t.lookup(&t.follow(name, true))?;
    match t.object(id) {
        Object::Driver("Device") => Some(t.body(id)),
        _ => None,
    }
}

/// Asks another driver's device for something that only drivers can have, without input.
pub fn internal_control(device: u64, code: u32, output: u64, room: u32) -> Status {
    let device = top(device);
    request(device, 15, 0, |s| {
        set(s, stack::OUT_LENGTH, room);
        set(s, stack::CODE, code);
    }, output)
}

/// What ahcache.sys knows about the compatibility of programs: NtApphelpCacheControl, whose
/// classes are the driver's control codes. The driver checks the caller's structure itself.
pub fn compatibility(class: u32, data: u64) -> Status {
    const UNSUCCESSFUL: Status = 0xC000_0001;
    const LENGTH: u32 = 0x188;
    let Some(device) = find(r"\Device\ahcache") else {
        // Nothing is known of any program.
        return if matches!(class, 0 | 6) { NOT_FOUND } else { UNSUCCESSFUL };
    };
    super::outside(|| request(device, 14, ps::mode(), |s| {
        set(s, stack::IN_LENGTH, LENGTH);
        set(s, stack::CODE, 0x22_0003 | class << 2);
        set(s, stack::INPUT, data);
    }, 0))
}

/// Makes a request for the user, mode 1, or for the kernel and its drivers, and carries it out.
fn request(device: u64, major: u8, mode: u8, fill: impl FnOnce(u64), output: u64) -> Status {
    let p = new_irp(device);
    set(p, irp::USER_BUFFER, output);
    let s = next(p);
    set(s, stack::MAJOR, major);
    let block = [0u64; 2];
    set(p, irp::USER_STATUS, &raw const block as u64);
    set(p, irp::THREAD, ps::current_thread());
    set(p, irp::MODE, mode);
    fill(s);
    call(device, p)
}

exports! { TABLE:
    IoCreateDevice(driver: u64, extra: u32, name: u64, kind: u32, characteristics: u32, _exclusive: u8, out: *mut u64) -> Status {
        let path = if name == 0 { None } else { Some(crate::nt::ustr(name)).filter(|n| !n.is_empty()) };
        note!("new device {path:?}");
        let mut t = tables();
        if path.as_ref().is_some_and(|n| t.lookup(n).is_some()) { return OBJECT_NAME_COLLISION }
        let id = t.add(Object::Driver("Device"), path.as_deref());
        t.prepare(id, device::LENGTH + u64::from(extra), None, 0, true);
        let d = t.body(id);
        drop(t);
        set(d, 0, [3u16, (device::LENGTH + u64::from(extra)) as u16]);
        set(d, device::DRIVER, driver);
        set(d, device::NEXT, get::<u64>(driver, driver::DEVICE));
        set(driver, driver::DEVICE, d);
        // DO_DEVICE_INITIALIZING
        set(d, device::FLAGS, 0x80u32);
        set(d, device::CHARACTERISTICS, characteristics);
        set(d, device::TYPE, kind);
        set(d, device::STACK, 1u8);
        if extra != 0 { set(d, device::EXTENSION, d + device::LENGTH) }
        unsafe { out.put(d) };
        SUCCESS
    }
    IoCreateDeviceSecure(driver: u64, extra: u32, name: u64, kind: u32, characteristics: u32, exclusive: u8,
                         _sddl: u64, _class: u64, out: *mut u64) -> Status {
        IoCreateDevice(driver, extra, name, kind, characteristics, exclusive, out)
    }
    // One device stands for all volumes, so it has no name of its own. Files know theirs.
    IoVolumeDeviceToDosName(_device: u64, _name: u64) -> Status { INVALID_PARAMETER }
    IoQueryFileDosDeviceName(file: u64, out: *mut u64) -> Status {
        let path = {
            let mut t = tables();
            match t.by_body(file).map(|i| t.object(i)) {
                Some(Object::File(f)) => f.path.clone(),
                _ => return INVALID_PARAMETER,
            }
        };
        // Structure and text are freed together.
        let w: Vec<u16> = path.strip_prefix(r"\??\").unwrap_or(&path).encode_utf16().collect();
        let (p, n) = (ex::zeroed(0x12 + 2 * w.len() as u64), 2 * w.len() as u16);
        set(p, 0, [n, n + 2]);
        set(p, 8, p + 0x10);
        unsafe { vm::store(p + 0x10, &w); out.put(p) };
        SUCCESS
    }
    IoDeleteDevice(d: u64) { obj::ObfDereferenceObject(d); }
    IoCreateSymbolicLink(name: u64, target: u64) -> Status {
        let (n, to) = (crate::nt::ustr(name), crate::nt::ustr(target));
        note!("link {n} to {to}");
        let mut t = tables();
        let n = t.follow(&n, false);
        if t.lookup(&n).is_some() { return OBJECT_NAME_COLLISION }
        t.found(Object::Link { target: to }, &n);
        SUCCESS
    }
    IoDeleteSymbolicLink(_name: u64) -> Status { SUCCESS }
    IoGetDeviceObjectPointer(name: u64, _access: u32, file: *mut u64, device: *mut u64) -> Status {
        let n = crate::nt::ustr(name);
        let Some(d) = find(&n) else { note!("no device {n}"); return OBJECT_NAME_NOT_FOUND };
        // A FILE_OBJECT that knows its device.
        let mut t = tables();
        let id = t.add(Object::Driver("File"), None);
        t.prepare(id, 0x100, None, 0, true);
        let f = t.body(id);
        drop(t);
        set(f, 0, [5u16, 0xD8]);
        set(f, 8, d);
        unsafe { file.put(f); device.put(d) };
        request(d, 0, 0, |s| {
            // IRP_MJ_CREATE has a security context.
            set(s, 8, ex::zeroed(0x40));
            set(s, stack::FILE, f);
        }, 0)
    }
    IoGetRelatedDeviceObject(file: u64) -> u64 { get(file, 8) }
    IoGetAttachedDeviceReference(d: u64) -> u64 { let d = top(d); obj::ObfReferenceObject(d); d }
    IoGetAttachedDevice(d: u64) -> u64 { top(d) }

    IoBuildDeviceIoControlRequest(code: u32, d: u64, input: u64, in_len: u32, output: u64, out_len: u32, internal: u8,
                                  event: u64, block: u64) -> u64 {
        let p = new_irp(d);
        let s = next(p);
        set(s, stack::MAJOR, if internal != 0 { 15u8 } else { 14 });
        set(s, stack::OUT_LENGTH, out_len);
        set(s, stack::IN_LENGTH, in_len);
        set(s, stack::CODE, code);
        set(p, irp::USER_BUFFER, output);
        match code & 3 {
            // METHOD_BUFFERED
            0 if in_len.max(out_len) != 0 => {
                let b = ex::zeroed(in_len.max(out_len).into());
                unsafe { vm::copy(b, input, in_len as usize) };
                set(p, irp::BUFFER, b);
                set(p, irp::FLAGS, 0x30u32 | if out_len != 0 { COPY_BACK } else { 0 });
            }
            0 => {}
            3 => set(s, stack::INPUT, input),
            _ => gap!("a request with direct access to its buffer"),
        }
        if code == pnp::TAKES_SCREENS && crate::screen::wanted() {
            set(s, stack::ROUTINE, pnp::counted as *const () as u64);
            set(s, stack::CONTEXT, output);
            // When it succeeds.
            set(s, stack::CONTROL, 0x40u8);
        }
        set(p, irp::USER_EVENT, event);
        set(p, irp::USER_STATUS, block);
        set(p, irp::THREAD, ps::current_thread());
        p
    }
    IoBuildSynchronousFsdRequest(major: u32, d: u64, buf: u64, len: u32, offset: *const u64, event: u64, block: u64) -> u64 {
        let p = new_irp(d);
        let s = next(p);
        set(s, stack::MAJOR, major as u8);
        // Reading and writing have a length and a place.
        if let 3 | 4 = major {
            set(s, stack::ARGUMENTS, len);
            if !offset.is_null() { set(s, stack::ARGUMENTS + 0x10, unsafe { offset.read() }) }
            set(p, irp::USER_BUFFER, buf);
            set(p, irp::BUFFER, buf);
        }
        set(p, irp::USER_EVENT, event);
        set(p, irp::USER_STATUS, block);
        set(p, irp::THREAD, ps::current_thread());
        p
    }
    IoAllocateIrp(n: i8, _quota: u8) -> u64 {
        let len = irp::LENGTH + stack::LENGTH * (n as u64 + 1);
        let p = ex::zeroed(len);
        init_irp(p, len as u16, n as u8);
        p
    }
    IoInitializeIrp(p: u64, len: u16, n: i8) { init_irp(p, len, n as u8) }
    IoReuseIrp(p: u64, r: u32) {
        let (size, stacks): (u16, u8) = (get(p, 2), get(p, irp::COUNT));
        unsafe { vm::fill(p, size.into()) };
        init_irp(p, size, stacks);
        set(p, irp::STATUS, r);
    }
    IoFreeIrp(p: u64) { ex::free(p) }
    IofCallDriver(d: u64, p: u64) -> Status { call(d, p) }
    IofCompleteRequest(p: u64, _boost: i8) { complete(p) }
    IoGetRequestorProcess(_p: u64) -> u64 { ps::own_process() }
    IoGetRequestorSessionId(p: u64, out: *mut u32) -> Status {
        let t: u64 = get(p, irp::THREAD);
        unsafe { out.put(if t == 0 { !0 } else { ps::PsGetThreadSessionId(t) }) };
        if t == 0 { UNSUCCESSFUL } else { SUCCESS }
    }
    IoIs32bitProcess(_p: u64) -> u8 { crate::nt::narrow::here().into() }

    IoRegisterShutdownNotification(_d: u64) -> Status { SUCCESS }
    IoUnregisterShutdownNotification(_d: u64) {}
    IoAllocateErrorLogEntry(_d: u64, _n: u8) -> u64 { 0 }
    IoWriteErrorLogEntry(_e: u64) {}
    IoForwardIrpSynchronously(d: u64, p: u64) -> u8 {
        extern "efiapi" fn done(_d: u64, _p: u64, event: u64) -> Status {
            ke::KeSetEvent(event, 0, 0);
            // STATUS_MORE_PROCESSING_REQUIRED: it is the caller's again.
            0xC000_0016
        }
        let event = ex::zeroed(0x20);
        ke::KeInitializeEvent(event, 0, 0);
        let (s, n) = (get::<u64>(p, irp::STACK), next(p));
        unsafe { vm::copy(n, s, stack::ROUTINE as usize) };
        set(n, stack::ROUTINE, [image::callable(done as *const ()), event]);
        set(n, stack::CONTROL, 0xE0u8);
        call(d, p);
        ke::KeWaitForSingleObject(event, 0, 0, 0, std::ptr::null());
        ex::free(event);
        1
    }
    IoWMIOpenBlock(_guid: u64, _access: u32, _out: u64) -> Status { NOT_FOUND }
    IoCreateDriver(_name: u64, f: u64) -> Status {
        let Some(d) = image::at(f) else { return INVALID_PARAMETER };
        let (object, key) = new_driver(d);
        super::enter(f, [object, key, 0, 0]) as Status
    }
    IoQueryFullDriverPath(object: u64, out: u64) -> Status {
        let Some(d) = image::at(get(object, driver::START)) else { return INVALID_PARAMETER };
        string(out, &format!(r"\SystemRoot\System32\drivers\{}", d.name));
        SUCCESS
    }
    IoGetConfigurationInformation() -> u64 { kernel().km.configuration() }
    KeQueryPerformanceCounter(frequency: *mut u64) -> u64 {
        if !frequency.is_null() { unsafe { frequency.put(10_000_000) } }
        crate::kernel::uptime()
    }
}

//! What programs ask the plug and play manager. There are the devices that drivers report,
//! which stay, and those that programs make.
use super::{
    Blob, Cx, adapter,
    devquery::{self, DATE, GUID, Key, NUMBER, TEXT, TRUTH, Value},
    driverdb,
    etw::guid,
    narrow, nsi, put,
    registry::{self, registry},
    swdevice, wnf,
};
use crate::{km::pnp, ob::{self, Object}, status::*, vm::{self, read}};
use wk_registry::{CreateOptions, utf16};

/// Wants to be told of changes: gives back the name of a state that changes when there is
/// something to fetch.
const REGISTER: u32 = 0x47_0800;
/// The devices, or those a filter lets through.
const DEVICES: u32 = 0x47_0803;
/// The names under which devices offer something of a class.
const INTERFACES: u32 = 0x47_0807;
/// The name that a device has for an interface of another class.
const ALIAS: u32 = 0x47_083F;
/// A property of a device or an interface by its key, and one of a device by its number.
const PROPERTY: u32 = 0x47_0813;
const OLD_PROPERTY: u32 = 0x47_081B;
/// The keys of all properties that something has.
const PROPERTY_KEYS: u32 = 0x47_080F;
/// Gives a device a property.
const SET_PROPERTY: u32 = 0x47_0817;
/// Whether a device works.
const CONDITION: u32 = 0x47_0827;
/// The objects of a kind in the driver store, and the registry key of one.
const DRIVERS: u32 = 0x47_0877;
const DRIVER_KEY: u32 = 0x47_086B;
/// The registry key of a device, or of its driver.
const DEVICE_KEY: u32 = 0x47_085B;
/// One of the enumerators, the classes of devices or those of interfaces, by its index.
const NTH: u32 = 0x47_080B;
/// Whether there is a device with a name.
const LOCATE: u32 = 0x47_0843;
/// After REGISTER: from now on.
const LISTEN: u32 = 0x47_080C;
/// What is known about devices, by name.
pub const ENUM: &str = r"\Registry\Machine\System\CurrentControlSet\Enum";
pub const CONTROL: &str = r"\Registry\Machine\System\CurrentControlSet\Control";
/// The parent, a child or the next sibling of a device.
const RELATION: u32 = 0x47_0823;
/// DELETE_PENDING, which programs take for the answer that there is no such device.
const GONE: Status = 0xC000_0056;
/// The device that all others are below.
pub const ROOT: &str = r"HTREE\ROOT\0";
/// Its state.
const ROOT_WORKS: u32 = 0x0180_000A;

/// The least room that programs give an answer with a list.
const LIST: usize = 0x14;

/// The type of a text that says where the text is, in a module or in a file of a driver.
const ELSEWHERE: u32 = 0x19;

/// Kinds of filters.
const ENUMERATOR: u32 = 1;
const SERVICE: u32 = 2;
const OF_CLASS: u32 = 0x80;
/// Only what can be used now.
const NOW: u32 = 0x1_0000;

/// Has a device for each processor.
pub fn report_processors() {
    const CLASS: pnp::Class = ("Processor", "{50127dc3-0f36-415e-a6cc-4cb3be910b65}");
    for i in 0..super::sysinfo::processors() {
        let d = swdevice::Software::built_in(&format!(r"WKERNEL\PROCESSOR\{i}"), "", CLASS, vec![]);
        let about = [("DeviceDesc", super::sysinfo::PROCESSOR), ("Mfg", "wkernel")];
        if let Err(e) = d.write_down(r"WKERNEL\Processor", &about) {
            note!("{} is not in the registry: {e:#x}", d.name);
        }
        pnp::software().lock().push(d);
    }
}

const NETWORK: &str = r"WKERNEL\NETWORK\0";
/// In the settings of its driver, for the network setup service: there is no need to start the
/// adapter again when it is installed, as its driver waits for that.
const WAITS: &str = "NdisWaitingUsermodeToCompleteAddDevice";

/// Has a device for the network adapter, if there is one, and writes down which one it is.
pub fn report_adapter() {
    const CLASS: pnp::Class = ("Net", "{4d36e972-e325-11ce-bfc1-08002be10318}");
    if adapter::adapter().is_none() {
        return;
    }
    let d = swdevice::Software::built_in(NETWORK, "", CLASS, vec![]);
    if let Err(e) = about_adapter(&d, CLASS) {
        gap!("the network adapter is not in the registry: {e:#x}");
    }
    pnp::software().lock().push(d);
}
fn about_adapter(d: &swdevice::Software, class: pnp::Class) -> Result<()> {
    const CONTROL: &str = r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control";
    const HARDWARE: &str = r"WKERNEL\Network";
    // A piece of hardware.
    const PHYSICAL: u32 = 4;
    let (text, number) = (|n, s: &str| (n, 1, swdevice::text(s)), |n, v: u32| (n, swdevice::NUMBER, v.to_le_bytes().to_vec()));
    d.write_down(HARDWARE, &[("DeviceDesc", adapter::DESCRIPTION), ("Mfg", "wkernel")])?;
    let place = match registry::text(&format!(r"{ENUM}\{}", d.name), "Driver") {
        Some(place) => place,
        None => {
            let free = |n: &u32| registry::spelling(&format!(r"{CONTROL}\Class\{}\{n:04}", class.1)).is_none();
            format!(r"{}\{:04}", class.1, (0..10_000).find(free).ok_or(NOT_FOUND)?)
        }
    };
    let index = (adapter::LUID >> 24) as u32 & 0xFF_FFFF;
    let mut about = vec![
        text("DriverDesc", adapter::DESCRIPTION),
        text("ProviderName", "wkernel"),
        text("ComponentId", HARDWARE),
        text("MatchingDeviceId", HARDWARE),
        number("Characteristics", PHYSICAL),
        number("NetLuidIndex", index),
        number("*IfType", adapter::KIND),
        number("*MediaType", 0),
        number("*PhysicalMediaType", adapter::MEDIUM),
    ];
    // To install it is the matter of the network setup service, which takes a device that has no
    // identifier yet for a new one, gives it the one suggested here, and writes that down.
    let id = adapter::guid();
    let installed = registry::spelling(&format!(r"{}\{id}", adapter::SET_UP)).is_some();
    if !installed {
        registry::forget(&format!(r"{CONTROL}\Class\{place}"), "NetCfgInstanceId");
        about.push(("SuggestedInstanceId", swdevice::BYTES, adapter::GUID.to_vec()));
        about.push(number(WAITS, 1));
    } else {
        registry::forget(&format!(r"{CONTROL}\Class\{place}"), WAITS);
    }
    swdevice::write(&format!(r"{CONTROL}\Class"), &place, about)?;
    // What can be bound to it, and what it needs below.
    let fits = vec![text("UpperRange", "ndis5"), text("LowerRange", "ethernet")];
    swdevice::write(&format!(r"{CONTROL}\Class"), &format!(r"{place}\Ndi\Interfaces"), fits)?;
    // Until it is installed: it is bound to the protocol, and others find it by its identifier.
    let bound = vec![text("RootDevice", &id), text("UpperBind", "Tcpip"), text("Export", &format!(r"\Device\{id}"))];
    let bound = bound.into_iter().map(|(n, _, s)| (n, swdevice::TEXTS, [s, vec![0; 2]].concat())).collect();
    if !installed {
        swdevice::write(&format!(r"{CONTROL}\Class"), &format!(r"{place}\Linkage"), bound)?;
    }
    swdevice::write(ENUM, &d.name, vec![text("Driver", &place)])?;
    let connection = format!(r"{}\{}\Connection", class.1.to_uppercase(), adapter::guid());
    let all = vec![text("Name", &adapter::name()), text("PnpInstanceID", &d.name)];
    swdevice::write(&format!(r"{CONTROL}\Network"), &connection, all)
}

/// The network adapter is installed. That gave it the settings that a new one has, but ours come
/// from the host.
fn adapter_installed() -> Result<()> {
    let key = driver_key(&by_name(NETWORK)?)?;
    if registry::number(&key, WAITS).is_some() {
        registry::forget(&key, WAITS);
        registry::network_again();
    }
    Ok(())
}

fn answer(out: u64, data: &[u8]) -> Result<(Status, u64)> {
    unsafe { vm::store(out, data) };
    // The first element of a list counts as part of the structure.
    Ok((SUCCESS, data.len().max(LIST) as u64))
}

/// Whether the parts of a device's name start with those of another one.
fn below(name: &str, other: &str) -> bool {
    let (name, other) = (name.to_lowercase(), other.to_lowercase());
    name.strip_prefix(&other).is_some_and(|r| other.is_empty() || r.is_empty() || r.starts_with(['\\', '#']))
}

fn text(at: u64, bytes: u32) -> String {
    let all: Vec<u16> = (0..u64::from(bytes / 2)).map(|i| unsafe { read(at + 2 * i) }).collect();
    String::from_utf16_lossy(all.split(|c| *c == 0).next().unwrap_or_default())
}

/// A list of names with an empty one at its end, after the size of what is before it, a
/// status, and how many bytes the list takes. The status says if they do not fit behind the
/// whole structure: with room for only that, programs ask for the size, even of an empty list,
/// and take success for a failure.
fn list(names: &[String], room: usize) -> Vec<u8> {
    let names = names.iter().fold(Blob::default(), |b, n| b.wide(n).w(0)).w(0).0;
    let fits = LIST + names.len() <= room;
    let b = Blob::default().d(0x14).d(if fits { SUCCESS } else { BUFFER_TOO_SMALL }).d(names.len() as u32).d(0);
    if fits { [b.0, names].concat() } else { b.0 }
}

/// The data of an answer after its size, a status, how much there is, and its type.
fn property(found: Result<(u32, Vec<u8>)>, room: usize) -> Vec<u8> {
    let b = Blob::default().d(0x14);
    match found {
        Ok((kind, data)) if LIST + data.len() <= room => [b.d(SUCCESS).d(data.len() as u32).d(kind).0, data].concat(),
        Ok((kind, data)) => b.d(BUFFER_TOO_SMALL).d(data.len() as u32).d(kind).0,
        Err(e) => b.d(e).d(0).d(0).0,
    }
}

/// What is in the registry about a device in general, by the numbers of the old kind, which are
/// one below those of the keys.
const VALUES: [(u32, &str); 15] = [
    (1, "DeviceDesc"),
    (2, "HardwareID"),
    (3, "CompatibleIDs"),
    (5, "Service"),
    (8, "Class"),
    (9, "ClassGUID"),
    (10, "Driver"),
    (11, "ConfigFlags"),
    (12, "Mfg"),
    (13, "FriendlyName"),
    (14, "LocationInformation"),
    (16, "Capabilities"),
    (17, "UINumber"),
    (18, "UpperFilters"),
    (19, "LowerFilters"),
];
/// The group of keys for these, with the number of each key after it.
const GENERAL: [u8; 16] = [0x4E, 0x25, 0x5C, 0xA4, 0x1C, 0xDF, 0xFD, 0x4E, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0];
/// In it, the class.
const CLASS: u32 = 10;
/// The key of its driver, by the number of the old kind.
const DRIVER: u32 = 10;
/// What is in the key of its driver, by the numbers of the keys of this group.
const ABOUT_DRIVER: [u8; 16] = [0xDD, 0x65, 0xB8, 0xA8, 0x3D, 0x2E, 0x94, 0x40, 0xAD, 0x97, 0xE5, 0x93, 0xA7, 0x0C, 0x75, 0xD6];
const OF_A_DRIVER: [(u32, &str); 8] = [
    (2, "DriverDateData"),
    (3, "DriverVersion"),
    (4, "DriverDesc"),
    (5, "InfPath"),
    (6, "InfSection"),
    (7, "InfSectionExt"),
    (8, "MatchingDeviceId"),
    (9, "ProviderName"),
];
/// What is in the registry about a class, by the numbers of the keys of this group. Of some it
/// counts only that they are there.
const ABOUT_CLASS: [u8; 16] = [0xFC, 0xBF, 0x9A, 0x25, 0xA7, 0x50, 0xCE, 0x47, 0xAF, 8, 0x68, 0xC9, 0xA7, 0xD7, 0x33, 0x66];
const OF_A_CLASS: [(u32, &str, bool); 11] = [
    (2, "ClassDesc", false),
    (3, "Class", false),
    (4, "Icon", false),
    (5, "Installer32", false),
    (6, "EnumPropPages32", false),
    (7, "NoInstallClass", true),
    (8, "NoDisplayClass", true),
    (9, "SilentInstall", true),
    (10, "NoUseClass", true),
    (11, "Default Service", false),
    (12, "IconPath", false),
];
/// What anything is called.
const NAME: Key = ([0x30, 0xF1, 0x25, 0xB7, 0xEF, 0x47, 0x1A, 0x10, 0xA5, 0xF1, 2, 0x60, 0x8C, 0x9E, 0xEB, 0xAC], 10);
/// The name of a device.
pub const INSTANCE: Key =
    ([0xC8, 0x4F, 0xC3, 0x78, 0x4A, 0x10, 0xCA, 0x4A, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57], 256);
/// That what comes after the setup of a device is still going on.
const IN_SETUP: Key = (PRESENT.0, 13);
/// Whether it is there.
const PRESENT: Key = ([0x7E, 0x94, 0x0B, 0x54, 0x40, 0x8B, 0xBC, 0x45, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2], 5);
/// What it is a part of: the machine, which has a GUID of its own.
const WHOLE: [u8; 16] = [0x06, 0xD2, 0x7E, 0x8C, 0x8A, 0x3F, 0x27, 0x48, 0xB3, 0xAB, 0xAE, 0x9E, 0x1F, 0xAE, 0xFC, 0x6C];
const CONTAINER: Key = (WHOLE, 2);
const IN_MACHINE: Key = (WHOLE, 4);
const MACHINE: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
/// Its state and what is wrong with it.
const STATE: [u8; 16] = [0xC5, 0xA6, 0x40, 0x43, 0xFA, 0x93, 0x06, 0x47, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7];
const STATUS: Key = (STATE, 2);
const PROBLEM: Key = (STATE, 3);
/// The device it is below.
const PARENT: Key = (STATE, 8);
/// Has its driver and has started, and was not found by a bus.
const WORKS: u32 = 0x0180_000B;
const FOUND_BY_NONE: u32 = 1;

/// The device with this name, or which offers the interface with it, and its driver.
fn by_name(name: &str) -> Result<(String, String)> {
    pnp::devices().into_iter().find(|d| offered_by(name, &d.0)).ok_or(GONE)
}
/// The relative of a device by its kind: 1, 2 or 3 as at RELATION. Each comes with its parent.
fn relative(all: &[(String, String)], name: &str, kind: u32) -> Option<String> {
    let same = |a: &str, b: &str| a.eq_ignore_ascii_case(b) || is_root(a) && is_root(b);
    let place = all.iter().position(|d| same(&d.0, name));
    match (kind, place) {
        (1, Some(i)) => Some(all[i].1.clone()),
        (2, _) => all.iter().find(|d| same(&d.1, name)).map(|d| d.0.clone()),
        (3, Some(i)) => all[i + 1..].iter().find(|d| same(&d.1, &all[i].1)).map(|d| d.0.clone()),
        _ => None,
    }
}
/// The parent of a device.
fn parent(name: &str) -> String {
    swdevice::with(name, |d| d.parent.clone()).unwrap_or_else(|| ROOT.into())
}
/// Whether there is a device with a name.
pub fn is_there(name: &str) -> bool {
    is_root(name) || pnp::devices().iter().any(|d| d.0.eq_ignore_ascii_case(name))
}
fn is_root(name: &str) -> bool {
    name.to_uppercase().starts_with(r"HTREE\ROOT\")
}
/// Whether an interface with this name belongs to a device.
pub fn offered_by(name: &str, device: &str) -> bool {
    // The name of a device may have the separator in it that interfaces have.
    let plain = |s: &str| s.replace('#', r"\");
    below(&plain(name.trim_start_matches(r"\\?\")), &plain(device))
}
/// The names of a kind by index, as NTH has them.
fn nth(kind: u32, index: u32) -> Result<String> {
    let path = match kind {
        1 => ENUM.into(),
        2 => format!(r"{CONTROL}\Class"),
        3 => format!(r"{CONTROL}\DeviceClasses"),
        _ => return Err(INVALID_PARAMETER),
    };
    let mut r = registry();
    let k = r.open_key(None, &utf16(&path), false).map_err(registry::status)?;
    Ok(String::from_utf16_lossy(&r.enum_subkey(k, index).map_err(registry::status)?.name))
}
/// Opens the key of a device, or of its driver, for a program.
fn device_key(name: &str, flags: u32, access: u32, create: bool) -> Result<u64> {
    let device = by_name(name)?;
    let path = match flags {
        0x11 => format!(r"{ENUM}\{}\Device Parameters", device.0),
        0x12 => driver_key(&device)?,
        // What it has been given of ports, memory and interrupts, and what it may have.
        0x13 => format!(r"{ENUM}\{}\Control", device.0),
        0x14 => format!(r"{ENUM}\{}\LogConf", device.0),
        _ => {
            gap!("key {flags:#x} of {name}");
            return Err(NOT_SUPPORTED);
        }
    };
    let mut r = registry();
    let path = utf16(&path);
    let key = if create { r.create_key(None, &path, &CreateOptions::default()).map(|k| k.0) } else { r.open_key(None, &path, false) };
    drop(r);
    let key = key.map_err(registry::status)?;
    Ok(ob::create_as(Object::Key(key.0), None, access, 0)?.0)
}
/// The name of an interface of `class` that is of the same device and has the same reference as
/// the one with `name`.
fn alias(name: &str, class: &[u8; 16], all: &[(String, [u8; 16], bool)]) -> Option<String> {
    let old = all.iter().find(|i| i.0.eq_ignore_ascii_case(name))?;
    let (is, wanted) = (pnp::braces(&old.1).to_lowercase(), pnp::braces(class).to_lowercase());
    let wanted = old.0.to_lowercase().replace(&is, &wanted);
    all.iter().find(|i| i.1 == *class && i.0.eq_ignore_ascii_case(&wanted)).map(|i| i.0.clone())
}
/// A text as the registry has it.
fn value_text(s: &str) -> Vec<u8> {
    Blob::default().wide(s).w(0).0
}
/// A value of the registry by the number of its property.
fn value(device: &(String, String), number: u32) -> Result<(u32, Vec<u8>)> {
    let name = VALUES.iter().find(|v| v.0 == number).ok_or(NOT_FOUND)?.1;
    let text = |s: &str| Ok((1, value_text(s)));
    // What the driver has said about it holds in any case.
    if let (8 | 9, Some((class, guid))) = (number, pnp::class_of(&device.0)) {
        return text(if number == 8 { class } else { guid });
    }
    let mut r = registry();
    let path = format!(r"{ENUM}\{}", device.0);
    let found = r.open_key(None, &utf16(&path), false).and_then(|k| r.value(k, &utf16(name)).map(|v| (v.ty, v.data.to_vec())));
    match found {
        Ok(v) => Ok(v),
        Err(_) if name == "Service" && !device.1.is_empty() => text(&device.1),
        Err(_) => Err(NOT_FOUND),
    }
}
/// A value of the registry as that of a property.
fn typed((ty, data): (u32, Vec<u8>)) -> Value {
    match ty {
        // Programs find the text that this is the place of.
        1 | 2 if data.starts_with(b"@\0") => (ELSEWHERE, data),
        1 | 2 => (TEXT, data),
        7 => (TEXT | devquery::LIST, data),
        4 => (NUMBER, data),
        _ => (0x1003, data),
    }
}
/// A property of a class of devices, whose name is its GUID in braces.
fn of_class(class: &str, key: Key) -> Result<Value> {
    let number = match key {
        NAME => 2,
        (ABOUT_CLASS, n) => n,
        _ => return Err(NOT_FOUND),
    };
    let (_, name, is) = *OF_A_CLASS.iter().find(|p| p.0 == number).ok_or(NOT_FOUND)?;
    let mut r = registry();
    let k = r.open_key(None, &utf16(&format!(r"{CONTROL}\Class\{class}")), false).map_err(registry::status)?;
    let v = r.value(k, &utf16(name)).map_err(|_| NOT_FOUND)?;
    Ok(if is { (TRUTH, vec![0xFF]) } else { typed((v.ty, v.data.to_vec())) })
}
fn of_driver(device: &(String, String), number: u32) -> Result<Value> {
    let name = OF_A_DRIVER.iter().find(|p| p.0 == number).ok_or(NOT_FOUND)?.1;
    let key = driver_key(device)?;
    let mut r = registry();
    let k = r.open_key(None, &utf16(&key), false).map_err(|_| NOT_FOUND)?;
    let v = r.value(k, &utf16(name)).map_err(|_| NOT_FOUND)?;
    Ok(if number == 2 { (DATE, v.data.to_vec()) } else { typed((v.ty, v.data.to_vec())) })
}
/// Where the settings of its driver are. Without a driver there is no such place.
fn driver_key(device: &(String, String)) -> Result<String> {
    Ok(format!(r"{CONTROL}\Class\{}", registry::units_of(&value(device, DRIVER)?.1)))
}
/// A property of a device by its key, with its type.
pub fn about(device: &(String, String), key: Key) -> Result<Value> {
    if let Some(v) = swdevice::with(&device.0, |d| d.property(key)).flatten() {
        return Ok(v);
    }
    match key {
        (GENERAL, CLASS) => {
            let class = value(device, CLASS - 1)?.1;
            Ok((GUID, guid(&registry::units_of(&class)).ok_or(NOT_FOUND)?.to_vec()))
        }
        INSTANCE => Ok((TEXT, Blob::default().wide(&device.0).w(0).0)),
        PRESENT => Ok((TRUTH, vec![0xFF])),
        IN_MACHINE => Ok((TRUTH, vec![if container(&device.0) == MACHINE { 0xFF } else { 0 }])),
        CONTAINER => Ok((GUID, container(&device.0).to_vec())),
        PARENT => Ok((TEXT, Blob::default().wide(&parent(&device.0)).w(0).0)),
        STATUS => Ok((NUMBER, condition(&device.0).0.to_le_bytes().to_vec())),
        PROBLEM => Ok((NUMBER, condition(&device.0).1.to_le_bytes().to_vec())),
        NAME => value(device, 13).or_else(|_| value(device, 1)).map(typed),
        (ABOUT_DRIVER, n) => of_driver(device, n),
        (GENERAL, n @ 2..) => value(device, n - 1).map(typed),
        _ => Err(NOT_FOUND),
    }
}
/// Gives a device a property that is known until the next start. Others would have to be kept.
fn set_property(kind: u32, name: &str, key: Key, value: Value) -> Result<()> {
    if (kind, key) != (1, IN_SETUP) {
        gap!("property {key:02x?} of {name}, of kind {kind:#x}, cannot be set");
        return Err(NOT_SUPPORTED);
    }
    nsi::may_act("O:BAG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)")?;
    let over = value.0 == 0;
    swdevice::give(name, key, value)?;
    if over && name.eq_ignore_ascii_case(NETWORK) {
        adapter_installed()?;
    }
    Ok(())
}
/// The same of the device above all others, which has no parent and is in no list.
fn about_root(key: Key) -> Result<Value> {
    match key {
        INSTANCE => Ok((TEXT, Blob::default().wide(ROOT).w(0).0)),
        PRESENT | IN_MACHINE => Ok((TRUTH, vec![0xFF])),
        CONTAINER => Ok((GUID, MACHINE.to_vec())),
        STATUS => Ok((NUMBER, ROOT_WORKS.to_le_bytes().to_vec())),
        PROBLEM => Ok((NUMBER, vec![0; 4])),
        _ => Err(NOT_FOUND),
    }
}
fn container(name: &str) -> [u8; 16] {
    swdevice::with(name, |d| d.container()).flatten().unwrap_or(MACHINE)
}
/// The state of a device and what is wrong with it.
fn condition(name: &str) -> (u32, u32) {
    let works = if below(name, "PCI") { WORKS & !FOUND_BY_NONE } else { WORKS };
    swdevice::with(name, |d| d.condition()).unwrap_or((works, 0))
}
/// The keys that a device can have properties for.
pub fn keys() -> impl Iterator<Item = Key> {
    [NAME, INSTANCE, PRESENT, CONTAINER, IN_MACHINE, STATUS, PROBLEM, PARENT].into_iter()
        .chain(VALUES.iter().map(|v| (GENERAL, v.0 + 1)))
        .chain(OF_A_DRIVER.iter().map(|v| (ABOUT_DRIVER, v.0)))
}

/// The keys of those that a device has.
fn keys_of(device: &(String, String)) -> Vec<Key> {
    let given = swdevice::with(&device.0, |d| d.keys()).unwrap_or_default();
    let more: Vec<_> = keys().filter(|k| !given.contains(k) && about(device, *k).is_ok()).collect();
    [given, more].concat()
}

/// A request to one of the devices below `\Device\DeviceApi`.
pub fn control(cx: &mut Cx, path: &str) -> Result<(Status, u64)> {
    let (code, out, room) = (cx.d(5), cx.a(8), cx.d(9));
    // Where the structures of 32-bit programs have pointers. They are read in the form for 64 bits.
    let pointers: &[usize] = match code {
        DEVICES => &[8],
        INTERFACES | ALIAS => &[0x18],
        PROPERTY => &[0xC, 0x2C],
        OLD_PROPERTY => &[0xC, 0x1C],
        PROPERTY_KEYS => &[0xC],
        LOCATE | RELATION | DRIVERS | DRIVER_KEY | DEVICE_KEY | CONDITION => &[0xC],
        _ => &[],
    };
    let given = narrow::widened(cx.a(6), cx.d(7) as usize, pointers);
    let (input, given) = (given.as_ptr() as u64, given.len());
    let device = path.rsplit('\\').next().unwrap_or_default().to_ascii_lowercase();
    match (device.as_str(), code) {
        ("cmnotify", REGISTER) if room >= 8 => {
            put(out, wnf::temporary());
            Ok((SUCCESS, 8))
        }
        // There is nothing to begin with.
        ("cmnotify", LISTEN) => Ok((SUCCESS, 0)),
        // The size, flags, a kind, and the name. If the flags say 2, the registry is enough.
        ("cmapi", LOCATE) if given >= 0x28 && room >= 8 => {
            let name = unsafe { text(read(input + 0x10), read(input + 0x18)) };
            let known = || registry().open_key(None, &utf16(&format!(r"{ENUM}\{name}")), false).is_ok();
            let there = is_there(&name)
                || unsafe { read::<u32>(input + 4) } & 2 != 0 && known();
            note!("device {name} is {}", if there { "there" } else { "not there" });
            put(out, [8, if there { SUCCESS } else { OBJECT_NAME_NOT_FOUND }]);
            Ok((SUCCESS, 8))
        }
        // The size, two numbers, the name, and at 0x1C which relative.
        ("cmapi", RELATION) if given >= 0x28 && room >= 0x14 => {
            let name = unsafe { text(read(input + 0x10), read(input + 0x18)) };
            let kind = unsafe { read(input + 0x1C) };
            let all: Vec<_> = pnp::devices().into_iter().map(|d| (parent(&d.0), d.0)).map(|(p, d)| (d, p)).collect();
            let found = relative(&all, &name, kind).ok_or(GONE);
            note!("relative {kind} of {name}: {found:x?}");
            answer(out, &property(found.map(|n| (0, Blob::default().wide(&n).w(0).0)), room as usize))
        }
        ("cmapi", DEVICES) if given >= 0x18 && room >= 0x14 => {
            // Size, flags, the filter and its length.
            let (flags, at, len): (u32, u64, u32) = unsafe { (read(input + 4), read(input + 8), read(input + 0x10)) };
            let filter = text(at, len);
            note!("devices by {flags:#x} {filter}");
            let all = pnp::devices().into_iter();
            let names: Vec<_> = match flags & 0xFFFF {
                0 => all.map(|d| d.0).collect(),
                ENUMERATOR => all.map(|d| d.0).filter(|d| below(d, &filter)).collect(),
                SERVICE => all.filter(|d| d.1.eq_ignore_ascii_case(&filter)).map(|d| d.0).collect(),
                OF_CLASS => {
                    let class = value_text(&filter);
                    all.filter(|d| value(d, CLASS - 1).is_ok_and(|v| v.1.eq_ignore_ascii_case(&class))).map(|d| d.0).collect()
                }
                _ => {
                    gap!("devices by filter {flags:#x} {filter}");
                    return Err(NOT_SUPPORTED);
                }
            };
            answer(out, &list(&names, room as usize))
        }
        ("cmapi", INTERFACES) if given >= 0x28 && room >= 0x14 => {
            // Size, flags, the class, a device and the length of its name.
            let (flags, class, at, len): (u32, [u8; 16], u64, u32) =
                unsafe { (read(input + 4), read(input + 8), read(input + 0x18), read(input + 0x20)) };
            let device = text(at, len).replace('\\', "#");
            note!("interfaces {class:02x?} of {device:?}");
            let all = pnp::offers(&class).into_iter().filter(|o| o.1 || flags & NOW == 0).map(|o| o.0);
            let names: Vec<_> = all.filter(|n| below(n.trim_start_matches(r"\\?\"), &device)).collect();
            answer(out, &list(&names, room as usize))
        }
        // The same structure, with the name of an interface for the device's.
        ("cmapi", ALIAS) if given >= 0x28 && room >= LIST as u32 => {
            let (class, at, len): ([u8; 16], u64, u32) = unsafe { (read(input + 8), read(input + 0x18), read(input + 0x20)) };
            let name = text(at, len);
            let found = alias(&name, &class, &pnp::interfaces());
            note!("{name} for {}: {found:?}", pnp::braces(&class));
            let found = found.map(|n| (0, value_text(&n))).ok_or(OBJECT_NAME_NOT_FOUND);
            answer(out, &property(found, room as usize))
        }
        ("cmapi", DRIVERS) if given >= 0x28 && room >= 0x14 && driverdb::is_kind(unsafe { read(input + 8) }) => {
            let names = driverdb::all(unsafe { read(input + 8) });
            note!("{} objects of the driver store of kind {:#x}", names.len(), unsafe { read::<u32>(input + 8) });
            answer(out, &list(&names, room as usize))
        }
        ("cmapi", DRIVER_KEY) if given >= 0x30 && room >= 0x10 && driverdb::is_kind(unsafe { read(input + 8) }) => {
            let (kind, access): (u32, u32) = unsafe { (read(input + 8), read(input + 0x1C)) };
            let name = unsafe { text(read(input + 0x10), read(input + 0x18)) };
            let key = driverdb::key(kind, &name);
            note!("key of {name} in the driver store: {key:x?}");
            let (status, handle) = match key {
                Ok(k) => (SUCCESS, ob::create(Object::Key(k), None, access).0),
                Err(e) => (e, 0),
            };
            unsafe { vm::store(out, &Blob::default().d(0x10).d(status).q(handle).0) };
            Ok((SUCCESS, 0x10))
        }
        // The size and which key, a kind, the name, and at 0x1C the access and whether to make it.
        ("cmapi", DEVICE_KEY) if given >= 0x30 && room >= 0x10 && unsafe { read::<u32>(input + 8) } == 1 => {
            let (flags, access, how): (u32, u32, u32) = unsafe { (read(input + 4), read(input + 0x1C), read(input + 0x20)) };
            let name = unsafe { text(read(input + 0x10), read(input + 0x18)) };
            let key = device_key(&name, flags, access, how == 1);
            note!("key {flags:#x} of {name}: {key:x?}");
            let (status, handle) = key.map_or_else(|e| (e, 0), |h| (SUCCESS, h));
            unsafe { vm::store(out, &Blob::default().d(0x10).d(status).q(handle).0) };
            Ok((SUCCESS, 0x10))
        }
        // The size, and at 8 the kind and the index.
        ("cmapi", NTH) if given >= 0x14 && room >= LIST as u32 => {
            let found = nth(unsafe { read(input + 8) }, unsafe { read(input + 0xC) });
            answer(out, &property(found.map(|n| (0, value_text(&n))), room as usize))
        }
        // Each begins with its size, a kind, and from 0x10 the name of a device.
        ("cmapi", PROPERTY) if given >= 0x48 && room >= 0x14 => {
            let name = unsafe { text(read(input + 0x10), read(input + 0x18)) };
            let (group, number): ([u8; 16], u32) = unsafe { (read(input + 0x1C), read(input + 0x2C)) };
            let found = match unsafe { read(input + 8) } {
                kind if driverdb::is_kind(kind) => driverdb::property(kind, &name, &group, number),
                2 => of_class(&name, (group, number)),
                _ => match swdevice::of_interface(&name, (group, number)) {
                    Some(v) => Ok(v),
                    None if is_root(&name) => about_root((group, number)),
                    None => by_name(&name).and_then(|d| about(&d, (group, number))),
                },
            };
            note!("property {group:02x?} {number} of {name}: {:x?}", found.as_ref().map(|f| f.0));
            answer(out, &property(found, room as usize))
        }
        // The same up to the key; then the type of the value, where it is and its size.
        ("cmapi", SET_PROPERTY) if given >= 0x48 && room >= 8 => {
            let name = unsafe { text(read(input + 0x10), read(input + 0x18)) };
            let key: Key = unsafe { (read(input + 0x1C), read(input + 0x2C)) };
            let (ty, at, len): (u32, u64, u32) = unsafe { (read(input + 0x30), read(input + 0x38), read(input + 0x40)) };
            let value = (ty, unsafe { vm::bytes(at, len.min(0x1000) as usize) });
            note!("property {key:02x?} of {name} becomes {value:x?}");
            let done = set_property(unsafe { read(input + 8) }, &name, key, value);
            put(out, [8, done.err().unwrap_or(SUCCESS)]);
            Ok((SUCCESS, 8))
        }
        // Its size, a kind, and the name.
        ("cmapi", PROPERTY_KEYS) if given >= 0x28 && room >= 0x14 => {
            let name = unsafe { text(read(input + 0x10), read(input + 0x18)) };
            let found = match unsafe { read(input + 8) } {
                1 if is_root(&name) => Ok(keys().filter(|k| about_root(*k).is_ok()).collect()),
                1 => by_name(&name).map(|d| keys_of(&d)),
                2 => Ok([NAME].into_iter().chain(OF_A_CLASS.map(|p| (ABOUT_CLASS, p.0))).filter(|k| of_class(&name, *k).is_ok()).collect()),
                kind if !driverdb::is_kind(kind) && by_name(&name).is_ok() => Ok(swdevice::keys_of_interface(&name)),
                kind => {
                    gap!("the keys of properties of {name}, of kind {kind:#x}");
                    Err(NOT_SUPPORTED)
                }
            };
            note!("keys of {name}: {:x?}", found.as_ref().map(Vec::len));
            let data = found.map(|all| (0, all.iter().flat_map(|k| [&k.0[..], &k.1.to_le_bytes()].concat()).collect()));
            answer(out, &property(data, room as usize))
        }
        ("cmapi", OLD_PROPERTY) if given >= 0x38 && room >= 0x14 => {
            let name = unsafe { text(read(input + 0x10), read(input + 0x18)) };
            let number: u32 = unsafe { read(input + 0x1C) };
            let found = by_name(&name).and_then(|d| value(&d, number));
            note!("property {number} of {name}: {:x?}", found.as_ref().map(|f| f.0));
            answer(out, &property(found, room as usize))
        }
        ("cmapi", CONDITION) if given >= 0x28 && room >= 0x14 => {
            let name = unsafe { text(read(input + 0x10), read(input + 0x18)) };
            note!("condition of {name}");
            let (status, (flags, problem)) = match by_name(&name) {
                Ok(d) => (SUCCESS, condition(&d.0)),
                Err(_) if is_root(&name) => (SUCCESS, (ROOT_WORKS, 0)),
                Err(e) => (e, (0, 0)),
            };
            answer(out, &Blob::default().d(0x14).d(status).d(flags).d(problem).d(0).0)
        }
        _ => {
            gap!("plug and play request {code:#x} on {device}");
            Err(INVALID_DEVICE_REQUEST)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_says_what_it_needs() {
        let names = ["ab".to_string()];
        let short = list(&names, 0x14);
        assert_eq!(short[4..12], [0x23, 0, 0, 0xC0, 8, 0, 0, 0]);
        assert_eq!(list(&names, 0x1C)[4..], [0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, b'a', 0, b'b', 0, 0, 0, 0, 0]);
        assert_eq!(list(&[], 0x14)[4..12], [0x23, 0, 0, 0xC0, 2, 0, 0, 0]);
        assert_eq!(list(&[], 0x16)[4..12], [0, 0, 0, 0, 2, 0, 0, 0]);
    }

    #[test]
    fn a_property_says_what_it_needs() {
        assert_eq!(property(Ok((7, vec![9; 4])), 0x18), [0x14, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 7, 0, 0, 0, 9, 9, 9, 9]);
        assert_eq!(property(Ok((7, vec![9; 1])), 0x14)[4..12], [0x23, 0, 0, 0xC0, 1, 0, 0, 0]);
        assert_eq!(property(Err(NOT_FOUND), 0x14)[4..8], [0x25, 2, 0, 0xC0]);
    }

    #[test]
    fn an_alias_is_of_the_same_device_and_reference() {
        let (a, b) = ([1; 16], [0xAB; 16]);
        let link = |device: &str, class: &[u8; 16], end: &str| format!(r"\\?\ROOT#{device}#0000#{}{end}", pnp::braces(class));
        let all = [(link("A", &a, ""), a, true), (link("B", &b, ""), b, true), (link("A", &b, r"\x"), b, true)];
        assert_eq!(alias(&all[0].0, &b, &all), None);
        assert_eq!(alias(&link("A", &a, r"\x"), &b, &all), None);
        let all = [all.to_vec(), vec![(link("A", &b, ""), b, false)]].concat();
        assert_eq!(alias(&all[0].0.to_uppercase(), &b, &all), Some(link("A", &b, "")));
    }

    #[test]
    fn a_text_may_be_elsewhere() {
        let of = |ty, s: &str| typed((ty, value_text(s))).0;
        assert_eq!((of(1, "@a.dll,-1"), of(2, "Mouse"), of(7, "@"), of(4, "")), (0x19, 0x12, 0x2012, 7));
    }

    #[test]
    fn devices_are_siblings_below_the_root() {
        let (a, b, below) = (r"ROOT\A\0000", r"ROOT\B\0000", r"SWD\C\D");
        let all = [(a, ROOT), (below, a), (b, ROOT)].map(|(d, p)| (d.to_string(), p.to_string()));
        let of = |name: &str, kind| relative(&all, name, kind);
        let is = |name: &str| Some(name.to_string());
        assert_eq!((of(b, 1), of(ROOT, 1), of(below, 1)), (is(ROOT), None, is(a)));
        assert_eq!((of(ROOT, 2), of(a, 2), of(b, 2)), (is(a), is(below), None));
        assert_eq!((of(r"root\a\0000", 3), of(b, 3), of(below, 3)), (is(b), None, None));
    }

    #[test]
    fn the_root_is_known_by_itself() {
        assert_eq!(about_root(PROBLEM), Ok((NUMBER, vec![0; 4])));
        assert_eq!(about_root(PARENT), Err(NOT_FOUND));
        assert!(is_root("htree\\Root\\0") && !is_root("HTREE"));
    }

    #[test]
    fn filters_compare_whole_parts() {
        assert!(below(r"ROOT\BASIC\0000", "root") && below("ROOT#A#0", ""));
        assert!(!below(r"ROOT\BASIC\0000", "roo"));
    }
}

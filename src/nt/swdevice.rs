//! Software devices: `\Device\DeviceApi\SwDevice`, which SwDeviceCreate and the functions for
//! what it makes are made of.
//!
//! An open file is one device. It goes with the file, or stays if its maker says that it shall
//! live as long as its parent; all parents are there until the system ends. Such a device has
//! a name below `SWD`, properties and interfaces, but nothing behind it: only what the driver
//! store says of it is written down, and one that cannot do without a service has that problem.
use super::{
    Attributes, Blob, Cx,
    devquery::{self, Key, Reader, Value, body},
    driverdb,
    io::{self, Device, Io, Request},
    registry::registry,
    token,
};
use crate::{
    km::pnp::{self, braces},
    lock::Mutex,
    ob::{self, Object},
    status::*,
    vm,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering::*},
};
use wk_registry::{CreateOptions, utf16};

pub const PATH: &str = r"\Device\DeviceApi\SwDevice";
const CREATE: u32 = 0x47_0400;
const SET_PROPERTIES: u32 = 0x47_0404;
const ADD_INTERFACE: u32 = 0x47_0408;
const SWITCH_INTERFACE: u32 = 0x47_040C;
const SET_INTERFACE_PROPERTIES: u32 = 0x47_0410;
const SET_LIFETIME: u32 = 0x47_0414;
const GET_LIFETIME: u32 = 0x47_0418;
/// The longest name of a device, with the zero.
const LONGEST: usize = 200;

// What a maker says of a device.
const REMOVABLE: u32 = 1;
const SILENT: u32 = 2;
const HIDDEN: u32 = 4;
const NEEDS_DRIVER: u32 = 8;

type Properties = Vec<(Key, Value)>;

/// What is asked for.
struct Wanted {
    enumerator: String,
    parent: String,
    id: String,
    hardware: Vec<String>,
    compatible: Vec<String>,
    container: Option<[u8; 16]>,
    flags: u32,
    description: Option<String>,
    location: Option<String>,
    properties: Properties,
}

pub struct Interface {
    pub class: [u8; 16],
    pub link: String,
    pub on: bool,
    properties: Properties,
}
/// A device that is there.
pub struct Software {
    pub name: String,
    pub parent: String,
    /// The driver and the class of one that the kernel has.
    pub driver: &'static str,
    pub class: Option<pnp::Class>,
    /// Whether setup would have given it a driver.
    known: bool,
    flags: u32,
    container: Option<[u8; 16]>,
    properties: Properties,
    pub interfaces: Vec<Interface>,
    /// Whether the file is open that it was made with.
    held: bool,
}

fn set(all: &mut Properties, new: Properties) {
    const EMPTY: u32 = 0;
    for (key, value) in new {
        all.retain(|p| p.0 != key);
        if value.0 != EMPTY {
            all.push((key, value));
        }
    }
}
fn find(all: &Properties, key: Key) -> Option<Value> {
    all.iter().find(|p| p.0 == key).map(|p| p.1.clone())
}

impl Interface {
    pub fn new(class: [u8; 16], link: String) -> Self {
        Self { class, link, on: true, properties: vec![] }
    }
}

impl Software {
    /// A device that is always there and has its driver, as far as anybody can see.
    pub fn built_in(name: &str, driver: &'static str, class: pnp::Class, interfaces: Vec<Interface>) -> Self {
        Self {
            name: name.into(),
            parent: super::pnp::ROOT.into(),
            driver,
            class: Some(class),
            known: !driver.is_empty(),
            flags: 0,
            container: None,
            properties: vec![],
            interfaces,
            held: true,
        }
    }
    /// Puts what is known of it where the setup of a device does.
    pub fn write_down(&self, hardware: &str, texts: &[(&str, &str)]) -> Result<()> {
        describe(&self.name, hardware, self.driver, self.class.unwrap_or_default(), texts)
    }
    /// Its state and what is wrong with it.
    pub fn condition(&self) -> (u32, u32) {
        const NT: u32 = 0x0180_0000;
        const LOADED: u32 = 2;
        const STARTED: u32 = 8;
        const PROBLEM: u32 = 0x400;
        const NOT_SHOWN: u32 = 0x4000_0000;
        const NOT_INSTALLED: u32 = 28;
        let shown = if self.flags & HIDDEN != 0 { NOT_SHOWN } else { 0 };
        let loaded = if self.known { LOADED } else { 0 };
        if self.flags & NEEDS_DRIVER != 0 { (NT | shown | PROBLEM, NOT_INSTALLED) } else { (NT | shown | loaded | STARTED, 0) }
    }
    pub fn container(&self) -> Option<[u8; 16]> {
        self.container
    }
    pub fn property(&self, key: Key) -> Option<Value> {
        find(&self.properties, key)
    }
    pub fn keys(&self) -> Vec<Key> {
        self.properties.iter().map(|p| p.0).collect()
    }
    fn interface(&mut self, link: &str) -> Result<&mut Interface> {
        self.interfaces.iter_mut().find(|i| i.link.eq_ignore_ascii_case(link)).ok_or(OBJECT_NAME_NOT_FOUND)
    }
}

/// Looks at the device with a name.
pub fn with<T>(name: &str, f: impl FnOnce(&Software) -> T) -> Option<T> {
    pnp::software().lock().iter().find(|d| d.name.eq_ignore_ascii_case(name)).map(f)
}
/// Gives it a property, or takes it away if the value has no type.
pub fn give(name: &str, key: Key, value: Value) -> Result<()> {
    let mut all = pnp::software().lock();
    let d = all.iter_mut().find(|d| d.name.eq_ignore_ascii_case(name)).ok_or(OBJECT_NAME_NOT_FOUND)?;
    set(&mut d.properties, vec![(key, value)]);
    Ok(())
}
fn given<T>(link: &str, f: impl FnOnce(&Properties) -> T) -> Option<T> {
    let all = pnp::software().lock();
    all.iter().flat_map(|d| &d.interfaces).find(|i| i.link.eq_ignore_ascii_case(link)).map(|i| f(&i.properties))
}
/// A property that an interface was given, and the keys of all.
pub fn of_interface(link: &str, key: Key) -> Option<Value> {
    given(link, |all| find(all, key)).flatten()
}
pub fn keys_of_interface(link: &str) -> Vec<Key> {
    given(link, |all| all.iter().map(|p| p.0).collect()).unwrap_or_default()
}

fn top(b: &[u8]) -> Result<Reader<'_>> {
    let mut r = body(b)?;
    if r.pointer()? { Ok(r) } else { Err(INVALID_PARAMETER) }
}
fn wanted(b: &[u8]) -> Result<Wanted> {
    let mut r = top(b)?;
    let named = [r.pointer()?, r.pointer()?, r.pointer()?];
    // The counts are also with the arrays.
    let counted = |r: &mut Reader| r.number().and_then(|_| r.pointer());
    let [hardware, compatible] = [counted(&mut r)?, counted(&mut r)?];
    let (container, flags) = (r.pointer()?, r.number()?);
    let [description, location] = [r.pointer()?, r.pointer()?];
    let [security, properties] = [counted(&mut r)?, counted(&mut r)?];
    if named.contains(&false) {
        return Err(INVALID_PARAMETER);
    }
    let w = Wanted {
        enumerator: r.text()?,
        parent: r.text()?,
        id: r.text()?,
        hardware: r.names(hardware)?,
        compatible: r.names(compatible)?,
        container: if container { Some(r.guid()?) } else { None },
        flags,
        description: if description { Some(r.text()?) } else { None },
        location: if location { Some(r.text()?) } else { None },
        // Who may open the device, which nobody can.
        properties: { r.data(security)?; r.properties(properties)? },
    };
    // Parts of a name are printable and do not have what separates them.
    let fits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_graphic() && !r"\/,".contains(c));
    let short = w.enumerator.len() + w.id.len() + r"SWD\\".len() < LONGEST;
    if fits(&w.enumerator) && fits(&w.id) && short { Ok(w) } else { Err(INVALID_PARAMETER) }
}

// Types of values in the registry.
const TEXT: u32 = 1;
pub const BYTES: u32 = 3;
pub const NUMBER: u32 = 4;
pub const TEXTS: u32 = 7;
pub fn text(s: &str) -> Vec<u8> {
    Blob::default().wide(s).w(0).0
}
pub fn list(l: &[String]) -> Vec<u8> {
    l.iter().fold(Blob::default(), |b, s| b.wide(s).w(0)).w(0).0
}

/// Writes down what is known of a device in general. With a driver it is described by that, and its
/// maker's text is its own name.
fn record(name: &str, w: &Wanted, known: bool) -> Result<()> {
    // Removable, known by its name alone, may go at any time, installed without asking, and works
    // without a driver.
    let can = [(REMOVABLE, 4), (!0, 0x90), (SILENT, 0x20)].iter().filter(|c| w.flags & c.0 != 0 || c.0 == !0).map(|c| c.1).sum::<u32>()
        | if w.flags & NEEDS_DRIVER == 0 { 0x40 } else { 0 };
    let mut values = vec![("Capabilities", NUMBER, can.to_le_bytes().to_vec())];
    for (value, l) in [("HardwareID", &w.hardware), ("CompatibleIDs", &w.compatible)] {
        if !l.is_empty() {
            values.push((value, TEXTS, list(l)));
        }
    }
    for (value, s) in [(if known { "FriendlyName" } else { "DeviceDesc" }, &w.description), ("LocationInformation", &w.location)] {
        values.extend(s.as_ref().map(|s| (value, TEXT, text(s))));
    }
    values.extend(w.container.map(|c| ("ContainerID", TEXT, text(&braces(&c)))));
    write(super::pnp::ENUM, name, values)
}
/// Writes down what a device is that the kernel itself has.
pub fn describe(name: &str, hardware: &str, driver: &str, (class, guid): pnp::Class, texts: &[(&str, &str)]) -> Result<()> {
    // Known by its name alone, installed without asking, and may go at any time.
    let can = 0xB0u32;
    let mut values = vec![("Capabilities", NUMBER, can.to_le_bytes().to_vec()), ("ConfigFlags", NUMBER, vec![0; 4])];
    values.push(("HardwareID", TEXTS, list(&[hardware.into()])));
    let own = [("Class", class), ("ClassGUID", guid), ("Service", driver)];
    values.extend(own.iter().chain(texts).filter(|v| !v.1.is_empty()).map(|(value, s)| (*value, TEXT, text(s))));
    write(super::pnp::ENUM, name, values)
}
/// Writes values of a key below `root`, which is made if it is not there.
pub fn write(root: &str, name: &str, values: Vec<(&str, u32, Vec<u8>)>) -> Result<()> {
    let mut r = registry();
    let mut k = r.open_key(None, &utf16(root), false).map_err(|e| e.ntstatus())?;
    for part in name.split('\\') {
        k = r.create_key(Some(k), &utf16(part), &CreateOptions::default()).map_err(|e| e.ntstatus())?.0;
    }
    for (value, ty, data) in values {
        r.set_value(k, &utf16(value), ty, &data).map_err(|e| e.ntstatus())?;
    }
    Ok(())
}

/// An open file of the device.
pub struct Maker {
    pub io: Io,
    /// The name of what was made with it.
    made: Mutex<Option<String>>,
    stays: AtomicBool,
}
impl Device for Maker {
    /// No request waits.
    fn withdraw(&self, _r: &Arc<Request>, _status: Status) -> Vec<Arc<Request>> {
        vec![]
    }
}

impl Maker {
    fn create(&self, b: &[u8]) -> Result<Vec<u8>> {
        let mut w = wanted(b)?;
        if w.flags & NEEDS_DRIVER == 0 {
            // What fits any that can do without a driver, and any at all.
            w.compatible.extend([r"SWD\GenericRaw", r"SWD\Generic"].map(String::from));
        }
        if !super::pnp::is_there(&w.parent) {
            return Err(OBJECT_NAME_NOT_FOUND);
        }
        let name = format!(r"SWD\{}\{}", w.enumerator, w.id);
        let mut made = self.made.lock();
        if made.is_some() {
            return Err(INVALID_DEVICE_REQUEST);
        }
        let ids = [&w.hardware[..], &w.compatible].concat();
        let known = w.flags & NEEDS_DRIVER == 0 && driverdb::set_up(&ids, &name, None).is_ok();
        record(&name, &w, known)?;
        let mut all = pnp::software().lock();
        match all.iter_mut().find(|d| d.name.eq_ignore_ascii_case(&name)) {
            Some(d) if d.held => return Err(OBJECT_NAME_COLLISION),
            // One that has stayed gets a maker again.
            Some(d) => {
                d.held = true;
                d.known = known;
                set(&mut d.properties, w.properties);
                self.stays.store(true, Release);
            }
            None => all.push(Software {
                name: name.clone(),
                parent: w.parent,
                driver: "",
                class: None,
                known,
                flags: w.flags,
                container: w.container,
                properties: w.properties,
                interfaces: vec![],
                held: true,
            }),
        }
        drop(all);
        if w.flags & NEEDS_DRIVER != 0 {
            gap!("the software device {name} needs a driver, and none is installed");
        }
        note!("software device {name} {:?}", w.hardware);
        gap!("who listens for devices through cmnotify or in a driver is not told of {name}");
        *made = Some(name.clone());
        Ok(Blob::default().wide(&name).w(0).0)
    }

    /// Does something with the device, if there is one.
    fn with<T>(&self, f: impl FnOnce(&mut Software) -> Result<T>) -> Result<T> {
        let made = self.made.lock();
        let name = made.as_ref().ok_or(INVALID_DEVICE_REQUEST)?;
        let mut all = pnp::software().lock();
        f(all.iter_mut().find(|d| d.name == *name).ok_or(OBJECT_NAME_NOT_FOUND)?)
    }

    fn add_interface(&self, b: &[u8]) -> Result<Vec<u8>> {
        let mut r = top(b)?;
        let [class, reference] = [r.pointer()?, r.pointer()?];
        r.number()?;
        let (properties, on) = (r.pointer()?, r.number()? != 0);
        if !class {
            return Err(INVALID_PARAMETER);
        }
        let class = r.guid()?;
        let reference = if reference { format!(r"\{}", r.text()?) } else { String::new() };
        let properties = r.properties(properties)?;
        self.with(|d| {
            let link = format!(r"\\?\{}#{}{reference}", d.name.replace('\\', "#"), braces(&class));
            note!("interface {link}");
            if d.interface(&link).is_err() {
                d.interfaces.push(Interface { class, link: link.clone(), on, properties: vec![] });
            }
            let i = d.interface(&link)?;
            i.on = on;
            set(&mut i.properties, properties);
            Ok(Blob::default().wide(&i.link).w(0).0)
        })
    }

    /// Ends what the file stands for.
    fn end(&self) -> bool {
        let Some(name) = self.made.lock().take() else { return false };
        let mut all = pnp::software().lock();
        if self.stays.load(Acquire) {
            all.iter_mut().filter(|d| d.name == name).for_each(|d| d.held = false);
            return false;
        }
        all.retain(|d| d.name != name);
        note!("software device {name} is gone");
        true
    }
}

/// Whether the caller may make devices: administrators and services may.
fn allowed() -> bool {
    const ENABLED: u32 = 4;
    let t = token::effective();
    let (admins, services) = (token::sid(5, &[32, 544]), token::sid(5, &[6]));
    let groups = &t.state.lock().groups;
    t.user_enabled() && t.user == token::sid(5, &[18])
        || groups.iter().any(|(s, a)| a & ENABLED != 0 && (*s == admins || *s == services))
}

pub fn open(cx: &mut Cx, path: &str, options: u32) -> Result<Option<Status>> {
    if !path.eq_ignore_ascii_case(PATH) {
        return Ok(None);
    }
    let has = super::device_security::admit(path, cx.d(1))?;
    if !allowed() {
        return Err(ACCESS_DENIED);
    }
    let m = Maker { io: Io::new(options), made: Mutex::default(), stays: false.into() };
    let flags = Attributes::read(cx.a(2)).handle();
    cx.put(0, ob::create_as(Object::Software(m.into()), None, has, flags)?.0);
    // FILE_OPENED
    cx.put(3, [0u64, 1]);
    Ok(Some(SUCCESS))
}
/// The last handle is gone. Those who wait are told without the tables' lock.
pub fn closed(m: &Maker) {
    if m.end() {
        crate::kernel::kernel().later(devquery::changed);
    }
}

pub fn control(cx: &mut Cx, m: &Maker) -> Result<Status> {
    let c = io::begin(cx)?;
    let (code, out, room) = (cx.d(5), cx.a(8), cx.d(9) as usize);
    let b = unsafe { vm::bytes(cx.a(6), cx.d(7) as usize) };
    let result = match code {
        CREATE => m.create(&b),
        ADD_INTERFACE => m.add_interface(&b),
        SET_PROPERTIES => top(&b).and_then(|mut r| {
            r.number()?;
            let there = r.pointer()?;
            let new = r.properties(there)?;
            m.with(|d| Ok(set(&mut d.properties, new))).map(|()| vec![])
        }),
        SET_INTERFACE_PROPERTIES => top(&b).and_then(|mut r| {
            let named = r.pointer()?;
            r.number()?;
            let there = r.pointer()?;
            let link = if named { r.text()? } else { return Err(INVALID_PARAMETER) };
            let new = r.properties(there)?;
            m.with(|d| Ok(set(&mut d.interface(&link)?.properties, new))).map(|()| vec![])
        }),
        SWITCH_INTERFACE => top(&b).and_then(|mut r| {
            let (named, on) = (r.pointer()?, r.number()? != 0);
            let link = if named { r.text()? } else { return Err(INVALID_PARAMETER) };
            note!("interface {link} is {}", if on { "on" } else { "off" });
            m.with(|d| Ok(d.interface(&link)?.on = on)).map(|()| vec![])
        }),
        SET_LIFETIME => match b[..] {
            [stays @ (0 | 1), 0, 0, 0] => m.with(|_| Ok(m.stays.store(stays == 1, Release))).map(|()| vec![]),
            _ => Err(INVALID_PARAMETER),
        },
        GET_LIFETIME => m.with(|_| Ok(u32::from(m.stays.load(Acquire)).to_le_bytes().to_vec())),
        _ => {
            gap!("software device request {code:#x}");
            Err(INVALID_DEVICE_REQUEST)
        }
    };
    if result == Err(INVALID_PARAMETER) {
        gap!("software device request {code:#x} that is not understood: {b:02x?}");
    }
    let result = result.and_then(|data| {
        if data.len() > room {
            return Err(BUFFER_TOO_SMALL);
        }
        unsafe { vm::store(out, &data) };
        Ok((SUCCESS, data.len() as u64))
    });
    if result.is_ok() && !matches!(code, SET_LIFETIME | GET_LIFETIME) {
        devquery::changed();
    }
    c.end(cx, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counted(b: Blob, s: &str) -> Blob {
        let n = s.len() as u32 + 1;
        let mut b = b.d(n).d(0).d(n).wide(s).w(0);
        b.0.resize(b.0.len().next_multiple_of(4), 0);
        b
    }
    fn request(enumerator: &str, id: &str) -> Vec<u8> {
        let b = Blob::default().b(1).b(0x10).w(8).d(0xCCCC_CCCC).d(0).d(0).d(1);
        let b = b.d(1).d(1).d(1).d(3).d(1).d(0).d(0).d(1).d(6).d(1).d(0).d(0).d(0).d(1).d(1);
        let b = counted(counted(counted(b, enumerator), r"HTREE\ROOT\0"), id);
        // The hardware IDs have an odd number of characters, so that there is a gap.
        let b = counted(b.d(3).wide("h\0\0").w(0).q(7).q(8), "A device");
        b.d(1).q(5).q(6).d(3).d(0).d(0).d(7).d(4).d(1).d(4).d(9).0
    }

    #[test]
    fn reads_what_to_make() {
        let w = wanted(&request("RADIO", "{1}")).unwrap();
        assert_eq!((&w.enumerator[..], &w.parent[..], &w.id[..]), ("RADIO", r"HTREE\ROOT\0", "{1}"));
        assert_eq!((w.hardware, w.compatible.len(), w.flags, w.location), (vec!["h".to_string()], 0, 6, None));
        assert_eq!((w.container.unwrap()[0], w.description.as_deref()), (7, Some("A device")));
        assert_eq!((w.properties[0].0.1, &w.properties[0].1), (3, &(7, vec![9, 0, 0, 0])));
    }

    #[test]
    fn names_have_two_parts() {
        assert!(wanted(&request("A", r"b\c")).is_err() && wanted(&request("A B", "c")).is_err());
        assert!(wanted(&request("", "c")).is_err() && wanted(&request("A", &"c".repeat(LONGEST))).is_err());
        assert!(wanted(&request("A", "c")[..60]).is_err() && wanted(&[]).is_err());
    }

    #[test]
    fn an_empty_property_is_none() {
        let key = |n| ([1; 16], n);
        let mut all = vec![(key(2), (7, vec![1])), (key(3), (7, vec![2]))];
        set(&mut all, vec![(key(2), (0, vec![])), (key(3), (7, vec![4]))]);
        assert_eq!((find(&all, key(2)), find(&all, key(3))), (None, Some((7, vec![4]))));
    }
}

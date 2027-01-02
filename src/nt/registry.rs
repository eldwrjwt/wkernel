//! Registry system calls over the hives of the Windows installation. Changes are kept in
//! memory, and next to the hive files when a hive is unmounted or the system shuts down; the
//! hive files are never written.
use super::{
    rights::{self, key as right},
    Attributes, Blob, Cx, Handler, apphive, firmware,
    keywatch::{self, Transaction, Undo},
    put, security, token,
    unload::{self, How},
    ustr,
};
use crate::{
    fs::{self, Host},
    kernel::kernel,
    lock::{Reading, Writing},
    ob::{self, Object},
    status::*,
    vm,
};
use std::{
    ops::{Deref, DerefMut},
    os::unix::fs::FileExt as _,
    sync::{Arc, OnceLock},
};
use wk_registry::{CreateOptions, Disposition, Error, Hive, KeyId, KeyInfo, Registry, Value, utf16};

const HIVES: [(&str, &str); 6] = [
    (r"\REGISTRY\MACHINE\SYSTEM", r"config\SYSTEM"),
    (r"\REGISTRY\MACHINE\SOFTWARE", r"config\SOFTWARE"),
    (r"\REGISTRY\MACHINE\SAM", r"config\SAM"),
    (r"\REGISTRY\MACHINE\SECURITY", r"config\SECURITY"),
    (r"\REGISTRY\USER\.DEFAULT", r"config\DEFAULT"),
    (r"\REGISTRY\MACHINE\HARDWARE", ""),
];

/// The registry while it may be changed, and its generation when that began. When it is released,
/// whoever watches what has changed is told. The object tables must not be held then.
pub struct Open(Option<Writing<'static, Option<Registry>>>, u64);
impl Deref for Open {
    type Target = Registry;
    fn deref(&self) -> &Registry {
        self.0.as_ref().and_then(|g| g.as_ref()).unwrap()
    }
}
impl DerefMut for Open {
    fn deref_mut(&mut self) -> &mut Registry {
        self.0.as_mut().and_then(|g| g.as_mut()).unwrap()
    }
}
impl Drop for Open {
    fn drop(&mut self) {
        let due = (self.generation() != self.1).then(|| keywatch::look(self));
        self.0 = None;
        if let Some(d) = due {
            d.tell();
        }
    }
}
#[track_caller]
pub fn registry() -> Open {
    let mut g = kernel().registry.write();
    let n = g.get_or_insert_with(mount).generation();
    Open(Some(g), n)
}

/// The registry for somebody who only looks, as others may do meanwhile.
pub struct Look(Reading<'static, Option<Registry>>);
impl Deref for Look {
    type Target = Registry;
    fn deref(&self) -> &Registry {
        self.0.as_ref().unwrap()
    }
}
#[track_caller]
pub fn look() -> Look {
    let r = kernel().registry.read();
    if r.is_some() {
        return Look(r);
    }
    drop(r);
    drop(registry());
    Look(kernel().registry.read())
}
/// Opens a key, for what `then` says of it. Most have been read from their hive before.
#[track_caller]
fn find<T>(base: Option<KeyId>, name: &[u16], link: bool, then: impl FnOnce(&Registry, KeyId) -> Result<T>) -> Result<T> {
    let r = look();
    if let Some(k) = r.find_key(base, name, link).map_err(status)? {
        return then(&r, k);
    }
    drop(r);
    let mut r = registry();
    let k = r.open_key(base, name, link).map_err(status)?;
    then(&r, k)
}

/// A program to start on the terminal once the system is up.
static PROGRAM: OnceLock<String> = OnceLock::new();
pub fn set_program(line: String) {
    let _ = PROGRAM.set(line);
}

/// Registers the service that starts it, see `guest/terminal.c`.
fn terminal(r: &mut Registry, line: &str) {
    const KEY: &str = r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\wkterminal";
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut size) };
    let (columns, rows) = if size.ws_col == 0 { (120, 30) } else { (size.ws_col, size.ws_row) };
    let path = format!(r"%SystemRoot%\System32\terminal.exe {columns} {rows} {line}");
    let made = r.create_key(None, &utf16(KEY), &CreateOptions { volatile: true, ..Default::default() });
    let Ok((k, _)) = made else { return gap!("cannot register the terminal service") };
    let text = |s: &str| s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    for (name, kind, data) in [
        ("ImagePath", 2, text(&path)),
        ("ObjectName", 1, text("LocalSystem")),
        // A process of its own, started with the system, whose failure does not matter.
        ("Type", 4, 0x10u32.to_le_bytes().to_vec()),
        ("Start", 4, 2u32.to_le_bytes().to_vec()),
        ("ErrorControl", 4, 0u32.to_le_bytes().to_vec()),
    ] {
        let _ = r.set_value(k, &utf16(name), kind, &data);
    }
}

/// Values to change before the system starts.
static SETTINGS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Wants `HKLM\`KEY`\`NAME`=`VALUE set before the system starts. A value that is a number is a
/// REG_DWORD.
pub fn set_value(setting: String) {
    SETTINGS.lock().unwrap().push(setting);
}

fn settings(r: &mut Registry) {
    for s in SETTINGS.lock().unwrap().iter() {
        let Some(((key, name), value)) = s.split_once('=').and_then(|(k, v)| Some((k.rsplit_once('\\')?, v))) else {
            gap!("not a registry setting: {s}");
            continue;
        };
        let number = match value.strip_prefix("0x") {
            Some(h) => u32::from_str_radix(h, 16).ok(),
            None => value.parse().ok(),
        };
        let (kind, data) = match number {
            Some(n) => (4, n.to_le_bytes().to_vec()),
            None => (1, value.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()),
        };
        let made = r.create_key(None, &utf16(&format!(r"\REGISTRY\MACHINE\{key}")), &CreateOptions::default());
        if let Err(e) = made.and_then(|(k, _)| r.set_value(k, &utf16(name), kind, &data)) {
            gap!("cannot set {s}: {e:?}");
        }
    }
}

/// How the network adapter is set up, if there is one. It is found anew at every start.
fn network(r: &mut Registry) {
    if let Some(a) = super::adapter::adapter() {
        set_up(r, &super::adapter::settings(a));
    }
}
/// The same, after others have written there.
pub fn network_again() {
    network(&mut registry());
}
/// The same, after the host's network has changed. What is as before is left as others may have
/// changed it.
pub fn network_changed(how: [&super::adapter::Adapter; 2]) {
    // If it is not there yet, it will have how it is now.
    if kernel().registry.read().is_none() {
        return;
    }
    let [old, mut new] = how.map(super::adapter::settings);
    for ((_, now), (_, before)) in new.iter_mut().zip(old) {
        now.retain(|v| !before.contains(v));
    }
    set_up(&mut registry(), &new);
}
fn set_up(r: &mut Registry, all: &[(String, Vec<(&'static str, super::adapter::Setting)>)]) {
    use super::adapter::Setting::*;
    let text = |s: &str| s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    for (key, values) in all {
        let key = format!(r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\{key}");
        let made = r.create_key(None, &utf16(&key), &CreateOptions { volatile: true, ..Default::default() });
        let Ok((k, _)) = made else {
            gap!("cannot make {key}");
            continue;
        };
        for (name, v) in values {
            let (kind, data) = match v {
                Number(n) => (4, n.to_le_bytes().to_vec()),
                Text(s) => (1, text(s)),
                List(s) => (7, text(&format!("{s}\0"))),
            };
            let _ = r.set_value(k, &utf16(name), kind, &data);
        }
    }
}

/// What the merged changes of an image's upper layers are called, next to the hive.
fn changes(hive: &Host) -> Host {
    hive.with(".merged")
}

/// Merges a differencing hive of a container image with the hive of the layer below, for when
/// that is mounted.
pub fn merge(hive: &str, delta: &str) -> std::result::Result<(), String> {
    let text = |e: &dyn std::fmt::Debug| format!("{e:?}");
    let read = |p: &str| Hive::new(std::fs::read(p).map_err(|e| text(&e))?).map_err(|e| text(&e));
    let mut r = Registry::new();
    let root = r.load_hive(&utf16(r"\REGISTRY\MACHINE\MERGED"), Some(read(hive)?), None).map_err(|e| text(&e))?;
    r.apply_delta(root, &read(delta)?).map_err(|e| text(&e))?;
    let all = r.save_overlay(root).map_err(|e| text(&e))?;
    changes(&Host::named(hive)).store(&all).map_err(|e| text(&e))
}

/// Mounts a hive with the changes that were kept of it. Those of another hive are of no use.
pub(super) fn mount_at(r: &mut Registry, key: &[u16], path: &Host) -> wk_registry::Result<KeyId> {
    let hive = || path.read().ok().filter(|b| !b.is_empty()).map(Hive::new).transpose();
    if let Ok(kept) = changes(path).read() {
        match r.load_hive(key, hive()?, Some(&kept)) {
            Err(Error::AlreadyExists) => return Err(Error::AlreadyExists),
            Err(e) => gap!("the changes next to {path:?} do not fit: {e:?}"),
            k => return k,
        }
    }
    r.load_hive(key, hive()?, None)
}

/// Gives the root of a new hive its descriptor.
pub(super) fn secure(r: &mut Registry, root: KeyId, new: impl FnOnce() -> Vec<u8>) {
    if r.security(root).is_ok_and(<[u8]>::is_empty) {
        let _ = r.set_security(root, &new());
    }
}

/// Writes the changes of the hive mounted at `root` next to its file, if there are new ones.
pub(super) fn keep(r: &Registry, root: KeyId, path: &Host) {
    if r.hive_change_count(root) == Ok(0) {
        return;
    }
    let all = r.save_overlay(root).map_err(|e| format!("{e:?}"));
    let kept = all.and_then(|b| changes(path).store(&b).map_err(|e| format!("{e:?}")));
    if let Err(e) = kept {
        gap!("cannot keep the changes of {path:?}: {e}");
    }
}

/// Writes the hive mounted at `root` to its file, if it has changed, for others that read that.
pub(super) fn write_back(r: &Registry, root: KeyId, path: &Host) {
    if r.hive_change_count(root) == Ok(0) {
        return;
    }
    let now = fs::nt_time(std::time::SystemTime::now());
    let all = r.save_hive(root, true, now).map_err(|e| format!("{e:?}"));
    match all.and_then(|b| path.store(&b).map_err(|e| e.to_string())) {
        // Changes that were kept are in it now.
        Ok(()) => drop(changes(path).remove()),
        Err(e) => gap!("cannot write {path:?}: {e}"),
    }
}

/// Keeps the changes of all hives that are in a file, for the next start of the system.
pub fn keep_all() {
    let mut r = registry();
    apphive::flush_all(&r);
    let Ok(k) = r.open_key(None, &utf16(HIVE_LIST), false) else { return };
    let all: Vec<(Vec<u16>, String)> = (0..)
        .map_while(|i| r.enum_value(k, i).ok().map(|v| (v.name.clone(), units_of(&v.data))))
        .filter(|(key, file)| !file.is_empty() && !apphive::within(&String::from_utf16_lossy(key)))
        .collect();
    for (key, file) in all {
        if let (Ok(root), Ok(path)) = (r.open_key(None, &key, false), fs::resolve(&file)) {
            keep(&r, root, &path);
        }
    }
}

fn mount() -> Registry {
    let mut r = Registry::new();
    for (key, file) in HIVES {
        let path = (!file.is_empty())
            .then(|| fs::resolve(&format!(r"\??\C:\Windows\System32\{file}")).ok())
            .flatten();
        if !file.is_empty() && !path.as_ref().is_some_and(|p| p.exists()) {
            gap!("no hive {file}; {key} starts empty");
        }
        let key = utf16(key);
        let made = match &path {
            Some(p) => mount_at(&mut r, &key, p).or_else(|e| {
                gap!("cannot read hive {file}: {e:?}");
                r.load_hive(&key, None, None)
            }),
            None => r.load_hive(&key, None, None),
        };
        if let Err(e) = made {
            gap!("cannot mount {}: {e:?}", String::from_utf16_lossy(&key));
        }
    }
    // Hives come with their own descriptors.
    for key in [r"\REGISTRY", r"\REGISTRY\MACHINE", r"\REGISTRY\USER"].into_iter().chain(HIVES.map(|h| h.0)) {
        if let Ok(k) = r.open_key(None, &utf16(key), false) {
            secure(&mut r, k, security::of_registry);
        }
    }
    let links = [
        (r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet", r"\REGISTRY\MACHINE\SYSTEM\ControlSet001"),
        (r"\REGISTRY\MACHINE\SECURITY\SAM", r"\REGISTRY\MACHINE\SAM\SAM"),
        (r"\REGISTRY\USER\S-1-5-18", r"\REGISTRY\USER\.DEFAULT"),
    ];
    for (from, to) in links {
        if r.open_key(None, &utf16(from), true).is_ok() {
            continue;
        }
        let o = CreateOptions { volatile: true, link: true, ..Default::default() };
        let made = r.create_key(None, &utf16(from), &o);
        if let Err(e) = made.and_then(|(k, _)| r.set_link_target(k, &utf16(to))) {
            gap!("cannot link {from}: {e:?}");
        }
    }
    if r.open_key(None, &utf16(COUNTERS), false).is_ok() {
        for (name, _) in STAND_INS {
            let _ = r.create_key(None, &utf16(&format!(r"{COUNTERS}\{name}")), &CreateOptions { volatile: true, ..Default::default() });
        }
    }
    hardware(&mut r);
    network(&mut r);
    settings(&mut r);
    if let Some(p) = PROGRAM.get() {
        terminal(&mut r, p);
    }
    r
}

/// Mounts the hive of the drivers that are not needed to start, when somebody asks for them.
pub fn mount_drivers() {
    const KEY: &str = r"\REGISTRY\MACHINE\DRIVERS";
    const FILE: &str = r"\??\C:\Windows\System32\config\DRIVERS";
    let mut r = registry();
    if r.open_key(None, &utf16(KEY), false).is_ok() {
        return;
    }
    let Some(path) = fs::resolve(FILE).ok().filter(|p| p.exists()) else { return };
    match mount_at(&mut r, &utf16(KEY), &path) {
        Ok(_) => list(&mut r, &utf16(KEY), Some(FILE)),
        Err(e) => gap!("cannot mount {KEY}: {e:?}"),
    }
}

/// The flags in the shared page for what administrators approve: that they have a second token
/// with fewer rights, that writes of old programs are redirected, that installers are found.
/// Each is on unless the policy says no.
pub fn approval() -> u32 {
    const INSTALLED: &str = r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Control\LsaInformation";
    const POLICY: &str = r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    let mut r = registry();
    let mut number = |key: &str, name: &str| {
        let k = r.open_key(None, &utf16(key), false).ok()?;
        let v = r.value(k, &utf16(name)).ok().filter(|v| v.ty == 4)?;
        Some(u32::from_le_bytes(v.data[..].try_into().ok()?))
    };
    if number(INSTALLED, "UACInstalled").unwrap_or(0) == 0 {
        return 0;
    }
    let all = [("EnableLUA", 2), ("EnableVirtualization", 4), ("EnableInstallerDetection", 8)];
    all.iter().filter(|(name, _)| number(POLICY, name) != Some(0)).map(|(_, flag)| flag).sum()
}

const HIVE_LIST: &str = r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Control\hivelist";

/// Notes for the guest which file the hive mounted at `key` is in, or that it is gone.
pub(super) fn list(r: &mut Registry, key: &[u16], file: Option<&str>) {
    let Ok(k) = r.open_key(None, &utf16(HIVE_LIST), false) else { return };
    let _ = match file {
        Some(f) => {
            let at = fs::on_drive(f).map(|p| format!(r"\Device\HarddiskVolume1{p}")).unwrap_or_default();
            r.set_value(k, key, 1, &at.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>())
        }
        None => r.delete_value(k, key),
    };
}

/// The keys the kernel fills in from what it finds at boot.
fn hardware(r: &mut Registry) {
    const SYSTEM: &str = r"\REGISTRY\MACHINE\HARDWARE\DESCRIPTION\System";
    let text = |s: &str| (1u32, s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>());
    let number = |v: u32| (4u32, v.to_le_bytes().to_vec());
    let mut set = |key: &str, values: &[(&str, (u32, Vec<u8>))]| {
        let made = r.create_key(None, &utf16(key), &CreateOptions { volatile: true, ..Default::default() });
        let Ok((k, _)) = made else { return gap!("cannot make {key}") };
        for (n, (kind, data)) in values {
            let _ = r.set_value(k, &utf16(n), *kind, data);
        }
    };
    set(r"\REGISTRY\MACHINE\HARDWARE\DESCRIPTION", &[]);
    set(r"\REGISTRY\MACHINE\HARDWARE\DEVICEMAP", &[]);
    set(r"\REGISTRY\MACHINE\HARDWARE\RESOURCEMAP", &[]);
    let several = |s: &str| (7u32, text(&format!("{s}\0")).1);
    let version = several(&format!("{} {}", firmware::MAKER, firmware::VERSION));
    set(SYSTEM, &[("Identifier", text(firmware::MAKER)), ("SystemBiosVersion", version)]);
    let of_firmware = [
        ("BiosMajorRelease", number(1)),
        ("BiosMinorRelease", number(0)),
        // There is no controller, and the case is of another kind than those that have a number.
        ("ECFirmwareMajorRelease", number(0xFF)),
        ("ECFirmwareMinorRelease", number(0xFF)),
        ("EnclosureType", number(1)),
        ("BaseBoardManufacturer", text(firmware::MAKER)),
        ("BaseBoardProduct", text(firmware::PRODUCT)),
        ("BaseBoardVersion", text(firmware::VERSION)),
        ("BIOSReleaseDate", text(firmware::DATE)),
        ("BIOSVendor", text(firmware::MAKER)),
        ("BIOSVersion", text(firmware::VERSION)),
        ("SystemFamily", text("")),
        ("SystemManufacturer", text(firmware::MAKER)),
        ("SystemProductName", text(firmware::PRODUCT)),
        ("SystemSKU", text("")),
        ("SystemVersion", text(firmware::VERSION)),
    ];
    set(&format!(r"{SYSTEM}\BIOS"), &of_firmware);
    set(&format!(r"{SYSTEM}\CentralProcessor"), &[]);
    for i in 0..super::sysinfo::processors() {
        let values = [
            ("Identifier", text(&crate::arch::processor_identifier())),
            ("ProcessorNameString", text(super::sysinfo::PROCESSOR)),
            ("VendorIdentifier", text(&crate::arch::processor_vendor())),
            ("~MHz", number(super::usage::megahertz())),
            ("FeatureSet", number(0)),
        ];
        let key = format!(r"{SYSTEM}\CentralProcessor\{i}");
        set(&key, &values);
        for (n, v) in crate::arch::identity() {
            set(&key, &[(&format!("CP {n:X}"), (11, v.to_le_bytes().to_vec()))]);
        }
    }
    set(HIVE_LIST, &[]);
    for (key, file) in HIVES {
        let path = (!file.is_empty()).then(|| format!(r"\??\C:\Windows\System32\{file}"));
        list(r, &utf16(key), Some(path.as_deref().unwrap_or_default()));
    }
    // A new installation has the drive it was made on here, and setup moves the paths in the
    // registry from that one to this.
    const VERSION: &str = r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    if let Ok(k) = r.open_key(None, &utf16(VERSION), false) {
        for (name, value) in [("SystemRoot", r"C:\Windows"), ("CurrentType", "Multiprocessor Free")] {
            let (kind, data) = text(value);
            let _ = r.set_value(k, &utf16(name), kind, &data);
        }
    }
}

pub(super) fn status(e: Error) -> Status {
    e.ntstatus()
}

/// The key of a handle, which must have the rights `need`.
pub fn key(h: u64, need: u32) -> Result<KeyId> {
    Ok(key_in(h, need)?.0)
}
/// A key and the transaction that it was opened in.
fn key_in(h: u64, need: u32) -> Result<(KeyId, Option<Arc<Transaction>>)> {
    match ob::get_for(h, need)? {
        Object::Key(k) | Object::AppKey(k, _) => Ok((KeyId(k), None)),
        Object::TransactedKey(k, t) => t.check().map(|()| (KeyId(k), Some(t))),
        _ => Err(OBJECT_TYPE_MISMATCH),
    }
}
/// `base`: what the key was opened relative to.
fn object(k: KeyId, t: Option<Arc<Transaction>>, base: u64) -> Result<Object> {
    Ok(match (t, apphive::used(base)) {
        (None, None) => Object::Key(k.0),
        (Some(t), None) => Object::TransactedKey(k.0, t),
        (None, Some(u)) => Object::AppKey(k.0, u),
        (Some(_), Some(_)) => {
            gap!("a transaction in the hive of a program");
            return Err(NOT_SUPPORTED);
        }
    })
}

/// The base key and the name of an OBJECT_ATTRIBUTES.
fn target(oa: u64) -> Result<(Option<KeyId>, Vec<u16>)> {
    target_of(&Attributes::read(oa))
}
pub(super) fn target_of(a: &Attributes) -> Result<(Option<KeyId>, Vec<u16>)> {
    note!("key {:x} {}", a.root, a.name);
    if a.root == 0 && apphive::within(&a.name) {
        return Err(ACCESS_DENIED);
    }
    Ok((if a.root == 0 { None } else { Some(key(a.root, rights::NONE)?) }, utf16(&a.name)))
}

const BACKUP_RESTORE: u32 = 4;
const OPEN_LINK: u32 = 8;

fn path_of(r: &Registry, k: KeyId) -> String {
    r.key_path(k).map(|p| String::from_utf16_lossy(&p)).unwrap_or_default()
}
/// The rights of a handle to a key that is there.
fn admit(r: &Registry, k: KeyId, want: u32, options: u32) -> Result<u32> {
    security::admit_key(r.security(k).map_err(status)?, want, options & BACKUP_RESTORE != 0, || path_of(r, k))
}

/// The names of performance counters, which the keys below are for.
const COUNTERS: &str = r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Perflib";
/// Keys there without values of their own, for English and for the language of the system. Who
/// opens one is to use a handle that is no object but known to all, and finds its number in place
/// of how many values there are: HKEY_PERFORMANCE_TEXT, HKEY_PERFORMANCE_NLSTEXT.
const STAND_INS: [(&str, u32); 2] = [("009", 0x8000_0050), ("CurrentLanguage", 0x8000_0060)];

/// `name`: of the key, or the path by which it was found.
fn stands_for(r: &Registry, k: KeyId, name: &[u16]) -> Option<u32> {
    // Few are called so, and only for these the whole path matters.
    let (last, number) = STAND_INS.iter().find(|s| ends_like(name, s.0))?;
    path_of(r, k).eq_ignore_ascii_case(&format!(r"{COUNTERS}\{last}")).then_some(*number)
}
fn ends_like(name: &[u16], end: &str) -> bool {
    let lower = |c: u8| u16::from(c.to_ascii_lowercase());
    name.len() >= end.len() && name.iter().rev().zip(end.bytes().rev()).all(|(a, b)| *a < 128 && lower(*a as u8) == lower(b))
}
/// How a key was opened.
fn opened(r: &Registry, k: KeyId, name: &[u16]) -> Status {
    if stands_for(r, k, name).is_some() { PREDEFINED_HANDLE } else { SUCCESS }
}

fn open(cx: &mut Cx, options: u32, t: Option<Arc<Transaction>>) -> Result<Status> {
    let a = Attributes::read(cx.a(2));
    let (base, name) = target_of(&a)?;
    let what = |r: &Registry, k| Ok((k, admit(r, k, cx.d(1), options)?, opened(r, k, &name)));
    let (k, access, how) = find(base, &name, options & OPEN_LINK != 0, what)?;
    cx.put(0, ob::create_as(object(k, t, a.root)?, None, access, a.handle())?.0);
    Ok(how)
}

/// `out`: which argument takes how it went.
fn create(cx: &mut Cx, out: usize, t: Option<Arc<Transaction>>) -> Result<Status> {
    let a = Attributes::read(cx.a(2));
    let (base, name) = target_of(&a)?;
    let (class, options) = (utf16(&ustr(cx.a(4))), cx.d(5));
    let (link, open_link) = (options & 2 != 0, options & OPEN_LINK != 0);
    let (k, d, access, how) = {
        let mut r = registry();
        let (at, there) = r.place(base, &name, link || open_link).map_err(status)?;
        let (access, new) = if there {
            (admit(&r, at, cx.d(1), options)?, None)
        } else {
            let parent = r.security(at).map_err(status)?;
            let (access, sd) = security::new_key(parent, a.descriptor(), cx.d(1), link, options & BACKUP_RESTORE != 0, || path_of(&r, at))?;
            (access, Some(sd))
        };
        let o = CreateOptions {
            volatile: options & 1 != 0,
            link,
            open_link,
            class: (!class.is_empty()).then_some(&class),
            security: new.as_deref(),
        };
        let made = r.create_key(base, &name, &o).map_err(status)?;
        if made.1 == Disposition::Created {
            let _ = r.set_last_write(made.0, fs::nt_time(std::time::SystemTime::now()));
            if let Some(t) = &t {
                t.did(Undo::Created(made.0));
            }
        }
        (made.0, made.1, access, opened(&r, made.0, &name))
    };
    cx.put(out, if d == Disposition::Created { 1u32 } else { 2 });
    cx.put(0, ob::create_as(object(k, t, a.root)?, None, access, a.handle())?.0);
    Ok(how)
}

/// Copies a variable-length result; one that does not fit is cut off after its fixed part.
fn fill(buf: u64, len: u32, ret: u64, fixed: usize, b: &Blob) -> Result<Status> {
    put(ret, b.0.len() as u32);
    if (len as usize) < fixed {
        return Err(BUFFER_TOO_SMALL);
    }
    let n = b.0.len().min(len as usize);
    unsafe { vm::store(buf, &b.0[..n]) };
    Ok(if n < b.0.len() { BUFFER_OVERFLOW } else { SUCCESS })
}

fn units(mut b: Blob, w: &[u16]) -> Blob {
    b.0.extend(w.iter().flat_map(|c| c.to_le_bytes()));
    b
}

fn value_info(v: &Value, class: u32) -> Result<(usize, Blob)> {
    let (n, data) = (v.name.len() as u32 * 2, &v.data);
    let len = data.len() as u32;
    let b = Blob::default();
    Ok(match class {
        0 => (12, units(b.d(0).d(v.ty).d(n), &v.name)),
        1 | 3 => {
            let align = if class == 3 { 8 } else { 4 };
            let at = (20 + n).next_multiple_of(align);
            let mut b = units(b.d(0).d(v.ty).d(at).d(len).d(n), &v.name);
            b.0.resize(at as usize, 0);
            b.0.extend(data.iter());
            (20, b)
        }
        2 | 4 => {
            let mut b = if class == 2 { b.d(0) } else { b }.d(v.ty).d(len);
            let fixed = b.0.len();
            b.0.extend(data.iter());
            (fixed, b)
        }
        _ => return Err(INVALID_PARAMETER),
    })
}

fn key_info(i: &KeyInfo, path: impl Fn() -> Result<Vec<u16>>, class: u32) -> Result<(usize, Blob)> {
    let (n, c) = (i.name.len() as u32 * 2, i.class.len() as u32 * 2);
    let b = Blob::default();
    Ok(match class {
        0 => (16, units(b.q(i.last_write).d(0).d(n), &i.name)),
        1 => {
            let at = if c == 0 { u32::MAX } else { (24 + n).next_multiple_of(4) };
            let mut b = units(b.q(i.last_write).d(0).d(at).d(c).d(n), &i.name);
            if c != 0 {
                b.0.resize(at as usize, 0);
                b = units(b, &i.class);
            }
            (24, b)
        }
        2 => {
            let b = b.q(i.last_write).d(0).d(if c == 0 { u32::MAX } else { 44 }).d(c);
            let b = b.d(i.subkeys).d(i.max_subkey_name_len).d(i.max_subkey_class_len);
            let b = b.d(i.values).d(i.max_value_name_len).d(i.max_value_data_len);
            (44, units(b, &i.class))
        }
        3 => {
            let p = path()?;
            (4, units(b.d(p.len() as u32 * 2), &p))
        }
        4 => {
            let b = b.q(i.last_write).d(0).d(i.subkeys).d(i.max_subkey_name_len);
            (40, b.d(i.values).d(i.max_value_name_len).d(i.max_value_data_len).d(n).d(0))
        }
        // Flags: volatile, symbolic link.
        5 => (12, b.d(0).d(u32::from(i.volatile) | u32::from(i.link) << 1).d(0)),
        _ => return key_constant(class),
    })
}

/// The classes that say the same of every key.
fn key_constant(class: u32) -> Result<(usize, Blob)> {
    let b = Blob::default();
    Ok(match class {
        // Trusted: only the system writes to these hives.
        8 => (4, b.d(1)),
        // Virtualisation, handle tags, layer.
        6..=9 => (4, b.d(0)),
        _ => return Err(INVALID_PARAMETER),
    })
}

/// A new hive is a file at once, which its owner may look for.
pub(super) fn begin(file: &Host) -> Result<()> {
    if file.exists() {
        return Ok(());
    }
    // Changes of one that was deleted are not its.
    let _ = changes(file).remove();
    let now = fs::nt_time(std::time::SystemTime::now());
    file.store(&wk_registry::empty_hive(now)).map_err(|_| OBJECT_PATH_NOT_FOUND)
}

/// NtSaveKeyEx(key, file, format): writes a key with all below it as a hive to an open file.
fn save(cx: &mut Cx, format: u32) -> Result<Status> {
    /// SeBackupPrivilege
    const BACKUP: u32 = 17;
    // Standard, latest, and no compression.
    if !matches!(format, 1 | 2 | 4) {
        return Err(INVALID_PARAMETER);
    }
    if !token::effective().has(BACKUP) {
        return Err(PRIVILEGE_NOT_HELD);
    }
    let Object::File(f) = ob::get(cx.a(1))? else { return Err(OBJECT_TYPE_MISMATCH) };
    let k = key(cx.a(0), rights::NONE)?;
    let now = fs::nt_time(std::time::SystemTime::now());
    let hive = look().save_hive(k, format != 1, now).map_err(status)?;
    note!("{} bytes to {}", hive.len(), f.path);
    let to = f.fd.to_write().and_then(|()| f.fd.another()).map(std::fs::File::from);
    let wrote = to.and_then(|to| to.set_len(0).and_then(|_| to.write_all_at(&hive, 0)));
    wrote.map_err(|e| from_errno(e.raw_os_error().unwrap_or(0)))?;
    let _ = changes(&f.host).remove();
    Ok(SUCCESS)
}

/// Mounts the hive in a file. A file that is not there yet stands for an empty hive.
fn load(cx: &mut Cx) -> Result<Status> {
    unload::demand()?;
    let (base, name) = target(cx.a(0))?;
    let path = Attributes::read(cx.a(1)).full()?.ok_or(OBJECT_NAME_INVALID)?;
    note!("hive {path}");
    let file = fs::resolve(&path)?;
    let mut r = registry();
    let name = full(&r, base, name)?;
    if let Ok(k) = r.open_key(None, &name, false) {
        if file_of(&mut r, k).as_ref() != Some(&file) {
            return Err(ACCESS_DENIED);
        }
        unload::stay(&r, k);
        return Ok(SUCCESS);
    }
    begin(&file)?;
    let root = mount_at(&mut r, &name, &file).map_err(status)?;
    secure(&mut r, root, security::of_hive);
    list(&mut r, &name, Some(&path));
    Ok(SUCCESS)
}
fn load_and_open(cx: &mut Cx) -> Result<Status> {
    if cx.d(2) & apphive::APP_HIVE != 0 {
        return apphive::load(cx);
    }
    load(cx)?;
    // The caller may want the root of the hive opened as well.
    if cx.a(6) != 0 {
        let (base, name) = target(cx.a(0))?;
        let (k, access) = find(base, &name, false, |r, k| Ok((k, admit(r, k, cx.d(5), 0)?)))?;
        cx.put(6, ob::create(Object::Key(k.0), None, access).0);
    }
    Ok(SUCCESS)
}
/// The file of the hive whose root is `k`.
fn file_of(r: &mut Registry, k: KeyId) -> Option<Host> {
    let path = r.key_path(k).ok()?;
    let l = r.open_key(None, &utf16(HIVE_LIST), false).ok()?;
    fs::resolve(&units_of(&r.value(l, &path).ok()?.data)).ok()
}
/// Unmounts the hive whose root is `k`. What is changed in it is kept.
pub(super) fn unmount(r: &mut Registry, k: KeyId) -> Result<()> {
    let path = r.key_path(k).map_err(status)?;
    if let Some(f) = file_of(r, k) {
        keep(r, k, &f);
    }
    r.unload_hive(k).map_err(status)?;
    list(r, &path, None);
    Ok(())
}
/// Whether it is the root of a hive that is there from the start.
pub(super) fn is_systems(r: &Registry, k: KeyId) -> bool {
    HIVES.iter().any(|h| h.0.eq_ignore_ascii_case(&path_of(r, k)))
}
fn full(r: &Registry, base: Option<KeyId>, name: Vec<u16>) -> Result<Vec<u16>> {
    let Some(b) = base else { return Ok(name) };
    let mut p = r.key_path(b).map_err(status)?;
    p.push(b'\\'.into());
    p.extend(name);
    Ok(p)
}

/// The full name of a key, by its number in an object.
pub fn path(k: u32) -> Result<String> {
    Ok(String::from_utf16_lossy(&look().key_path(KeyId(k)).map_err(status)?))
}

/// The data of a value that is configured in the registry.
pub fn bytes(key: &str, name: &str) -> Option<Vec<u8>> {
    let data = |r: &Registry, k| Ok(r.value(k, &utf16(name)).map_err(status)?.data.to_vec());
    find(None, &utf16(key), false, data).ok()
}

/// The same for a number.
pub fn number(key: &str, name: &str) -> Option<u32> {
    Some(u32::from_le_bytes(bytes(key, name)?.get(..4)?.try_into().ok()?))
}

/// The same for text.
pub fn text(key: &str, name: &str) -> Option<String> {
    bytes(key, name).map(|b| units_of(&b))
}

/// The names of the keys below a key.
pub fn names(key: &str) -> Vec<String> {
    let all = |r: &Registry, k| Ok((0..).map_while(|i| r.enum_subkey(k, i).ok()).map(|s| String::from_utf16_lossy(&s.name)).collect());
    find(None, &utf16(key), false, all).unwrap_or_default()
}

/// Removes a value, if it is there.
pub fn forget(key: &str, name: &str) {
    let mut r = registry();
    if let Ok(k) = r.open_key(None, &utf16(key), false) {
        _ = r.delete_value(k, &utf16(name));
    }
}

/// The last part of a key's name as the registry spells it.
pub fn spelling(key: &str) -> Option<String> {
    let mut r = registry();
    let k = r.open_key(None, &utf16(key), false).ok()?;
    Some(String::from_utf16_lossy(r.key_path(k).ok()?.rsplit(|c| *c == u16::from(b'\\')).next()?))
}

/// What a value of text says, up to its end.
pub(super) fn units_of(data: &[u8]) -> String {
    let w: Vec<u16> = data.as_chunks().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|c| *c != 0).collect();
    String::from_utf16_lossy(&w)
}

pub const TABLE: &[(&str, Handler)] = &[
    ("NtOpenKey", |cx| open(cx, 0, None)),
    ("NtOpenKeyEx", |cx| open(cx, cx.d(3), None)),
    ("NtOpenKeyTransacted", |cx| open(cx, 0, Some(keywatch::transaction(cx.a(3))?))),
    ("NtOpenKeyTransactedEx", |cx| open(cx, cx.d(3), Some(keywatch::transaction(cx.a(4))?))),
    ("NtCreateKey", |cx| create(cx, 6, None)),
    ("NtCreateKeyTransacted", |cx| create(cx, 7, Some(keywatch::transaction(cx.a(6))?))),
    ("NtQueryMultipleValueKey", |cx| {
        let (k, entries, buf, len) = (key(cx.a(0), right::QUERY_VALUE)?, cx.a(1), cx.a(3), cx.a(4));
        let room = unsafe { crate::vm::read::<u32>(len) };
        let r = look();
        let mut at = 0u32;
        for i in 0..cx.d(2) {
            let e = entries + 0x18 * u64::from(i);
            let name = ustr(unsafe { crate::vm::read(e) });
            note!("value {name}");
            let v = r.value(k, &utf16(&name)).map_err(status)?;
            let n = v.data.len() as u32;
            if at + n <= room {
                unsafe { vm::store(buf + u64::from(at), &v.data[..n as usize]) };
            }
            put(e + 8, [n, at, v.ty]);
            at = (at + n).next_multiple_of(4);
        }
        put(len, at.min(room));
        put(cx.a(5), at);
        Ok(if at > room { BUFFER_OVERFLOW } else { SUCCESS })
    }),
    ("NtQueryValueKey", |cx| {
        let (k, name) = (key(cx.a(0), right::QUERY_VALUE)?, ustr(cx.a(1)));
        note!("value {name}");
        let name = utf16(&name);
        // The guest's memory is written to once the registry is free.
        let (fixed, b) = value_info(&look().value(k, &name).map_err(status)?, cx.d(2))?;
        fill(cx.a(3), cx.d(4), cx.a(5), fixed, &b)
    }),
    ("NtEnumerateValueKey", |cx| {
        let k = key(cx.a(0), right::QUERY_VALUE)?;
        let (fixed, b) = value_info(&look().enum_value(k, cx.d(1)).map_err(status)?, cx.d(2))?;
        fill(cx.a(3), cx.d(4), cx.a(5), fixed, &b)
    }),
    ("NtEnumerateKey", |cx| {
        let (k, class) = (key(cx.a(0), right::ENUMERATE)?, cx.d(2));
        let i = match class {
            0 | 1 => look().enum_subkey(k, cx.d(1)).map(KeyInfo::from),
            _ => look().enum_subkey_info(k, cx.d(1)),
        };
        let (fixed, b) = key_info(&i.map_err(status)?, || Err(INVALID_PARAMETER), class)?;
        fill(cx.a(3), cx.d(4), cx.a(5), fixed, &b)
    }),
    ("NtQueryKey", |cx| {
        // The name, and how the handle came to be, need no right.
        let need = if matches!(cx.d(1), 3 | 7) { rights::NONE } else { right::QUERY_VALUE };
        let (k, class) = (key(cx.a(0), need)?, cx.d(1));
        let (fixed, b) = {
            let r = look();
            match class {
                // Of a hundred queries ninety are for the tags of a handle.
                6.. => r.check(k).map_err(status).and_then(|_| key_constant(class))?,
                2 | 4 => {
                    let mut i = r.key_info(k).map_err(status)?;
                    i.values = stands_for(&r, k, &i.name).unwrap_or(i.values);
                    key_info(&i, || Err(INVALID_PARAMETER), class)?
                }
                _ => key_info(&r.key_summary(k).map_err(status)?, || r.key_path(k).map_err(status), class)?,
            }
        };
        fill(cx.a(2), cx.d(3), cx.a(4), fixed, &b)
    }),
    ("NtSetValueKey", |cx| {
        let ((k, t), name, len) = (key_in(cx.a(0), right::SET_VALUE)?, ustr(cx.a(1)), cx.d(5) as usize);
        note!("value {name}, {len} bytes");
        let data = match len {
            0 => vec![],
            _ => unsafe { vm::bytes(cx.a(4), len) },
        };
        let mut r = registry();
        if let Some(t) = t {
            t.did(Undo::value(&r, k, &utf16(&name)));
        }
        r.set_value(k, &utf16(&name), cx.d(3), &data).map_err(status)?;
        let _ = r.set_last_write(k, fs::nt_time(std::time::SystemTime::now()));
        Ok(SUCCESS)
    }),
    ("NtDeleteValueKey", |cx| {
        let ((k, t), name) = (key_in(cx.a(0), right::SET_VALUE)?, utf16(&ustr(cx.a(1))));
        let mut r = registry();
        let old = Undo::value(&r, k, &name);
        r.delete_value(k, &name).map_err(status)?;
        if let Some(t) = t {
            t.did(old);
        }
        Ok(SUCCESS)
    }),
    ("NtDeleteKey", |cx| {
        let (k, t) = key_in(cx.a(0), rights::DELETE)?;
        let mut r = registry();
        let old = if t.is_some() { Some(Undo::deletion(&r, k).map_err(status)?) } else { None };
        r.delete_key(k).map_err(status)?;
        if let (Some(t), Some(u)) = (t, old) {
            t.did(u);
        }
        Ok(SUCCESS)
    }),
    ("NtRenameKey", |cx| {
        registry().rename_key(key(cx.a(0), rights::READ_CONTROL | right::SET_VALUE | right::CREATE_SUB_KEY)?, &utf16(&ustr(cx.a(1)))).map_err(status)?;
        Ok(SUCCESS)
    }),
    // The hives are mounted from the start.
    ("NtInitializeRegistry", |_| Ok(SUCCESS)),
    ("NtLoadKey", load),
    ("NtLoadKey2", load),
    ("NtLoadKeyEx", load_and_open),
    // NtLoadKey3(key, file, flags, parameters, count, access, root, _): the trust class key, the
    // event and the token for the file are in the parameters.
    ("NtLoadKey3", load_and_open),
    ("NtSaveKey", |cx| save(cx, 1)),
    ("NtSaveKeyEx", |cx| save(cx, cx.d(2))),
    ("NtUnloadKey", |cx| unload::unload(cx, How::Unused)),
    ("NtUnloadKey2", |cx| {
        // REG_FORCE_UNLOAD
        let how = if cx.d(1) == 1 { How::Forced } else { How::Unused };
        if cx.d(1) > 1 { Err(INVALID_PARAMETER) } else { unload::unload(cx, how) }
    }),
    ("NtUnloadKeyEx", |cx| unload::unload(cx, How::Later)),
    ("NtFlushKey", |cx| {
        key(cx.a(0), rights::NONE)?;
        apphive::flush(cx.a(0));
        Ok(SUCCESS)
    }),
    ("NtSetInformationKey", |cx| {
        // The time it was last written to; marks on the handle are free.
        let need = if cx.d(1) == 0 { rights::key::SET_VALUE } else { rights::NONE };
        ob::get_for(cx.a(0), need).map(|_| SUCCESS)
    }),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn some_keys_stand_for_handles() {
        let mut r = Registry::new();
        r.load_hive(&utf16(r"\REGISTRY\MACHINE\SOFTWARE"), None, None).unwrap();
        let mut of = |path: &str| {
            let mut at = String::from(r"\REGISTRY\MACHINE\SOFTWARE");
            for part in path.split('\\') {
                at = format!(r"{at}\{part}");
                r.create_key(None, &utf16(&at), &CreateOptions::default()).unwrap();
            }
            let k = r.open_key(None, &utf16(&at), false).unwrap();
            stands_for(&r, k, &utf16(path))
        };
        const PLACE: &str = r"Microsoft\Windows NT\CurrentVersion\Perflib";
        assert_eq!(of(&format!(r"{PLACE}\009")), Some(0x8000_0050));
        assert_eq!(of(&format!(r"{PLACE}\currentlanguage")), Some(0x8000_0060));
        assert_eq!((of(&format!(r"{PLACE}\1009")), of(PLACE), of(r"Microsoft\009")), (None, None, None));
    }

    #[test]
    fn a_new_hive_is_empty() {
        let mut r = Registry::new();
        let hive = Hive::new(wk_registry::empty_hive(7)).unwrap();
        let root = r.load_hive(&utf16(r"\REGISTRY\MACHINE\NEW"), Some(hive), None).unwrap();
        let i = r.key_info(root).unwrap();
        assert_eq!((i.subkeys, i.values, i.last_write), (0, 0, 7));
    }

    #[test]
    fn changes_are_there_when_the_hive_is_mounted_again() {
        let dir = std::env::temp_dir().join(format!("wkernel-hive-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (file, at) = (Host::named(dir.join("HIVE")), utf16(r"\REGISTRY\MACHINE\KEPT"));
        let mut r = Registry::new();
        let root = mount_at(&mut r, &at, &file).unwrap();
        r.set_value(root, &utf16("n"), 4, &[7, 0, 0, 0]).unwrap();
        keep(&r, root, &file);
        let mut r = Registry::new();
        let root = mount_at(&mut r, &at, &file).unwrap();
        assert_eq!(r.value(root, &utf16("n")).unwrap().data[..], [7, 0, 0, 0]);
        // What does not fit is left out.
        changes(&file).store(b"?").unwrap();
        let mut r = Registry::new();
        let root = mount_at(&mut r, &at, &file).unwrap();
        assert!(r.value(root, &utf16("n")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

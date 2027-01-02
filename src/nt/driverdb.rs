//! What the plug and play manager tells about the driver store: what is in its two databases,
//! of which one is in the SYSTEM hive and the other one has a hive of its own. An object is
//! named alone, or after the database it is in: `@SYSTEM:disk.inf`.
use super::{
    devquery::{DATE, GUID, NUMBER, TEXT, TRUTH},
    pnp::{CONTROL, ENUM},
    registry::{self, registry},
    swdevice, zone,
};
use crate::{km::pnp::braces, status::*};
use wk_registry::{KeyId, Registry, utf16};

const DATABASES: [&str; 2] = ["SYSTEM", "DRIVERS"];
/// The first kind of object, a database; then what is in one.
pub const DATABASE: u32 = 0x1_0001;
const PARTS: [&str; 4] = ["DriverPackages", "DriverInfFiles", "DriverFiles", "DeviceIds"];

const SHORT: u32 = 0x5;
const LONG: u32 = 0x9;
const TEXTS: u32 = 0x2012;

/// A property: its number, which value it is, and its type there.
type Row = (u32, &'static str, u32);
/// The groups of their keys differ only in the first byte, which is that of the kind.
const GROUP: [u8; 16] = [0, 0xEB, 0x63, 0x81, 0x2C, 0x14, 0x7A, 0x4F, 0x94, 0xE1, 0xA2, 0x74, 0xCC, 0x47, 0xDB, 0xBA];
const OF_DATABASE: &[Row] = &[
    (2, "Version", NUMBER),
    (3, "Architecture", SHORT),
    (4, "OemInfMap", 0x1003),
    (8, "Updated", TRUTH),
    (9, "UnloadTimeout", NUMBER),
    (10, "ConfigMode", NUMBER),
    (12, "SystemPath", TEXT),
    (13, "FilePath", TEXT),
    (14, "KeyPath", TEXT),
    (16, "ConfigOptions", NUMBER),
    (17, "SchemaVersion", NUMBER),
    (18, "UpdateDate", DATE),
    (19, "SetupOptions", NUMBER),
    (20, "SetupStatus", 0x18),
    (21, "SystemRoot", TEXT),
    (22, "SoftwareKeyPath", TEXT),
];
const OF_PACKAGE: &[Row] = &[
    (2, "", TEXT),
    (3, "InfName", TEXT),
    (4, "OemPath", TEXT),
    (7, "SignerName", TEXT),
    (8, "SignerScore", NUMBER),
    (9, "F6", TRUTH),
    (12, "Provider", TEXT),
    (16, "BootCritical", TRUTH),
    (17, "ConfigurableFlags", NUMBER),
    (19, "Configurable", TRUTH),
    (20, "ExtensionId", GUID),
    (21, "StatusFlags", NUMBER),
    (22, "LockLevel", NUMBER),
    (23, "Product", TEXT),
    (24, "TargetComputerIds", TEXTS),
    (25, "SystemCritical", TRUTH),
    (26, "ImportDate", DATE),
    (27, "ClassVersion", NUMBER),
    (28, "NeedsReconfig", TRUTH),
    (34, "ExtensionContractIds", 0x100D),
    (35, "FileSize", LONG),
    (36, "DiskSize", LONG),
    (37, "Catalog", TEXT),
    (39, "PrimitiveFlags", NUMBER),
    (41, "Invalidated", TRUTH),
    (43, "OsVersionFloor", NUMBER),
    (44, "OsVersionCeiling", NUMBER),
    (45, "IsolationFlags", NUMBER),
    (47, "Isolated", TRUTH),
    (48, "ManifestHash", LONG),
];
const OF_INF: &[Row] = &[(2, "", TEXTS), (3, "Active", TEXT), (4, "Configurations", TEXTS), (5, "Locked", TRUTH)];
const OF_FILE: &[Row] = &[(2, "", TEXT), (3, "SubDir", TEXT)];
const OF_ID: &[Row] = &[(3, "", TEXTS)];
/// These of a package share one value: number, offset, size and type.
const PACKED: [(u32, usize, usize, u32); 7] = [
    (5, 0, 1, TRUTH),
    (6, 1, 1, TRUTH),
    (10, 2, 2, SHORT),
    (11, 4, 4, NUMBER),
    (13, 8, 16, GUID),
    (14, 0x18, 8, DATE),
    (15, 0x20, 8, LONG),
];

pub fn is_kind(kind: u32) -> bool {
    (DATABASE..=DATABASE + PARTS.len() as u32).contains(&kind)
}

/// The databases that `name` may mean, and the name in them.
fn split(name: &str) -> (Option<&str>, &str) {
    name.strip_prefix('@').and_then(|n| n.split_once(':')).map_or((None, name), |(d, n)| (Some(d), n))
}

/// The key with everything of a kind in a database.
fn part(r: &mut Registry, database: &str, kind: u32) -> Option<KeyId> {
    let path = match kind.checked_sub(DATABASE + 1) {
        None => format!(r"\REGISTRY\MACHINE\{database}\DriverDatabase"),
        Some(i) => format!(r"\REGISTRY\MACHINE\{database}\DriverDatabase\{}", PARTS[i as usize]),
    };
    r.open_key(None, &utf16(&path), false).ok()
}

/// The names of all objects of a kind.
pub fn all(kind: u32) -> Vec<String> {
    registry::mount_drivers();
    let mut r = registry();
    let mut names = vec![];
    for d in DATABASES {
        let Some(k) = part(&mut r, d, kind) else { continue };
        if kind == DATABASE {
            names.push(d.to_string());
            continue;
        }
        let inside = (0..).map_while(|i| r.enum_subkey(k, i).ok()).map(|s| String::from_utf16_lossy(&s.name));
        // The same INF file or device may be known to both.
        let new: Vec<String> = inside.filter(|n| !names.iter().any(|m: &String| m.eq_ignore_ascii_case(n))).collect();
        names.extend(new);
    }
    names
}

fn find(r: &mut Registry, kind: u32, name: &str) -> Result<KeyId> {
    let (only, name) = split(name);
    for d in DATABASES.into_iter().filter(|d| only.is_none_or(|o| o.eq_ignore_ascii_case(d))) {
        if kind == DATABASE && !name.eq_ignore_ascii_case(d) {
            continue;
        }
        let Some(k) = part(r, d, kind) else { continue };
        if kind == DATABASE {
            return Ok(k);
        }
        if let Ok(k) = r.open_key(Some(k), &utf16(name), false) {
            return Ok(k);
        }
    }
    Err(OBJECT_NAME_NOT_FOUND)
}

/// The key of an object.
pub fn key(kind: u32, name: &str) -> Result<u32> {
    registry::mount_drivers();
    find(&mut registry(), kind, name).map(|k| k.0)
}

/// A property of an object: its type and data.
pub fn property(kind: u32, name: &str, group: &[u8; 16], number: u32) -> Result<(u32, Vec<u8>)> {
    registry::mount_drivers();
    let mut r = registry();
    let k = find(&mut r, kind, name)?;
    look(&r, k, kind, group, number)
}

fn look(r: &Registry, k: KeyId, kind: u32, group: &[u8; 16], number: u32) -> Result<(u32, Vec<u8>)> {
    let i = kind - DATABASE;
    if group[1..] != GROUP[1..] || u32::from(group[0]) != i {
        return Err(NOT_FOUND);
    }
    let value = |name: &str| r.value(k, &utf16(name)).map(|v| v.data.to_vec()).map_err(|_| NOT_FOUND);
    if i == 1
        && let Some((_, at, n, kind)) = PACKED.into_iter().find(|p| p.0 == number)
    {
        return Ok((kind, value("Version")?.get(at..at + n).ok_or(NOT_FOUND)?.to_vec()));
    }
    let rows = [OF_DATABASE, OF_PACKAGE, OF_INF, OF_FILE, OF_ID][i as usize];
    let (_, name, kind) = rows.iter().find(|p| p.0 == number).ok_or(NOT_FOUND)?;
    let data = value(name)?;
    // The registry has a number where the property is smaller.
    let data = match *kind {
        TRUTH => vec![if data.iter().any(|b| *b != 0) { 0xFF } else { 0 }],
        SHORT => data.get(..2).ok_or(NOT_FOUND)?.to_vec(),
        _ => data,
    };
    Ok((*kind, data))
}

/// What a package says of a device that it has the driver for.
struct Driver {
    /// Whether it has a service, which does the work.
    service: bool,
    /// The GUID of the class.
    class: String,
    inf: String,
    section: String,
    /// Each as the package refers to it, and the text.
    device: [String; 2],
    maker: [String; 2],
    provider: String,
    /// Of day and version, as in the package.
    date: [u8; 8],
    version: [u8; 8],
}

/// The driver for devices with an ID, as in `ROOT\BasicDisplay`.
fn driver_for(r: &mut Registry, id: &str) -> Option<Driver> {
    let devices = find(r, DATABASE + 4, id).ok()?;
    let files: Vec<_> = (0..).map_while(|i| Some(String::from_utf16_lossy(&r.enum_value(devices, i).ok()?.name))).collect();
    files.into_iter().find_map(|inf| driver_in(r, &inf, id))
}
fn driver_in(r: &mut Registry, inf: &str, id: &str) -> Option<Driver> {
    let text = |r: &Registry, k, name: &str| r.value(k, &utf16(name)).ok().map(|v| registry::units_of(&v.data));
    let k = find(r, DATABASE + 2, inf).ok()?;
    let package = text(r, k, "Active")?;
    let package = find(r, DATABASE + 1, &package).ok()?;
    let mut open = |name: &str| r.open_key(Some(package), &utf16(name), false).ok();
    let (about, strings) = (open(&format!(r"Descriptors\{id}"))?, open("Strings"));
    let called = |name: &str| {
        let said = text(r, about, name)?;
        let found = said.strip_prefix('%').and_then(|s| s.strip_suffix('%')).and_then(|s| text(r, strings?, s));
        Some([said.clone(), found.unwrap_or(said)])
    };
    let (device, maker, section) = (called("Description")?, called("Manufacturer")?, text(r, about, "Configuration")?);
    let configuration = r.open_key(Some(package), &utf16(&format!(r"Configurations\{section}")), false).ok()?;
    let v = r.value(package, &utf16("Version")).ok()?.data.to_vec();
    Some(Driver {
        service: text(r, configuration, "Service").is_some_and(|s| !s.is_empty()),
        class: braces(v.get(8..0x18)?.try_into().ok()?),
        device,
        maker,
        section,
        provider: text(r, package, "Provider")?,
        date: v.get(0x18..0x20)?.try_into().ok()?,
        version: v.get(0x20..0x28)?.try_into().ok()?,
        inf: inf.into(),
    })
}

impl Driver {
    /// A text as setup refers to it: where it is, and what it is if it is not found there.
    fn refer(&self, [key, text]: &[String; 2]) -> String {
        if key == text { text.clone() } else { format!("@{},{key};{text}", self.inf) }
    }
    /// The values of the driver's key.
    fn values(&self, id: &str) -> Vec<(&'static str, u32, Vec<u8>)> {
        let (year, month, day) = zone::day(u64::from_le_bytes(self.date));
        let v: [u16; 4] = std::array::from_fn(|i| u16::from_le_bytes([self.version[2 * i], self.version[2 * i + 1]]));
        let texts = [
            ("DriverDesc", self.device[1].clone()),
            ("ProviderName", self.provider.clone()),
            ("InfPath", self.inf.clone()),
            ("InfSection", self.section.clone()),
            ("MatchingDeviceId", id.into()),
            ("DriverDate", format!("{month}-{day}-{year}")),
            ("DriverVersion", format!("{}.{}.{}.{}", v[3], v[2], v[1], v[0])),
        ];
        let texts = texts.map(|(name, s)| (name, 1, swdevice::text(&s)));
        texts.into_iter().chain([("DriverDateData", 3, self.date.to_vec())]).collect()
    }
}

/// The class that setup gives a device, by its GUID, the service that drives it, and the key of its
/// driver among those of classes.
pub struct Place<'a> {
    pub class: &'a str,
    pub service: &'a str,
    pub key: &'a str,
}

/// Writes down what setup would when it gives a device its driver, which is that for the first of
/// `ids` that any is for. Without a place the package says the class, and only one that needs no
/// service fits: nobody would start it.
pub fn set_up(ids: &[String], instance: &str, place: Option<Place>) -> Result<()> {
    if registry::text(&format!(r"{ENUM}\{instance}"), "Driver").is_some() {
        return Ok(());
    }
    let first = || ids.iter().find_map(|id| Some((id, driver_for(&mut registry(), id)?)));
    // Most of what the kernel has is in the database that is there from the start.
    let found = first().or_else(|| {
        registry::mount_drivers();
        first()
    });
    let (id, d) = found.ok_or(NOT_FOUND)?;
    let text = |name, s: &str| (name, 1, swdevice::text(s));
    let mut values = vec![
        text("DeviceDesc", &d.refer(&d.device)),
        text("Mfg", &d.refer(&d.maker)),
        ("ConfigFlags", swdevice::NUMBER, vec![0; 4]),
    ];
    let (class, key) = match place {
        Some(p) => {
            values.extend([text("Service", p.service), ("HardwareID", swdevice::TEXTS, swdevice::list(ids))]);
            (p.class.to_string(), p.key.to_string())
        }
        None if d.service => return Err(NOT_SUPPORTED),
        None => {
            let all = format!(r"{CONTROL}\Class\{}", d.class);
            let free = (0..10_000).find(|n| registry::spelling(&format!(r"{all}\{n:04}")).is_none());
            let key = format!(r"{}\{:04}", d.class, free.ok_or(NOT_FOUND)?);
            (d.class.clone(), key)
        }
    };
    values.extend(registry::text(&format!(r"{CONTROL}\Class\{class}"), "Class").map(|name| text("Class", &name)));
    values.extend([text("ClassGUID", &class), text("Driver", &key)]);
    swdevice::write(ENUM, instance, values)?;
    swdevice::write(&format!(r"{CONTROL}\Class"), &key, d.values(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wk_registry::CreateOptions;

    #[test]
    fn a_driver_has_a_day_and_a_version() {
        let d = Driver {
            service: false,
            class: String::new(),
            inf: "a.inf".into(),
            section: "S".into(),
            device: ["%x%".into(), "A device".into()],
            maker: ["Me".into(), "Me".into()],
            provider: "P".into(),
            date: 0x01C6_94C5_A38C_8000u64.to_le_bytes(),
            version: 0x000A_0000_65F4_047Eu64.to_le_bytes(),
        };
        let all = d.values(r"ROOT\A");
        let of = |name: &str| registry::units_of(&all.iter().find(|v| v.0 == name).unwrap().2);
        assert_eq!((of("DriverDate"), of("DriverVersion")), ("6-21-2006".into(), "10.0.26100.1150".into()));
        assert_eq!((d.refer(&d.device), d.refer(&d.maker)), ("@a.inf,%x%;A device".into(), "Me".into()));
    }

    #[test]
    fn a_name_may_say_which_database() {
        assert_eq!(split("@SYSTEM:disk.inf"), (Some("SYSTEM"), "disk.inf"));
        assert_eq!(split(r"PCI\VEN_8086"), (None, r"PCI\VEN_8086"));
    }

    #[test]
    fn properties_of_a_package() {
        let mut r = Registry::new();
        r.load_hive(&utf16(r"\REGISTRY\MACHINE\SYSTEM"), None, None).unwrap();
        let path = utf16(r"\REGISTRY\MACHINE\SYSTEM\DriverDatabase\DriverPackages\1394.inf_amd64_ff");
        for (i, _) in path.iter().enumerate().filter(|(i, c)| **c == u16::from(b'\\') && *i > 25) {
            r.create_key(None, &path[..i], &CreateOptions::default()).unwrap();
        }
        let k = r.create_key(None, &path, &CreateOptions::default()).unwrap().0;
        let mut version = vec![0xFF, 0xFF, 9, 0, 0, 0, 0, 0];
        version.extend(1..=32);
        r.set_value(k, &utf16("Version"), 3, &version).unwrap();
        r.set_value(k, &utf16("F6"), 4, &[1, 0, 0, 0]).unwrap();
        let found = find(&mut r, DATABASE + 1, "@SYSTEM:1394.INF_amd64_ff").unwrap();
        assert!(find(&mut r, DATABASE + 1, "@DRIVERS:1394.inf_amd64_ff").is_err());
        let mut group = GROUP;
        group[0] = 1;
        let get = |n| look(&r, found, DATABASE + 1, &group, n);
        assert_eq!(get(10), Ok((SHORT, vec![9, 0])));
        assert_eq!(get(13), Ok((GUID, (1..=16).collect())));
        assert_eq!(get(15), Ok((LONG, (25..=32).collect())));
        assert_eq!(get(9), Ok((TRUTH, vec![0xFF])));
        assert_eq!(get(12), Err(NOT_FOUND));
        // That group belongs to another kind.
        assert!(look(&r, found, DATABASE, &group, 2).is_err());
    }
}

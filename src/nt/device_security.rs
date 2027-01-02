//! Who may open a device. The descriptor of each is what Windows 11 shows of it.
use super::{
    access::{MAXIMUM_ALLOWED, granted},
    disk,
    rights::file as right,
    sddl,
    security::{self, Descriptor, mapping, spelled},
    token::{Token, effective},
};
use crate::status::*;

/// For everybody, but what runs restricted may only read.
const COMMON: &str = "O:BAG:SYD:(A;;0x1201bf;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;RC)S:AI(ML;;NW;;;LW)";
/// The same for apps.
const RANDOM: &str = "O:BAG:SYD:(A;;0x1201bf;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;RC)(A;;0x1201bf;;;AC)(A;;0x1201bf;;;S-1-15-2-2)S:(ML;;NW;;;LW)";
/// For everybody to look at.
const SYSTEM: &str = "O:BAG:SYD:(A;;FX;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FX;;;RC)";
const DISK: &str = "O:BAG:SYD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FX;;;WD)(A;;FX;;;RC)(A;;0x12019f;;;UD)";
const NETWORK: &str = "O:BAG:SYD:(A;;FX;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FX;;;RC)(A;;FX;;;AC)(A;;FX;;;S-1-15-3-1)(A;;FX;;;S-1-15-3-2)(A;;FX;;;S-1-15-3-3)(A;;FX;;;S-1-15-3-4214768333-1334025770-122408079-3919188833)";
const COUNTERS: &str = "O:BAG:SYD:P(A;;FA;;;SY)(A;;0x1201bf;;;BA)(A;;FR;;;WD)(A;;0x12019f;;;S-1-15-3-1024-1221526253-3924910130-1751405008-69508222-1499930412-38408379-3528704847-309525946)S:AI(ML;;NW;;;LW)";
/// Of the root of the named pipes: who may make one in it.
const PIPES: &str = "O:SYG:SYD:(A;;DC;;;WD)(A;;DC;;;RC)(A;;DC;;;AN)S:(ML;;NW;;;LW)";

fn parsed(text: &str) -> Descriptor {
    sddl::parse(text).expect("it is written here")
}

/// The device that a path names, and what follows in the path.
fn split(path: &str) -> (String, &str) {
    if disk::is_disk(path) {
        return ("physicaldrive0".into(), "");
    }
    const ROOTS: [&str; 4] = [r"\device\", r"\??\", r"\dosdevices\", r"\global??\"];
    let low = path.to_ascii_lowercase();
    let start = ROOTS.iter().find(|r| low.starts_with(**r)).map_or(0, |r| r.len());
    let end = low[start..].find('\\').map_or(low.len(), |i| start + i);
    (low[start..end].into(), &path[end..])
}

/// The descriptor of a device.
fn device(name: &str) -> Descriptor {
    parsed(match name {
        "cng" | "ksecdd" => RANDOM,
        "nsi" => NETWORK,
        "pcwdrv" => COUNTERS,
        "physicaldrive0" => DISK,
        "c:" | "harddiskvolume1" | "mountpointmanager" | "lanmanredirector" | "mup" => SYSTEM,
        "wfp" | "wfpale" => "O:BAG:SYD:(A;;FA;;;S-1-5-80-1383147646-27650227-2710666058-1662982300-1023958487)",
        _ => COMMON,
    })
}

/// What the device of an open handle shows for its descriptor. Those who keep none of their own for
/// what is in them restrict nobody.
pub fn of(path: &str) -> Descriptor {
    match split(path) {
        (d, r"\") if d == "namedpipe" => parsed(PIPES),
        (d, rest) if !rest.is_empty() && d == "deviceapi" => parsed("O:WDG:WDD:NO_ACCESS_CONTROL"),
        (d, _) => device(&d),
    }
}

/// Whether the descriptor of a device also counts for the names in it.
fn is_strict(device: &str) -> bool {
    matches!(device, "null" | "nul" | "cng" | "ksecdd" | "nsi" | "pcwdrv" | "wmidatadevice" | "mountpointmanager")
}

fn judge(path: &str, want: u32, token: &Token) -> Result<u32> {
    let (name, rest) = split(path);
    let all = spelled("File", want);
    let ask = |want| granted(&device(&name), token, want, &mapping("File"));
    match () {
        _ if want == 0 => Err(ACCESS_DENIED),
        _ if rest.is_empty() || is_strict(&name) => security::may_act(token).and_then(|()| ask(want)),
        // Whoever is behind the name decides, once the caller has got there.
        _ if security::passes(token) => Ok(all),
        _ => ask(right::EXECUTE).map(|_| all),
    }
    .map_err(|e| if e == BAD_IMPERSONATION_LEVEL { ACCESS_DENIED } else { e })
}

/// The rights of a handle to the device `path`, or to something in it, that the caller opens as
/// `want`.
pub fn admit(path: &str, want: u32) -> Result<u32> {
    if crate::km::is_caller() {
        return Ok(spelled("File", want));
    }
    security::settle_rights(security::DEVICES, judge(path, want, &effective()), || format!("device {path} for {want:#x}"), want)
}

/// Whether the caller may make a pipe of this name.
pub fn admit_new_pipe(name: &str) -> Result<()> {
    let token = effective();
    // Those of an app are in a directory of its own.
    if crate::km::is_caller() || name.is_empty() || token.package.is_some() && name.to_ascii_lowercase().starts_with(r"local\") {
        return Ok(());
    }
    let r = security::may_act(&token).and_then(|()| granted(&parsed(PIPES), &token, right::WRITE_DATA, &mapping("File")));
    security::settle_rights(security::DEVICES, r, || format!("the pipes, to make {name}"), 0).map(drop)
}

/// The rights of a handle to a pipe with the descriptor `d`. `new`: to another instance of it.
pub fn admit_pipe(d: &Descriptor, name: &str, want: u32, new: bool) -> Result<u32> {
    if crate::km::is_caller() {
        return Ok(spelled("File", want));
    }
    let r = judge_pipe(d, want, new, &effective());
    security::settle_rights(security::DEVICES, r, || format!("pipe {name} for {want:#x}"), want)
}
fn judge_pipe(d: &Descriptor, want: u32, new: bool, token: &Token) -> Result<u32> {
    const CREATE_INSTANCE: u32 = right::APPEND_DATA;
    security::may_act(token)?;
    let ask = |want| granted(d, token, want, &mapping("File"));
    if new {
        return ask(want | CREATE_INSTANCE);
    }
    // No client makes one, so it does not matter that the right to write has this in it.
    let all = spelled("File", want & !MAXIMUM_ALLOWED);
    let need = all & !CREATE_INSTANCE | want & MAXIMUM_ALLOWED;
    if need == 0 { Err(ACCESS_DENIED) } else { ask(need).map(|has| has | all) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_names_a_device_and_what_is_in_it() {
        assert_eq!(split(r"\Device\Afd\Endpoint"), ("afd".into(), r"\Endpoint"));
        assert_eq!(split(r"\??\C:"), ("c:".into(), ""));
        assert_eq!(split(r"\Device\Harddisk0\DR0"), split(r"\??\PhysicalDrive0"));
    }
}

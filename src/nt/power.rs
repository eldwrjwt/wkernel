//! Power: a machine on mains whose display is on and whose user is there. The host does the
//! rest.
//!
//! Who wants to follow a setting asks for the name of its state (see `wnf`), whose data are
//! its values: for each source of power a stamp, a length and the value.
use super::{Blob, Cx, Handler, put, registry, reply, sysinfo, usage, wnf};
use crate::{
    ob::{self, Object},
    status::*,
    vm::{self, read},
};
use std::collections::HashMap;

const SCHEMES: &str = r"\Registry\Machine\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes";

/// The settings that say how the machine is, rather than how it should behave.
const KNOWN: &[(u128, u32)] = &[
    // The source of power, the charge in percent and whether power is being saved.
    (0x5d3e9a59_e9d5_4b00_a6bd_ff34ff516548, 0),
    (0xa7ad8041_b45a_4cae_87a3_eecbb468a9e1, 100),
    (0xe00958c0_c213_4ace_ac77_fecced2eeea5, 0),
    // The display: of the console, the older name for it, of the session.
    (0x6fe69556_704a_47a0_8f24_c28d936fda47, 1),
    (0x02731015_4510_4526_99e6_e5a17ebd1aea, 1),
    (0x2b84c20e_ad23_4ddf_93db_05ffbd7efca5, 1),
    // The user: of the session and of any.
    (0x3c0f4548_c03f_4c4d_b9f2_237ede686376, 0),
    (0x786e8a1d_b427_4344_9207_09e70bdcbea9, 0),
    // Away mode.
    (0x98a7f580_01f7_48aa_9c0f_44352c29e5c0, 0),
];
/// The scheme in use, and the one whose character it has.
const SCHEME: [u128; 2] = [0x31f9f286_5084_42fe_b720_2b0264993763, 0x245d8541_3943_4422_b025_13a784f679b7];

/// The number as it is written from the bytes in memory.
fn number(g: [u8; 16]) -> u128 {
    u128::from_be_bytes([g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]])
}
/// The bytes in memory; the order is its own inverse.
fn bytes(n: u128) -> [u8; 16] {
    number(n.to_be_bytes()).to_be_bytes()
}

fn value(setting: u128) -> Option<Vec<u8>> {
    if SCHEME.contains(&setting) {
        let s = registry::text(SCHEMES, "ActivePowerScheme")?;
        let n = u128::from_str_radix(&s.replace(['-', '{', '}'], ""), 16).ok()?;
        return Some(bytes(n).to_vec());
    }
    KNOWN.iter().find(|k| k.0 == setting).map(|k| k.1.to_le_bytes().to_vec())
}
fn entries(setting: u128) -> Option<Vec<u8>> {
    let v = value(setting)?;
    let mut b = Blob::default().d(1).d(v.len() as u32);
    b.0.extend(v);
    Some(b.0)
}

/// State names by setting; zero stands for the one that tells of new settings.
pub type Names = HashMap<u128, u64>;

fn setting(cx: &Cx) -> Result<u128> {
    match (cx.a(1), cx.d(2)) {
        (0, _) | (_, ..16) => Err(INVALID_PARAMETER),
        (p, _) => Ok(number(unsafe { read(p) })),
    }
}

/// A request to keep the display or the system on. The host decides about its power, so only the
/// handles count.
const REQUEST: &str = "PowerRequest";

/// What the kernel does for the power dependency coordinator (pdc.sys), by the place in the
/// table that it gets. `true` stands for what cannot be done here: to put the machine to sleep
/// (2), and to take the lock for a change between on and standby (8) and make the change (9).
/// The rest tells the kernel something that has no effect on a host that stays on, or asks how
/// long the machine was in standby (16). The last two may be left out, and are.
const COORDINATOR: [bool; 17] = {
    let mut t = [false; 17];
    (t[2], t[8], t[9]) = (true, true, true);
    t
};
extern "C" fn done() -> u64 {
    0
}
extern "C" fn cannot() -> u64 {
    NOT_SUPPORTED.into()
}

/// The sleep study: which parts of the machine keep it from sleeping, which drivers report
/// through a table of functions. A machine that does not sleep is not studied, so all that a
/// driver needs is that what it makes exists until it destroys it. A function that is missing
/// from the table is taken as not supported.
fn study() -> u64 {
    extern "efiapi" fn exists(part: u64) -> u64 {
        if part == 0 { INVALID_PARAMETER.into() } else { SUCCESS.into() }
    }
    extern "efiapi" fn destroy(part: u64) -> u64 {
        if part != 0 {
            drop(unsafe { Box::from_raw(part as *mut u64) });
        }
        exists(part)
    }
    // A library from its configuration, and a blocker from what describes it.
    extern "efiapi" fn derive(from: u64, to: *mut u64) -> u64 {
        make(from, to)
    }
    extern "efiapi" fn describe(library: u64, _id: u64, _parent: u64, _name: u64, _kind: u32, to: *mut u64) -> u64 {
        make(library, to)
    }
    fn make(from: u64, to: *mut u64) -> u64 {
        if from == 0 || to.is_null() {
            return INVALID_PARAMETER.into();
        }
        unsafe { to.write(Box::into_raw(Box::new(0u64)) as u64) };
        SUCCESS.into()
    }
    // The version and 33 functions.
    static TABLE: std::sync::OnceLock<Box<[u64; 34]>> = std::sync::OnceLock::new();
    let t = TABLE.get_or_init(|| {
        let mut t = Box::new([0; 34]);
        t[0] = 2;
        for (i, f) in [
            (1, exists as *const ()), // active
            (2, exists as *const ()), // inactive
            (3, derive as *const ()),
            (7, describe as *const ()),
            (9, destroy as *const ()),
            (10, destroy as *const ()),
            (33, derive as *const ()),
        ] {
            t[i] = crate::km::image::callable(f);
        }
        t
    });
    t.as_ptr() as u64
}

fn information(cx: &mut Cx) -> Result<Status> {
    let (level, to, n) = (cx.d(0), cx.a(3), cx.d(4) as usize);
    match level {
        // PowerSettingNotificationName; a session may follow the GUID, all are alike.
        58 => {
            let s = if cx.d(2) == 0 { 0 } else { setting(cx)? };
            if n < 8 {
                return Err(BUFFER_TOO_SMALL);
            }
            put(to, wnf::setting(s, || entries(s).unwrap_or_default()));
            return Ok(SUCCESS);
        }
        // GetPowerSettingValue: the length of the entries and the entries.
        59 => {
            let e = entries(setting(cx)?).ok_or(NOT_FOUND)?;
            let mut b = Blob::default().d(e.len() as u32);
            b.0.extend(e);
            return reply(to, n as u32, 0, &b.0);
        }
        // ProcessorInformation, of each: the most that it can and what it does. The host's speed
        // is the one that is known, and it tells of no states while idle.
        11 => {
            let mhz = usage::megahertz();
            let each = (0..sysinfo::processors()).flat_map(|i| [i, mhz, mhz, mhz, 0, 0]);
            let b = each.fold(Blob::default(), |b, v| b.d(v)).0;
            if to == 0 || n < b.len() {
                return Err(BUFFER_TOO_SMALL);
            }
            unsafe { vm::store(to, &b) };
            return Ok(SUCCESS);
        }
        // A new request, and one that is set or cleared.
        0x2B if n < 8 => return Err(BUFFER_TOO_SMALL),
        0x2B => {
            put(to, ob::create_as(Object::Opaque(REQUEST), None, 0x1F_0003, 0)?.0);
            return Ok(SUCCESS);
        }
        0x2C if cx.d(2) < 0x18 => return Err(INVALID_PARAMETER),
        0x2C => {
            return match ob::get(unsafe { read(cx.a(1)) })? {
                Object::Opaque(REQUEST) => Ok(SUCCESS),
                _ => Err(OBJECT_TYPE_MISMATCH),
            };
        }
        // PdcInvocation: pdc.sys gives its functions, which nothing here has a use for, and gets
        // the kernel's.
        0x43 if crate::km::is_caller() => {
            if n < 8 * COORDINATOR.len() {
                return Err(BUFFER_TOO_SMALL);
            }
            unsafe { vm::fill(to, n) };
            put(to, COORDINATOR.map(|c| crate::km::image::callable(if c { cannot } else { done } as *const ())));
            return Ok(SUCCESS);
        }
        // PowerInformationInternal: a number of a function comes first. One without an answer
        // tells the kernel something, which is up to the host. An answer may be an address, so
        // that one that is made up does harm.
        0x57 => {
            let f = if cx.a(1) == 0 || cx.d(2) < 4 { 0 } else { unsafe { read::<u32>(cx.a(1)) } };
            match f {
                // Whether the machine can tell that its user is going to leave.
                4 if n >= 1 => put(to, 0u8),
                0x3F if to != 0 && n >= 8 && crate::km::is_caller() => put(to, study()),
                _ if to == 0 || n == 0 => note!("internal power function {f:#x} is ignored"),
                _ => {
                    gap!("internal power function {f:#x} length {n:#x}");
                    return Err(NOT_SUPPORTED);
                }
            }
            return Ok(SUCCESS);
        }
        _ => note!("power information {level:#x} is ignored"),
    }
    if to != 0 {
        unsafe { vm::fill(to, n) };
    }
    match level {
        // SystemBatteryState: on mains, no battery.
        5 if n >= 1 => put(to, 1u8),
        // What win32k needs to know at the start begins with the addresses of two flags that
        // the kernel sets while input is to be ignored.
        0x29 if n >= 16 && crate::km::is_caller() => {
            static OFF: [u8; 2] = [0; 2];
            put(to, [&raw const OFF[0] as u64, &raw const OFF[1] as u64]);
        }
        _ => {}
    }
    Ok(SUCCESS)
}

pub const TABLE: &[(&str, Handler)] = &[("NtPowerInformation", information)];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_has_its_stamp_and_length() {
        let mains = *b"\x59\x9a\x3e\x5d\xd5\xe9\x00\x4b\xa6\xbd\xff\x34\xff\x51\x65\x48";
        assert_eq!(number(mains), KNOWN[0].0);
        assert_eq!(bytes(KNOWN[0].0), mains);
        assert_eq!(entries(KNOWN[1].0).unwrap(), [1, 0, 0, 0, 4, 0, 0, 0, 100, 0, 0, 0]);
        assert!(entries(5).is_none());
    }
}

//! The device through which programs reach the blocks of data and the events of WMI that drivers
//! have, each under a GUID. There is one block, the tables of the firmware, which WMI's own classes
//! about the machine are made of. Waiting for events is allowed for every GUID, as a driver may
//! come with it later.
use super::{Attributes, Blob, Cx, firmware, put};
use crate::{
    ob::{self, Object},
    status::*,
    vm::{self, read},
};

const KIND: &str = "WmiGuid";
const OPEN: u32 = 0x22_413C;
const OPEN_FOR_EVENTS: u32 = 0x22_4140;
/// All instances of a block, and one by its name.
const ALL: u32 = 0x22_4000;
const SINGLE: u32 = 0x22_4004;
/// Where the classes are described that are made of blocks.
const DESCRIPTIONS: u32 = 0x22_4158;
/// Waits for an event of any of the blocks whose handles are in the input.
const NEXT_EVENTS: u32 = 0x22_8144;

/// MSSmBios_RawSMBiosTables, as its GUID lies in memory, and its one instance.
const TABLES: [u8; 16] = [0x50, 0x08, 0x68, 0x8F, 0x84, 0xA5, 0xD1, 0x11, 0xBF, 0x38, 0, 0xA0, 0xC9, 6, 0x29, 0x10];
const TABLES_NAME: &str = r"\WmiGuid\8F680850-A584-11D1-BF38-00A0C9062910";
const INSTANCE: &str = "SMBiosData";
/// WMIGUID_QUERY
const QUERY: u32 = 1;

/// The header of all WNODEs, whose kind is in the flags.
fn node(size: usize, flags: u32) -> Blob {
    let now = crate::fs::nt_time(std::time::SystemTime::now());
    let mut b = Blob::default().d(size as u32).d(0).q(0).q(now);
    b.0.extend(TABLES);
    b.d(0).d(flags)
}
fn name() -> Blob {
    Blob::default().w(INSTANCE.len() as u16 * 2).wide(INSTANCE)
}
/// WNODE_ALL_DATA: where the names are, which have a zero at the end here, then place and size of each instance's data.
fn all(data: &[u8]) -> Blob {
    const DATA: usize = 0x48;
    let names = (DATA + data.len()).next_multiple_of(4);
    let name = Blob::default().w(INSTANCE.len() as u16 * 2 + 2).wide(INSTANCE).w(0).0;
    let size = names + 4 + name.len();
    let mut b = node(size, 0x81).d(DATA as u32).d(1).d(names as u32).d(DATA as u32).d(data.len() as u32).d(0);
    b.0.extend(data);
    b.0.resize(names, 0);
    b = b.d(names as u32 + 4);
    b.0.extend(name);
    b
}
/// WNODE_SINGLE_INSTANCE: where the name is, the instance's number, place and size of its data.
fn single(data: &[u8]) -> Blob {
    const NAME: usize = 0x40;
    let at = (NAME + name().0.len()).next_multiple_of(8);
    let mut b = node(at + data.len(), 0x82).d(NAME as u32).d(0).d(at as u32).d(data.len() as u32);
    b.0.extend(name().0);
    b.0.resize(at, 0);
    b.0.extend(data);
    b
}

/// Whether the name of a block, which has no directory in the namespace, is a proper one.
fn is_block(name: &str) -> bool {
    const AT: &str = r"\WmiGuid\";
    const DASHES: [usize; 4] = [8, 13, 18, 23];
    let Some(guid) = name.strip_prefix(AT) else { return false };
    guid.len() == 36
        && guid.bytes().enumerate().all(|(i, c)| if DASHES.contains(&i) { c == b'-' } else { c.is_ascii_hexdigit() })
}

pub fn control(cx: &mut Cx) -> Result<(Status, u64)> {
    let (code, input, given, out, room) = (cx.d(5), cx.a(6), cx.d(7), cx.a(8), cx.d(9));
    match code {
        // Attributes, access and room for the handle.
        OPEN | OPEN_FOR_EVENTS if given >= 0x18 && room >= 0x18 => {
            let (attributes, access): (u64, u32) = unsafe { (read(input), read(input + 8)) };
            let name = Attributes::read(attributes).name;
            note!("WMI block {name}");
            if !is_block(&name) {
                return Err(INVALID_PARAMETER);
            }
            if code == OPEN && !name.eq_ignore_ascii_case(TABLES_NAME) {
                return Err(WMI_GUID_NOT_FOUND);
            }
            put(out + 0x10, ob::create(Object::Opaque(KIND), None, access).0);
            Ok((SUCCESS, 0x18))
        }
        // A WNODE that has a handle of the block where others have the time.
        ALL | SINGLE if given >= if code == ALL { 0x30 } else { 0x40 } && room >= 0x38 => {
            let Object::Opaque(KIND) = ob::get_for(unsafe { read(input + 0x10) }, QUERY)? else { return Err(OBJECT_TYPE_MISMATCH) };
            let b = if code == ALL {
                all(&firmware::smbios())
            } else {
                let at = unsafe { read::<u32>(input + 0x30) };
                let asked = at.checked_add(2).filter(|e| *e <= given).map(|_| unsafe { read::<u16>(input + u64::from(at)) });
                let n = asked.filter(|n| at + 2 + u32::from(*n) <= given).ok_or(INVALID_PARAMETER)?;
                let asked = unsafe { vm::bytes(input + u64::from(at), 2 + usize::from(n)) };
                if asked != name().0 {
                    return Err(WMI_INSTANCE_NOT_FOUND);
                }
                single(&firmware::smbios())
            };
            // WNODE_TOO_SMALL says how much it takes.
            let b = if b.0.len() > room as usize { node(0x38, 0x20).d(b.0.len() as u32).d(0) } else { b };
            unsafe { vm::store(out, &b.0) };
            Ok((SUCCESS, b.0.len() as u64))
        }
        // One service, whose driver's file has the description as a resource.
        DESCRIPTIONS if room >= 0x10 => {
            let (service, resource) = (r"\Registry\Machine\System\CurrentControlSet\Services\mssmbios", "MofResource");
            let second = 0x10 + 2 * service.len() as u32 + 2;
            let b = Blob::default().d(1).d(0x10).d(second).d(0).wide(service).w(0).wide(resource).w(0);
            let b = if b.0.len() > room as usize { Blob::default().d(b.0.len() as u32) } else { b };
            unsafe { vm::store(out, &b.0) };
            Ok((SUCCESS, b.0.len() as u64))
        }
        ALL | SINGLE | DESCRIPTIONS => Err(INVALID_PARAMETER),
        NEXT_EVENTS => Err(PENDING),
        OPEN | OPEN_FOR_EVENTS => Err(INVALID_PARAMETER),
        _ => {
            gap!("WMI request {code:#x}");
            Err(INVALID_DEVICE_REQUEST)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_in_nodes() {
        let number = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize;
        let b = all(&[7; 9]).0;
        assert_eq!((number(&b, 0), number(&b, 0x3C), number(&b, 0x40)), (b.len(), 0x48, 9));
        let names = number(&b, 0x38);
        assert_eq!((&b[0x48..0x51], &b[number(&b, names) + 2..b.len() - 2]), (&[7; 9][..], &name().0[2..]));
        let b = single(&[7; 9]).0;
        assert_eq!((number(&b, 0), &b[number(&b, 0x38)..], number(&b, 0x3C)), (b.len(), &[7; 9][..], 9));
        assert!(b[number(&b, 0x30)..].starts_with(&name().0));
    }

    #[test]
    fn names_of_blocks() {
        assert!(is_block(r"\WmiGuid\981F2D7D-B1F3-11D0-8DD7-00C04FC3358C"));
        assert!(!is_block(r"\WmiGuid\981F2D7D-B1F3-11D0-8DD7-00C04FC3358"));
        assert!(!is_block(r"\WmiGuid\981F2D7D+B1F3-11D0-8DD7-00C04FC3358C"));
        assert!(!is_block(r"\Device\981F2D7D-B1F3-11D0-8DD7-00C04FC3358C"));
    }
}

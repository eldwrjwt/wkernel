//! The device through which programs reach the blocks of data and the events of WMI that drivers
//! have, each under a GUID. There are two blocks: the tables of the firmware, which WMI's own classes
//! about the machine are made of, and what the disk and the volume have done, for their performance
//! counters. Waiting for events is allowed for every GUID, as a driver may
//! come with it later.
use super::{Attributes, Blob, Cx, disk, etw::guid, firmware, put};
use crate::{
    ob::{self, Object},
    status::*,
    vm::{self, read},
};

pub const KIND: &str = "WmiGuid";
const OPEN: u32 = 0x22_413C;
const OPEN_FOR_EVENTS: u32 = 0x22_4140;
/// All instances of a block, and one by its name.
const ALL: u32 = 0x22_4000;
const SINGLE: u32 = 0x22_4004;
/// Where the classes are described that are made of blocks.
const DESCRIPTIONS: u32 = 0x22_4158;
/// Waits for an event of any of the blocks whose handles are in the input.
const NEXT_EVENTS: u32 = 0x22_8144;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Block {
    /// MSSmBios_RawSMBiosTables
    Tables,
    /// MSDiskDriver_Performance
    Disks,
}
impl Block {
    fn guid(self) -> &'static str {
        match self {
            Block::Tables => "8F680850-A584-11D1-BF38-00A0C9062910",
            Block::Disks => "BDD865D1-D7C1-11D0-A501-00A0C9062910",
        }
    }
    /// The one with this name, which ends with the GUID.
    fn named(name: &str) -> Option<Self> {
        let fits = |b: &Self| name.get(AT.len()..).is_some_and(|g| g.eq_ignore_ascii_case(b.guid()));
        [Block::Tables, Block::Disks].into_iter().find(fits)
    }
    /// The instances by name, with their data. Nobody may know about the disks.
    fn instances(self) -> Option<Vec<(String, Vec<u8>)>> {
        match self {
            Block::Tables => Some(vec![("SMBiosData".into(), firmware::smbios())]),
            Block::Disks => disk::for_wmi(),
        }
    }
}
/// WMIGUID_QUERY
const QUERY: u32 = 1;

/// What is before the GUID in the name of a block.
const AT: &str = r"\WmiGuid\";

/// The header of all WNODEs, whose kind is in the flags.
fn node(block: Block, size: usize, flags: u32) -> Blob {
    let now = crate::fs::nt_time(std::time::SystemTime::now());
    let b = Blob::default().d(size as u32).d(0).q(0).q(now);
    b.bytes(&guid(block.guid()).expect("it is one")).d(0).d(flags)
}
fn counted(name: &str) -> Vec<u8> {
    Blob::default().w(name.len() as u16 * 2).wide(name).0
}
/// A node for each instance, as each is of another device. All but the last say how far the next is.
fn chain(block: Block, instances: &[(String, Vec<u8>)]) -> Blob {
    let mut b = Blob::default();
    for (i, (name, data)) in instances.iter().enumerate() {
        let mut one = all(block, name, data);
        if i + 1 < instances.len() {
            let n = one.0.len().next_multiple_of(8);
            one = one.at(n);
            one.0[0xC..0x10].copy_from_slice(&(n as u32).to_le_bytes());
        }
        b = b.bytes(&one.0);
    }
    b
}
/// WNODE_ALL_DATA: where the names are, which have a zero at the end here, then place and size of each instance's data.
fn all(block: Block, name: &str, data: &[u8]) -> Blob {
    const DATA: usize = 0x48;
    let names = (DATA + data.len()).next_multiple_of(4);
    let name = Blob::default().w(name.len() as u16 * 2 + 2).wide(name).w(0).0;
    let size = names + 4 + name.len();
    let mut b = node(block, size, 0x81).d(DATA as u32).d(1).d(names as u32).d(DATA as u32).d(data.len() as u32).d(0);
    b.0.extend(data);
    b.0.resize(names, 0);
    b = b.d(names as u32 + 4);
    b.0.extend(name);
    b
}
/// WNODE_SINGLE_INSTANCE: where the name is, the instance's number, place and size of its data.
fn single(block: Block, name: &str, data: &[u8]) -> Blob {
    const NAME: usize = 0x40;
    let name = counted(name);
    let at = (NAME + name.len()).next_multiple_of(8);
    let mut b = node(block, at + data.len(), 0x82).d(NAME as u32).d(0).d(at as u32).d(data.len() as u32);
    b.0.extend(name);
    b.0.resize(at, 0);
    b.0.extend(data);
    b
}

/// Whether the name of a block, which has no directory in the namespace, is a proper one.
fn is_block(name: &str) -> bool {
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
            let object = match Block::named(&name).filter(|b| b.instances().is_some()) {
                Some(b) => Object::Block(b),
                None if code == OPEN => return Err(WMI_GUID_NOT_FOUND),
                None => Object::Opaque(KIND),
            };
            put(out + 0x10, ob::create(object, None, access).0);
            Ok((SUCCESS, 0x18))
        }
        // A WNODE that has a handle of the block where others have the time.
        ALL | SINGLE if given >= if code == ALL { 0x30 } else { 0x40 } && room >= 0x38 => {
            let block = match ob::get_for(unsafe { read(input + 0x10) }, QUERY)? {
                Object::Block(b) => b,
                Object::Opaque(KIND) => return Err(WMI_GUID_NOT_FOUND),
                _ => return Err(OBJECT_TYPE_MISMATCH),
            };
            let instances = block.instances().ok_or(WMI_GUID_NOT_FOUND)?;
            let b = if code == ALL {
                chain(block, &instances)
            } else {
                let at = unsafe { read::<u32>(input + 0x30) };
                let asked = at.checked_add(2).filter(|e| *e <= given).map(|_| unsafe { read::<u16>(input + u64::from(at)) });
                let n = asked.filter(|n| at + 2 + u32::from(*n) <= given).ok_or(INVALID_PARAMETER)?;
                let asked = unsafe { vm::bytes(input + u64::from(at), 2 + usize::from(n)) };
                let (name, data) = instances.iter().find(|i| counted(&i.0) == asked).ok_or(WMI_INSTANCE_NOT_FOUND)?;
                single(block, name, data)
            };
            // WNODE_TOO_SMALL says how much it takes.
            let b = if b.0.len() > room as usize { node(block, 0x38, 0x20).d(b.0.len() as u32).d(0) } else { b };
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
        let (block, name) = (Block::Tables, "SMBiosData");
        let b = all(block, name, &[7; 9]).0;
        assert_eq!((number(&b, 0), number(&b, 0x3C), number(&b, 0x40)), (b.len(), 0x48, 9));
        let names = number(&b, 0x38);
        assert_eq!((&b[0x48..0x51], &b[number(&b, names) + 2..b.len() - 2]), (&[7; 9][..], &counted(name)[2..]));
        let b = single(block, name, &[7; 9]).0;
        assert_eq!((number(&b, 0), &b[number(&b, 0x38)..], number(&b, 0x3C)), (b.len(), &[7; 9][..], 9));
        assert!(b[number(&b, 0x30)..].starts_with(&counted(name)));
        let b = chain(block, &[("a".into(), vec![1]), ("b".into(), vec![2])]).0;
        let next = number(&b, 0xC);
        assert_eq!((next % 8, b[0x48], b[next + 0x48], number(&b, next + 0xC)), (0, 1, 2, 0));
        assert_eq!(b.len(), next + number(&b, next));
    }

    #[test]
    fn names_of_blocks() {
        assert!(is_block(r"\WmiGuid\981F2D7D-B1F3-11D0-8DD7-00C04FC3358C"));
        assert_eq!(Block::named(r"\WmiGuid\bdd865d1-D7C1-11D0-A501-00A0C9062910"), Some(Block::Disks));
        assert!(!is_block(r"\WmiGuid\981F2D7D-B1F3-11D0-8DD7-00C04FC3358"));
        assert!(!is_block(r"\WmiGuid\981F2D7D+B1F3-11D0-8DD7-00C04FC3358C"));
        assert!(!is_block(r"\Device\981F2D7D-B1F3-11D0-8DD7-00C04FC3358C"));
    }
}

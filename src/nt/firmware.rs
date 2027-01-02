//! What programs ask of the firmware: its variables and tables. There is none below this kernel. Its
//! tables say so, and what it knows of processor and memory; the variables last as long as it does.
use super::{Blob, Cx, Handler, caches::{self, Cache}, put, sysinfo, usage, ustr};
use crate::{arch, kernel::kernel, status::*, vm};
use std::collections::BTreeMap;

/// By vendor and name: attributes and contents.
pub type Variables = BTreeMap<([u8; 16], String), (u32, Vec<u8>)>;

const VARIABLE_NOT_FOUND: Status = 0xC000_0100;
const NON_VOLATILE: u32 = 1;

fn query(cx: &mut Cx) -> Result<Status> {
    let (name, vendor) = (ustr(cx.a(0)), cx.at::<[u8; 16]>(1)?);
    note!("firmware variable {name}");
    let all = kernel().variables.lock();
    let (attributes, data) = all.get(&(vendor, name)).ok_or(VARIABLE_NOT_FOUND)?;
    let room: u32 = cx.at(3)?;
    cx.put(3, data.len() as u32);
    cx.put(4, *attributes);
    if (room as usize) < data.len() {
        return Err(BUFFER_TOO_SMALL);
    }
    unsafe { vm::store(cx.a(2), &data) };
    Ok(SUCCESS)
}

fn set(cx: &mut Cx) -> Result<Status> {
    let (name, vendor, len, attributes) = (ustr(cx.a(0)), cx.at::<[u8; 16]>(1)?, cx.d(3), cx.d(4));
    note!("firmware variable {name}, {len} bytes");
    if name.is_empty() || len > 0x1_0000 {
        return Err(INVALID_PARAMETER);
    }
    let mut all = kernel().variables.lock();
    // One without contents goes away.
    if len == 0 {
        return all.remove(&(vendor, name)).map(|_| SUCCESS).ok_or(VARIABLE_NOT_FOUND);
    }
    let data = unsafe { vm::bytes(cx.a(2), len as usize) };
    all.insert((vendor, name), (attributes | NON_VOLATILE, data));
    Ok(SUCCESS)
}

pub const TABLE: &[(&str, Handler)] =
    &[("NtQuerySystemEnvironmentValueEx", query), ("NtSetSystemEnvironmentValueEx", set)];

/// Who made firmware, system, board and case.
pub const MAKER: &str = "wkernel";
pub const PRODUCT: &str = "wkernel virtual machine";
pub const VERSION: &str = "1.0";
pub const DATE: &str = "01/01/2026";

/// An SMBIOS structure: kind, what follows its handle, and its texts.
fn structure(out: &mut Vec<u8>, kind: u8, handle: u16, body: &[u8], texts: &[&str]) {
    out.extend([kind, body.len() as u8 + 4]);
    out.extend(handle.to_le_bytes());
    out.extend(body);
    for t in texts {
        out.extend(t.bytes());
        out.push(0);
    }
    if texts.is_empty() {
        out.push(0);
    }
    out.push(0);
}

/// What is in the tables besides what never changes.
struct Machine {
    vendor: String,
    /// What the processor says of itself.
    id: u64,
    megahertz: u32,
    processors: u32,
    caches: Vec<Cache>,
    memory: u64,
}

/// RawSMBIOSData
pub fn smbios() -> Vec<u8> {
    tables(&Machine {
        vendor: arch::processor_vendor(),
        id: arch::processor_id(),
        megahertz: usage::megahertz(),
        processors: sysinfo::processors(),
        caches: caches::all().to_vec(),
        memory: sysinfo::memory_pages() * vm::PAGE,
    })
}

const PROCESSOR: u16 = 4;
/// Of the first cache; those of the other levels follow.
const CACHE: u16 = 5;
const MEMORY: u16 = 0x10;
const NO_HANDLE: u16 = 0xFFFF;
/// No information about errors.
const NOT_PROVIDED: u16 = 0xFFFE;
const UNKNOWN: u8 = 2;
const OTHER: u8 = 1;

/// How many ways a cache has, by number.
fn ways(n: u32) -> u8 {
    const KNOWN: [(u32, u8); 12] =
        [(1, 3), (2, 4), (4, 5), (8, 7), (16, 8), (12, 9), (24, 10), (32, 11), (48, 12), (64, 13), (20, 14), (0, 6)];
    KNOWN.iter().find(|k| k.0 == n).map_or(UNKNOWN, |k| k.1)
}

/// The processor and its caches, with what all of a level have together.
fn processor(t: &mut Vec<u8>, m: &Machine) {
    let n = m.processors;
    let of = |level: u8| m.caches.iter().filter(move |c| c.level == level);
    let levels: Vec<u8> = (1..=3).filter(|l| of(*l).next().is_some()).collect();
    let handle = |level| levels.iter().position(|l| *l == level).map_or(NO_HANDLE, |i| CACHE + i as u16);
    let (mhz, all) = (m.megahertz as u16, n as u16);
    // Socket, central processor, family, maker, identifier, version; voltage and clock unknown.
    let b = Blob::default().b(1).b(3).b(UNKNOWN).b(2).q(m.id).b(3).b(0).w(0).w(mhz).w(mhz);
    // In its socket and enabled; no numbers; 64 bits, several cores.
    let b = b.b(0x41).b(UNKNOWN).w(handle(1)).w(handle(2)).w(handle(3)).b(0).b(0).b(0).b(all as u8).b(all as u8).b(all as u8);
    let b = b.w(if n > 1 { 0xC } else { 4 }).w(UNKNOWN.into()).w(all).w(all).w(all);
    structure(t, 4, PROCESSOR, &b.0, &["CPU 0", &m.vendor, "wkernel virtual processor"]);
    for &level in &levels {
        let total: u64 = of(level).map(|c| u64::from(c.size) * u64::from(n.div_ceil(c.shared))).sum();
        // In kilobytes, or in units of 64 of them.
        let size = if total >> 10 < 0x8000 { (total >> 10) as u16 } else { 0x8000 | (total >> 16).min(0x7FFF) as u16 };
        let (kind, sets) = match of(level).collect::<Vec<_>>()[..] {
            [c] => (if c.kind == 0 { 5 } else { c.kind as u8 + 2 }, ways(c.ways)),
            _ => (OTHER, UNKNOWN),
        };
        // Internal and enabled; how it writes, what it is made of and how it corrects are unknown.
        let b = Blob::default().b(1).w(u16::from(level - 1) | 0x380).w(size).w(size).w(2).w(2).b(0).b(UNKNOWN).b(kind).b(sets);
        structure(t, 7, handle(level), &b.0, &[&format!("L{level}")]);
    }
}

/// Memory, as one piece.
fn memory(t: &mut Vec<u8>, bytes: u64) {
    // Where it is, unknown; system memory; how it corrects, unknown.
    let b = Blob::default().b(UNKNOWN).b(3).b(UNKNOWN).d(0x8000_0000).w(NOT_PROVIDED).w(1).q(bytes);
    structure(t, 16, MEMORY, &b.0, &[]);
    let mb = bytes.div_ceil(1 << 20) as u32;
    let size = if mb < 0x7FFF { mb as u16 } else { 0x7FFF };
    // Width, form, kind and speed are unknown; no numbers.
    let b = Blob::default().w(MEMORY).w(NOT_PROVIDED).w(0xFFFF).w(0xFFFF).w(size).b(UNKNOWN).b(0).b(1).b(0);
    let b = b.b(UNKNOWN).w(4).w(0).b(2).b(0).b(0).b(0).b(0).d(mb).w(0).zero(6);
    structure(t, 17, MEMORY + 1, &b.0, &["Memory", MAKER]);
}

/// Firmware, system, board and case, which are this kernel; then processor and memory.
fn tables(m: &Machine) -> Vec<u8> {
    let mut t = vec![];
    // Texts 1 to 3, segment, size, characteristics: not supported; UEFI, virtual machine; release.
    let mut b = Blob::default().b(1).b(2).w(0).b(3).b(0).q(1 << 3).b(0).b(0x18).b(1).b(0).b(0xFF).b(0xFF).0;
    structure(&mut t, 0, 0, &b, &[MAKER, VERSION, DATE]);
    // Maker, product, version, number; identifier unknown; switched on by the power key; kind, family.
    b = Blob::default().b(1).b(2).b(3).b(0).zero(16).b(6).b(0).b(0).0;
    structure(&mut t, 1, 1, &b, &[MAKER, PRODUCT, VERSION]);
    b = Blob::default().b(1).b(2).b(3).b(0).b(0).b(0).b(0).w(3).b(0xA).b(0).0;
    structure(&mut t, 2, 2, &b, &[MAKER, PRODUCT, VERSION]);
    // Case: another kind, in a safe state, no security.
    b = Blob::default().b(1).b(1).b(0).b(0).b(0).b(3).b(3).b(3).b(2).d(0).b(0).b(0).b(0).b(0).0;
    structure(&mut t, 3, 3, &b, &[MAKER]);
    processor(&mut t, m);
    memory(&mut t, m.memory);
    // The start went without errors.
    structure(&mut t, 32, 0x20, &[0; 16], &[]);
    structure(&mut t, 127, 0x7F, &[], &[]);
    let mut all = Blob::default().b(0).b(3).b(0).b(0).d(t.len() as u32).0;
    all.extend(t);
    all
}

/// SystemFirmwareTableInformation: provider, whether to list or to get, table, size, contents.
pub fn table(buf: u64, len: u32, ret: u64) -> Result<Status> {
    const SMBIOS: u32 = u32::from_be_bytes(*b"RSMB");
    const ACPI: u32 = u32::from_be_bytes(*b"ACPI");
    if len < 16 {
        put(ret, 16u32);
        return Err(INFO_LENGTH_MISMATCH);
    }
    let [provider, action, id, room] = unsafe { vm::read::<[u32; 4]>(buf) };
    let data = match (provider, action) {
        (SMBIOS, 0) => vec![0; 4],
        (SMBIOS, 1) if id == 0 => smbios(),
        (ACPI, 0) => vec![],
        (SMBIOS | ACPI, 1) => return Err(NOT_FOUND),
        _ => return Err(NOT_IMPLEMENTED),
    };
    put(buf + 12, data.len() as u32);
    put(ret, 16 + data.len() as u32);
    if data.len() > room.min(len - 16) as usize {
        return Err(BUFFER_TOO_SMALL);
    }
    unsafe { vm::store(buf + 16, &data) };
    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smbios_structures_follow_each_other() {
        let cache = |level, kind, size, shared| Cache { level, kind, size, ways: 8, line: 64, shared };
        let caches = vec![cache(1, 2, 32 << 10, 1), cache(1, 1, 32 << 10, 1), cache(2, 0, 1 << 20, 1), cache(3, 0, 32 << 20, 8)];
        let all = tables(&Machine { vendor: "maker".into(), id: 7, megahertz: 2600, processors: 4, caches, memory: 3 << 34 });
        assert_eq!(u32::from_le_bytes(all[4..8].try_into().unwrap()) as usize, all.len() - 8);
        let (mut at, mut kinds, mut places) = (8, vec![], vec![]);
        while at < all.len() {
            kinds.push(all[at]);
            places.push(at);
            at += usize::from(all[at + 1]);
            while all[at..at + 2] != [0, 0] {
                at += 1;
            }
            at += 2;
        }
        assert_eq!((kinds, at), (vec![0, 1, 2, 3, 4, 7, 7, 7, 16, 17, 32, 127], all.len()));
        // Lengths; what all caches of a level have; gigabytes that do not fit the old field.
        assert_eq!([4, 5, 8, 9].map(|i| all[places[i] + 1]), [0x30, 0x13, 0x17, 0x28]);
        let word = |i: usize, off| u16::from_le_bytes([all[places[i] + off], all[places[i] + off + 1]]);
        assert_eq!([5, 6, 7].map(|i| word(i, 9)), [256, 4096, 0x8000 | 512]);
        assert_eq!((word(4, 0x1A), word(4, 0x1E), word(9, 0x0C), word(9, 0x1C)), (5, 7, 0x7FFF, 48 << 10));
        // The smallest lengths of version 3.0.
        assert_eq!((all[8], all[9]), (0, 0x18));
    }
}

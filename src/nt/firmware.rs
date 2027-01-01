//! What programs ask of the firmware: its variables and tables. There is none below this
//! kernel; the variables last as long as the kernel does, as the registry.
use super::{Blob, Cx, Handler, put, ustr};
use crate::{kernel::kernel, status::*, vm};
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

/// RawSMBIOSData: who made firmware, system, board and case, which is this kernel.
fn smbios() -> Vec<u8> {
    let mut t = vec![];
    // Texts 1 to 3, segment, size, characteristics: not supported; UEFI, virtual machine; release.
    let mut b = Blob::default().b(1).b(2).w(0).b(3).b(0).q(1 << 3).b(0).b(0x18).b(1).b(0).b(0xFF).b(0xFF).0;
    structure(&mut t, 0, 0, &b, &["wkernel", "1.0", "01/01/2026"]);
    // Maker, product, version, number; identifier unknown; switched on by the power key; kind, family.
    b = Blob::default().b(1).b(2).b(3).b(0).zero(16).b(6).b(0).b(0).0;
    structure(&mut t, 1, 1, &b, &["wkernel", "Virtual Machine", "1.0"]);
    b = Blob::default().b(1).b(2).b(3).b(0).b(0).b(0).b(0).w(3).b(0xA).b(0).0;
    structure(&mut t, 2, 2, &b, &["wkernel", "Virtual Machine", "1.0"]);
    // Case: another kind, in a safe state, no security.
    b = Blob::default().b(1).b(1).b(0).b(0).b(0).b(3).b(3).b(3).b(2).d(0).b(0).b(0).b(0).b(0).0;
    structure(&mut t, 3, 3, &b, &["wkernel"]);
    structure(&mut t, 127, 4, &[], &[]);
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
    #[test]
    fn smbios_structures_follow_each_other() {
        let all = super::smbios();
        assert_eq!(u32::from_le_bytes(all[4..8].try_into().unwrap()) as usize, all.len() - 8);
        let (mut at, mut kinds) = (8, vec![]);
        while at < all.len() {
            kinds.push(all[at]);
            at += usize::from(all[at + 1]);
            while all[at..at + 2] != [0, 0] {
                at += 1;
            }
            at += 2;
        }
        assert_eq!((kinds, at), (vec![0, 1, 2, 3, 127], all.len()));
        // The smallest lengths of version 3.0.
        assert_eq!((all[8], all[9]), (0, 0x18));
    }
}

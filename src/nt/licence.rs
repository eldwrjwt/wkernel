//! The product policy: what the edition of the installation is licensed to do, as the registry has it.
use super::{Cx, Handler, registry::registry, ustr};
use crate::{status::*, vm};
use wk_registry::{upcase, utf16};

const KEY: &str = r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Control\ProductOptions";

/// The type and the data of `name` in a policy: a header of five numbers, of which the first two
/// are its own length and that of the values, then the values.
fn find<'a>(policy: &'a [u8], name: &[u16]) -> Option<(u32, &'a [u8])> {
    const HEADER: usize = 20;
    let long = |at: usize| Some(u32::from_le_bytes(policy.get(at..at + 4)?.try_into().ok()?) as usize);
    let short = |at: usize| Some(u16::from_le_bytes(policy.get(at..at + 2)?.try_into().ok()?) as usize);
    let end = HEADER.checked_add(long(4)?)?.min(policy.len());
    let mut at = HEADER;
    while at + 16 <= end {
        let (size, name_len, data_len) = (short(at)?, short(at + 2)?, short(at + 6)?);
        if size < 16 + name_len + data_len {
            return None;
        }
        let data = at + 16 + name_len;
        let found = policy.get(at + 16..data)?.as_chunks().0.iter().map(|c| upcase(u16::from_le_bytes(*c)));
        if found.eq(name.iter().map(|c| upcase(*c))) {
            return Some((short(at + 4)? as u32, policy.get(data..data + data_len)?));
        }
        at += size;
    }
    None
}

/// A value of the key with what product this is.
fn option(name: &str) -> Option<Vec<u8>> {
    let mut r = registry();
    let key = r.open_key(None, &utf16(KEY), false).ok()?;
    Some(r.value(key, &utf16(name)).ok()?.data.to_vec())
}

/// A number of the policy.
pub fn number(name: &str) -> Option<u32> {
    let policy = option("ProductPolicy")?;
    Some(u32::from_le_bytes(find(&policy, &utf16(name))?.1.try_into().ok()?))
}

/// The type and raw data of a value in the product policy.
pub fn lookup(name: &str) -> Option<(u32, Vec<u8>)> {
    let policy = option("ProductPolicy")?;
    let (kind, data) = find(&policy, &utf16(name))?;
    Some((kind, data.to_vec()))
}

/// NtProductType and the mask of suites.
pub fn product() -> (u32, u32) {
    kind(&option("ProductType").unwrap_or_default(), &option("ProductSuite").unwrap_or_default())
}

fn kind(kind: &[u8], suites: &[u8]) -> (u32, u32) {
    const SUITES: &[(&str, u32)] = &[
        ("Small Business", 1), ("Enterprise", 2), ("BackOffice", 4), ("CommunicationServer", 8), ("Terminal Server", 0x10),
        ("Small Business(Restricted)", 0x20), ("EmbeddedNT", 0x40), ("DataCenter", 0x80), ("Personal", 0x200), ("Blade", 0x400),
    ];
    // Terminal services for one user at a time.
    const SINGLE_USER: u32 = 0x100;
    let text = |b: &[u8]| String::from_utf16_lossy(&b.as_chunks().0.iter().map(|c| u16::from_le_bytes(*c)).collect::<Vec<_>>());
    let kind = match text(kind).trim_end_matches('\0').to_lowercase().as_str() {
        "lanmannt" => 2,
        "servernt" => 3,
        _ => 1,
    };
    let suites = text(suites);
    let suites = suites.split('\0').filter_map(|s| SUITES.iter().find(|k| k.0.eq_ignore_ascii_case(s))).map(|s| s.1);
    (kind, suites.fold(SINGLE_USER, |a, b| a | b))
}

/// (name, type, data, length of the buffer, length of the data)
fn query(cx: &mut Cx) -> Result<Status> {
    let name = ustr(cx.a(0));
    note!("licence {name}");
    if name.is_empty() || cx.a(4) == 0 {
        return Err(INVALID_PARAMETER);
    }
    let policy = option("ProductPolicy").ok_or(OBJECT_NAME_NOT_FOUND)?;
    let (kind, data) = find(&policy, &utf16(&name)).ok_or(OBJECT_NAME_NOT_FOUND)?;
    cx.put(4, data.len() as u32);
    cx.put(1, kind);
    if (cx.d(3) as usize) < data.len() {
        return Err(BUFFER_TOO_SMALL);
    }
    unsafe { vm::store(cx.a(2), data) };
    Ok(SUCCESS)
}

pub const TABLE: &[(&str, Handler)] = &[("NtQueryLicenseValue", query)];

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(values: &[(&str, u16, &[u8])]) -> Vec<u8> {
        let mut all = vec![];
        for (name, kind, data) in values {
            let name: Vec<u8> = utf16(name).iter().flat_map(|c| c.to_le_bytes()).collect();
            // Values are padded to four bytes.
            let size = (16 + name.len() + data.len()).next_multiple_of(4);
            let start = all.len();
            for n in [size, name.len(), *kind as usize, data.len()] {
                all.extend((n as u16).to_le_bytes());
            }
            all.extend([0; 8]);
            all.extend(name);
            all.extend(*data);
            all.resize(start + size, 0);
        }
        let header = [all.len() as u32 + 24, all.len() as u32, 4, 0, 1];
        header.iter().flat_map(|n| n.to_le_bytes()).chain(all).chain([0x45, 0, 0, 0]).collect()
    }

    #[test]
    fn finds_values_whatever_their_case() {
        let p = policy(&[("A-Name", 1, b"x\0\0"), ("Kernel-ProductInfo", 4, &[8, 0, 0, 0]), ("Empty", 3, &[])]);
        let get = |n: &str| find(&p, &utf16(n));
        assert_eq!(get("a-name"), Some((1, &b"x\0\0"[..])));
        assert_eq!(get("KERNEL-productinfo"), Some((4, &[8u8, 0, 0, 0][..])));
        assert_eq!(get("Empty"), Some((3, &[][..])));
        assert_eq!(get("Kernel"), None);
    }

    #[test]
    fn kinds_of_products() {
        let bytes = |s: &str| utf16(s).iter().flat_map(|c| c.to_le_bytes()).collect::<Vec<u8>>();
        assert_eq!(kind(&bytes("ServerNT\0"), &bytes("Terminal Server\0DataCenter\0\0")), (3, 0x190));
        assert_eq!(kind(&bytes("WinNT\0"), &bytes("Terminal Server\0\0")), (1, 0x110));
        assert_eq!(kind(&[], &[]), (1, 0x100));
    }

    #[test]
    fn survives_a_broken_policy() {
        let p = policy(&[("Name", 4, &[1, 2, 3, 4])]);
        for n in 0..p.len() {
            find(&p[..n], &utf16("Other"));
            find(&p[..n], &utf16("Name"));
        }
        let mut short = p;
        short[20..22].fill(0);
        assert_eq!(find(&short, &utf16("Other")), None);
    }
}

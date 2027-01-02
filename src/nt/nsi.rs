//! What programs ask the network store: tables of interfaces, addresses, routes, connections.
//! Guests have no network adapters, only sockets among themselves, so the tables are empty but
//! for the one compartment that everything is in.
use super::{Cx, narrow};
use crate::{
    status::*,
    vm::{self, read},
};

const PARAMETER: u32 = 0x12_0007;
const ROW: u32 = 0x12_000F;
const ROWS: u32 = 0x12_001B;
/// Registers for news of changes in a table, or waits for them. There never are any.
const REGISTER: u32 = 0x12_001F;
const DEREGISTER: u32 = 0x12_0023;
const WAIT: u32 = 0x12_003F;

/// The module of interfaces, by the part of its identifier that differs from others'.
const INTERFACES: u32 = 0xEB00_4A11;

// Tables of that module.
const COMPARTMENTS: u32 = 7;
/// The compartments of the thread that asks, of a session and of a job.
const OF_THREAD: u32 = 8;
const OF_SESSION: u32 = 9;
const OF_JOB: u32 = 16;
/// Compartments by their identifiers.
const BY_GUID: u32 = 11;

/// The identifier that the default compartment has on every system.
const GUID: [u8; 16] = [0x82, 0x29, 0x06, 0xB1, 0x18, 0x2B, 0x4F, 0x4B, 0xB3, 0xD5, 0xA7, 0x8D, 0xDB, 0x9C, 0xDD, 0x49];
const DEFAULT: u32 = 1;

/// The parts of a row: what can be changed, what changes by itself, and what never does.
type Row = [Vec<u8>; 3];

/// The only row of a table with its key, if it is one of those about compartments.
fn row(module: u32, table: u32) -> Option<(Vec<u8>, Row)> {
    let id = DEFAULT.to_le_bytes();
    let compartment = || {
        let mut v = vec![0; 0x668];
        v[0x654..0x664].copy_from_slice(&GUID);
        v
    };
    let (key, changeable, fixed) = match (module, table) {
        (INTERFACES, COMPARTMENTS) => (id.to_vec(), compartment(), vec![]),
        (INTERFACES, BY_GUID) => (GUID.to_vec(), vec![], id.to_vec()),
        // With the scope, which is the whole compartment.
        (INTERFACES, OF_THREAD | OF_SESSION | OF_JOB) => (vec![], [id, [0; 4]].concat(), vec![]),
        _ => return None,
    };
    Some((key, [changeable, vec![], fixed]))
}

fn bytes(at: u64, len: usize) -> Vec<u8> {
    unsafe { vm::bytes(at, len) }
}
/// Copies what there is to where it is wanted, and nothing beyond.
fn copy(from: &[u8], to: u64, len: usize) {
    if to != 0 {
        unsafe { vm::store(to, &from[..from.len().min(len)]) };
    }
}

pub fn control(cx: &mut Cx) -> Result<(Status, u64)> {
    let (code, input) = (cx.d(5), cx.a(6));
    match code {
        WAIT => return Err(PENDING),
        REGISTER | DEREGISTER => return Ok((SUCCESS, 0)),
        PARAMETER | ROW | ROWS => {}
        _ => {
            gap!("network store request {code:#x}");
            return Err(NOT_SUPPORTED);
        }
    }
    // Only the fifth word is two numbers, and the last of a question for a parameter.
    let pointers = [0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13].map(|i| 4 * i);
    let given = narrow::widened(input, cx.d(7) as usize, if code == PARAMETER { &pointers[..8] } else { &pointers });
    let word = |i: usize| given.as_chunks().0.get(i).map(|w| u64::from_le_bytes(*w)).ok_or(INVALID_PARAMETER);
    let (id, table) = (word(2)?, word(3)? as u32);
    if id == 0 {
        return Err(INVALID_PARAMETER);
    }
    // A length and a kind come before the identifier.
    let module: u32 = unsafe { read(id + 8) };
    note!("network store {code:#x} module {module:x} table {table}");
    let found = row(module, table);
    if code == ROWS {
        let room = word(13)? as u32;
        let count = input + if narrow::pointer() == 4 { 4 * 14 } else { 8 * 13 };
        let Some((key, parts)) = found else {
            super::put(count, 0u32);
            return Ok((SUCCESS, 0));
        };
        super::put(count, 1u32);
        let wanted = [5, 7, 9, 11].map(|i| Ok::<_, Status>((word(i)?, word(i + 1)? as usize)));
        if room == 0 {
            let any = wanted.iter().any(|w| w.is_ok_and(|w| w.0 != 0));
            return Ok((if any { MORE_ENTRIES } else { SUCCESS }, 0));
        }
        for (part, w) in [&key].into_iter().chain(&parts).zip(wanted) {
            let (to, len) = w?;
            copy(part, to, len);
        }
        return Ok((SUCCESS, 0));
    }
    let given_key = bytes(word(5)?, word(6)? as u32 as usize);
    let Some((key, parts)) = found else {
        if given_key.is_empty() {
            gap!("network store: module {module:x} table {table}, which has no key");
        }
        return Err(NOT_FOUND);
    };
    if !key.is_empty() && key != given_key {
        return Err(NOT_FOUND);
    }
    if code == ROW {
        for (part, i) in parts.iter().zip([7, 9, 11]) {
            copy(part, word(i)?, word(i + 1)? as usize);
        }
        return Ok((SUCCESS, 0));
    }
    // One member: which part, where to, its length and its place.
    let (part, to, place) = (word(7)? as u32, word(8)?, word(9)?);
    let (len, at) = (place as u32 as usize, (place >> 32) as usize);
    let member = parts.get(part as usize).and_then(|p| p.get(at..at.checked_add(len)?)).ok_or(INVALID_PARAMETER)?;
    copy(member, to, len);
    Ok((SUCCESS, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compartments() {
        let (key, parts) = row(INTERFACES, COMPARTMENTS).unwrap();
        assert_eq!(key, [1, 0, 0, 0]);
        assert_eq!(parts[0][0x654..0x664], GUID);
        let (key, parts) = row(INTERFACES, BY_GUID).unwrap();
        assert_eq!((&key[..], &parts[2][..]), (&GUID[..], &[1, 0, 0, 0][..]));
        assert!(row(INTERFACES, 1).is_none() && row(0xEB00_4A00, COMPARTMENTS).is_none());
    }
}

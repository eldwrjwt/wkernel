//! What comes with a datagram beside its data: on which of the own addresses it arrived, and
//! whether a router on the way was busy. Windows and Linux have the same kind of list for it,
//! with other numbers, and with fields as wide as a pointer of the program.
use super::{adapter, afd::INVALID_ADDRESS_COMPONENT};
use crate::status::*;

const IP: i32 = libc::IPPROTO_IP;
const IPV6: i32 = libc::IPPROTO_IPV6;
/// Of Windows, for both versions.
const ARRIVAL: i32 = 19;
/// The same with a zone at the end.
const ARRIVAL_EX: i32 = 51;
const CONGESTION: i32 = 50;
/// The number of the loopback interface on every Windows.
const LOOPBACK: u32 = 1;

/// The options by which a socket asks for these, with the host's for them.
pub const WANTED: [(i32, u32, i32); 4] = [
    (IP, ARRIVAL as u32, libc::IP_PKTINFO),
    (IP, CONGESTION as u32, libc::IP_RECVTOS),
    (IPV6, ARRIVAL as u32, libc::IPV6_RECVPKTINFO),
    (IPV6, CONGESTION as u32, libc::IPV6_RECVTCLASS),
];

/// The entries of a list whose lengths have `w` bytes: level, kind and data.
fn entries(list: &[u8], w: usize) -> Option<Vec<(i32, i32, &[u8])>> {
    let (mut at, mut v) = (0, vec![]);
    while list.len() >= at + w + 8 {
        let len = (0..w).rev().fold(0usize, |n, i| n << 8 | usize::from(list[at + i]));
        let number = |p: usize| i32::from_le_bytes(list[p..p + 4].try_into().unwrap());
        let data = list.get(at + w + 8..at.checked_add(len)?)?;
        v.push((number(at + w), number(at + w + 4), data));
        at += len.next_multiple_of(w);
    }
    Some(v)
}
fn add(list: &mut Vec<u8>, w: usize, (level, kind): (i32, i32), data: &[u8]) {
    list.extend(&(w + 8 + data.len()).to_le_bytes()[..w]);
    list.extend(level.to_le_bytes());
    list.extend(kind.to_le_bytes());
    list.extend(data);
    list.resize(list.len().next_multiple_of(w), 0);
}

/// The host's list in the guest's form, as much as there is room for, and whether that was all.
/// `named`: it came from the server for names, so the host's address is not to be seen.
pub fn to_guest(list: &[u8], w: usize, room: usize, named: bool) -> (Vec<u8>, bool) {
    let mut v = vec![];
    let own = adapter::adapter().map_or([0; 4], |a| a.v4.0);
    for (level, kind, data) in entries(list, 8).unwrap_or_default() {
        let before = v.len();
        match (level, kind, data) {
            // The interface, the address that answers go out from, and the one it was sent to.
            (IP, libc::IP_PKTINFO, [_, _, _, _, _, _, _, _, a @ ..]) if a.len() == 4 => {
                let a = if named { &own[..] } else { a };
                let n = if a[0] == 127 { LOOPBACK } else { adapter::INDEX };
                add(&mut v, w, (IP, ARRIVAL), &[a, &n.to_le_bytes()].concat());
            }
            (IPV6, libc::IPV6_PKTINFO, a) if a.len() == 20 => {
                let mut a: [u8; 16] = a[..16].try_into().unwrap();
                if named {
                    a[12..].copy_from_slice(&own);
                }
                let here = a[..15] == [0; 15] || a[10..13] == [0xFF, 0xFF, 127];
                let n = if here { LOOPBACK } else { adapter::INDEX };
                add(&mut v, w, (IPV6, ARRIVAL), &[&a[..], &n.to_le_bytes()].concat());
            }
            (IP, libc::IP_TOS, [tos, ..]) | (IPV6, libc::IPV6_TCLASS, [tos, ..]) => {
                add(&mut v, w, (level, CONGESTION), &i32::from(tos & 3).to_le_bytes());
            }
            _ => {}
        }
        if v.len() > room {
            v.truncate(before);
            return (v, false);
        }
    }
    (v, true)
}

/// A guest's list for what it sends in the host's form. From which address, if it is an own one,
/// is not passed on: the way decides that.
pub fn to_host(list: &[u8], w: usize, own: impl Fn(&[u8]) -> bool) -> Result<Vec<u8>> {
    let mut v = vec![];
    for (level, kind, data) in entries(list, w).ok_or(INVALID_PARAMETER)? {
        match (level, kind, data.len()) {
            (IP, ARRIVAL, 8) | (IP, ARRIVAL_EX, 12) if own(&data[..4]) => {}
            (IPV6, ARRIVAL, 20) | (IPV6, ARRIVAL_EX, 24) if own(&data[..16]) => {}
            (IP | IPV6, ARRIVAL | ARRIVAL_EX, 8 | 12 | 20 | 24) => return Err(INVALID_ADDRESS_COMPONENT),
            (IP, CONGESTION, 4) => add(&mut v, 8, (IP, libc::IP_TOS), data),
            (IPV6, CONGESTION, 4) => add(&mut v, 8, (IPV6, libc::IPV6_TCLASS), data),
            _ => {
                gap!("sending with {level:#x} {kind:#x}, {} bytes", data.len());
                return Err(NOT_SUPPORTED);
            }
        }
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists() {
        let mut host = vec![];
        add(&mut host, 8, (IP, libc::IP_PKTINFO), &[9, 0, 0, 0, 1, 2, 3, 4, 127, 0, 0, 1]);
        add(&mut host, 8, (IP, libc::IP_TOS), &[0xB9]);
        assert_eq!(host.len(), 32 + 24);
        let (wide, all) = to_guest(&host, 8, 64, false);
        assert!(all);
        let arrival = [127, 0, 0, 1, 1, 0, 0, 0];
        assert_eq!(entries(&wide, 8).unwrap(), [(0, 19, &arrival[..]), (0, 50, &[1, 0, 0, 0][..])]);
        let (narrow, _) = to_guest(&host, 4, 64, false);
        assert_eq!((narrow.len(), &narrow[..4]), (20 + 16, &[20, 0, 0, 0][..]));
        // Not enough room for the second one, and none at all.
        assert_eq!(to_guest(&host, 8, 30, false), (wide[..24].to_vec(), false));
        assert_eq!(to_guest(&host, 8, 0, false), (vec![], false));

        let sent = to_host(&narrow, 4, |a| a == [127, 0, 0, 1]).unwrap();
        assert_eq!(entries(&sent, 8).unwrap(), [(0, libc::IP_TOS, &[1, 0, 0, 0][..])]);
        assert_eq!(to_host(&narrow, 4, |_| false), Err(INVALID_ADDRESS_COMPONENT));
        let mut zoned = vec![];
        add(&mut zoned, 8, (IP, ARRIVAL_EX), &[127, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(to_host(&zoned, 8, |a| a == [127, 0, 0, 1]), Ok(vec![]));
        assert_eq!(to_host(&zoned, 8, |_| false), Err(INVALID_ADDRESS_COMPONENT));
        assert_eq!(to_host(&[0xFF; 16], 8, |_| true), Err(INVALID_PARAMETER));
    }
}

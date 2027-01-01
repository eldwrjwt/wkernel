//! What programs ask the mount manager. There is one volume, and it has a drive letter and a
//! name that lasts.
use super::{Blob, Cx};
use crate::{
    fs::VOLUME,
    status::*,
    vm::{self, read},
};

/// The names of volumes, all or those that fit.
const POINTS: u32 = 0x6D_0008;
/// Where a volume is mounted: the one place to show, or all of them.
const PATH: u32 = 0x6D_0030;
const PATHS: u32 = 0x6D_0034;
/// Whether new volumes are mounted.
const AUTOMATIC: u32 = 0x6D_003C;

pub const DEVICE: &str = r"\Device\HarddiskVolume1";
const LETTER: &str = r"\DosDevices\C:";

/// What tells the volume from others: as on a disk with a partition table of the old kind, the
/// signature of the disk and the offset of the partition. The lasting name says the same.
const UNIQUE: [u8; 12] = [0xDE, 0xC0, 0x00, 0x1D, 0, 0, 0x10, 0, 0, 0, 0, 0];

fn wide(s: &str) -> Vec<u8> {
    Blob::default().wide(s).0
}

/// One entry for each name; each has the name, what is unique and the device, by offset.
fn points(names: &[&str]) -> Vec<u8> {
    let (mut head, mut tail) = (Blob::default(), vec![]);
    let start = 8 + 24 * names.len();
    for n in names {
        for part in [wide(n), UNIQUE.to_vec(), wide(DEVICE)] {
            head = head.d((start + tail.len()) as u32).w(part.len() as u16).w(0);
            tail.extend(part);
        }
    }
    let b = Blob::default().d((start + tail.len()) as u32).d(names.len() as u32);
    [b.0, head.0, tail].concat()
}

/// The names that fit a request for points: any of its three parts may say which.
fn chosen(name: &[u8], unique: &[u8], device: &[u8]) -> Vec<&'static str> {
    let same = |a: &[u8], b: &str| {
        let text: Vec<u16> = a.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&text).eq_ignore_ascii_case(b)
    };
    let all = [LETTER, VOLUME].into_iter();
    all.filter(|n| name.is_empty() || same(name, n))
        .filter(|_| unique.is_empty() || unique == UNIQUE)
        .filter(|n| device.is_empty() || same(device, DEVICE) || same(device, n))
        .collect()
}

/// A request to the mount manager: the status, and what it puts out. What does not fit is cut
/// off, but the size at the start is always that of the whole.
pub fn control(cx: &mut Cx) -> Result<(Status, u64)> {
    let (code, input, len) = (cx.d(5), cx.a(6), cx.d(7) as usize);
    let bytes = |at: usize, n: usize| -> Result<Vec<u8>> {
        if at + n > len {
            return Err(INVALID_PARAMETER);
        }
        Ok((at..at + n).map(|i| unsafe { read(input + i as u64) }).collect())
    };
    let answer = match code {
        POINTS if len >= 24 => {
            let part = |i: u64| {
                let (at, n): (u32, u16) = unsafe { (read(input + 8 * i), read(input + 8 * i + 4)) };
                if at == 0 { Ok(vec![]) } else { bytes(at as usize, n.into()) }
            };
            let names = chosen(&part(0)?, &part(1)?, &part(2)?);
            if names.is_empty() {
                return Err(OBJECT_NAME_NOT_FOUND);
            }
            points(&names)
        }
        PATH | PATHS if len >= 2 => {
            let name = bytes(2, unsafe { read::<u16>(input) }.into())?;
            if chosen(&[], &[], &name).is_empty() {
                return Err(OBJECT_NAME_NOT_FOUND);
            }
            let list = Blob::default().wide("C:").w(0).w(0).0;
            [Blob::default().d(list.len() as u32).0, list].concat()
        }
        AUTOMATIC => Blob::default().d(1).0,
        _ => {
            gap!("mount manager request {code:#x}");
            return Err(INVALID_DEVICE_REQUEST);
        }
    };
    let (out, room) = (cx.a(8), cx.d(9) as usize);
    if room < 4 {
        return Err(BUFFER_TOO_SMALL);
    }
    let n = answer.len().min(room);
    unsafe { vm::store(out, &answer[..n]) };
    Ok((if n < answer.len() { BUFFER_OVERFLOW } else { SUCCESS }, n as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_chosen_by_any_part() {
        assert_eq!(chosen(&[], &[], &[]), [LETTER, VOLUME]);
        assert_eq!(chosen(&wide(r"\dosdevices\c:"), &[], &[]), [LETTER]);
        assert_eq!(chosen(&[], &UNIQUE, &wide(DEVICE)).len(), 2);
        assert!(chosen(&[], &[], &wide(r"\Device\HarddiskVolume2")).is_empty());
    }

    #[test]
    fn points_lie_behind_the_entries() {
        let p = points(&[LETTER]);
        assert_eq!(p[..14], [(32 + 28 + 12 + 46), 0, 0, 0, 1, 0, 0, 0, 32, 0, 0, 0, 28, 0]);
        assert_eq!(p[32..60], wide(LETTER));
    }
}

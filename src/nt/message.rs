//! How ALPC messages and their attributes are laid out in memory. wow64.dll passes on both as the
//! 32-bit program has them, and says so with a flag. The RPC library knows that it is there: its
//! messages begin as those of 64 bits do, which it says with another.
use super::{Blob, narrow};
use crate::{status::*, vm};

/// What a message begins with.
pub const HEADER: usize = 0x28;
const NARROW_HEADER: usize = 0x18;
const NARROW: u32 = 1 << 31;
const NARROW_WITH_WIDE_HEADER: u32 = 1 << 30;

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Form {
    pub header: usize,
    /// Of attributes, and of handles that are given back.
    pub narrow: bool,
}
impl Form {
    pub const WIDE: Form = Form { header: HEADER, narrow: false };

    /// That of a call with these flags.
    pub fn of(flags: u32) -> Form {
        let narrow = flags & NARROW != 0 && narrow::here();
        let short = narrow && flags & NARROW_WITH_WIDE_HEADER == 0;
        Form { header: if short { NARROW_HEADER } else { HEADER }, narrow }
    }
    /// That of a message, by the sizes at its beginning: without and with the header.
    fn at(p: u64) -> Form {
        let [n, all]: [u16; 2] = unsafe { vm::read(p) };
        let short = usize::from(all) == usize::from(n) + NARROW_HEADER && narrow::here();
        Form { header: if short { NARROW_HEADER } else { HEADER }, narrow: short }
    }
    /// Where the number of a message is, and the process and thread that it comes from.
    fn places(self) -> (u64, [u64; 2]) {
        if self.header == HEADER { (0x18, [0x8, 0x10]) } else { (0x10, [0x8, 0xC]) }
    }
    /// What of a buffer of this size is there for a header of 64 bits and data.
    pub fn room(self, room: Option<u64>) -> Option<u64> {
        room.map(|r| r + (HEADER - self.header) as u64)
    }
}

/// A message of the guest: number, type and payload.
pub struct Raw {
    pub id: u32,
    pub kind: u16,
    pub data: Vec<u8>,
}
pub fn read(p: u64) -> Raw {
    let header = Form::at(p).header as u64;
    unsafe {
        let n = vm::read::<u16>(p) as usize;
        Raw { id: id(p), kind: vm::read(p + 4), data: vm::bytes(p + header, n) }
    }
}
pub fn id(p: u64) -> u32 {
    unsafe { vm::read(p + Form::at(p).places().0) }
}
pub fn set_id(p: u64, id: u32) {
    unsafe { vm::write(p + Form::at(p).places().0, id) }
}
/// The process and the thread that sent it.
pub fn sender(p: u64) -> [u32; 2] {
    Form::at(p).places().1.map(|at| unsafe { vm::read(p + at) })
}

/// Writes a message into a buffer of `room` bytes, or fails and says how much it takes.
pub fn write(p: u64, form: Form, room: Option<u64>, id: u32, kind: u16, from: (u32, u32), data: &[u8]) -> Result<u64> {
    let total = (form.header + data.len()) as u64;
    if room.is_some_and(|r| r < total) {
        return Err(BUFFER_TOO_SMALL);
    }
    if p != 0 {
        let b = Blob::default().w(data.len() as u16).w(total as u16).w(kind).w(0);
        let b = match form.header {
            HEADER => b.q(from.0.into()).q(from.1.into()).d(id).d(0).q(0),
            _ => b.d(from.0).d(from.1).d(id).d(0),
        };
        unsafe {
            vm::store(p, &b.0);
            vm::store(p + form.header as u64, data);
        }
    }
    Ok(total)
}

/// What an attribute consists of: numbers, addresses, and handles, which have a sign.
#[derive(Clone, Copy, PartialEq)]
enum Part {
    N,
    A,
    H,
}
use Part::*;
/// All, by their flags and in the order they have in memory.
const ATTRIBUTES: [(u32, &[Part]); 7] = [
    // Security: the quality of service, and a context.
    (1 << 31, &[N, A, H]),
    // A view: section, address, size.
    (1 << 30, &[N, H, A, A]),
    // What the port and the message are to the program, and numbers.
    (1 << 29, &[A, A, N, N, N]),
    (1 << 28, &[N, H, N, N]),
    // The token, in three numbers of two parts each.
    (1 << 27, &[N, N, N, N, N, N]),
    // An event, and a ticket for work on behalf of somebody.
    (1 << 26, &[H]),
    (1 << 25, &[N, N]),
];

/// The attributes of a call in the form for 64 bits.
pub struct Attributes {
    at: u64,
    /// Those of a 32-bit program are there, and this is what they are made into.
    narrow: Option<(u64, Vec<u64>)>,
}
impl Attributes {
    pub fn new(form: Form, at: u64) -> Attributes {
        if !form.narrow || at == 0 {
            return Attributes { at, narrow: None };
        }
        let mut wide = vec![0u64; 24];
        let to = wide.as_mut_ptr() as u64;
        unsafe { vm::write(to, vm::read::<[u32; 2]>(at)) };
        each(unsafe { vm::read(at) }, |_, part, a, b| unsafe {
            match part {
                N => vm::write(to + b, vm::read::<u32>(at + a)),
                A => vm::write(to + b, u64::from(vm::read::<u32>(at + a))),
                H => vm::write(to + b, i64::from(vm::read::<i32>(at + a))),
            }
        });
        Attributes { at: to, narrow: Some((at, wide)) }
    }
    pub fn at(&self) -> u64 {
        self.at
    }
    /// Lets the program have what the call has written.
    pub fn give(self) {
        let Some((to, wide)) = self.narrow else { return };
        let from = wide.as_ptr() as u64;
        let [all, valid]: [u32; 2] = unsafe { vm::read(from) };
        each(all, |which, _, a, b| {
            if valid & which != 0 {
                unsafe { vm::write(to + a, vm::read::<u32>(from + b)) };
            }
        });
        unsafe { vm::write(to + 4, valid) };
    }
}

/// Goes through the parts of these attributes, and where they are in both forms.
fn each(all: u32, mut f: impl FnMut(u32, Part, u64, u64)) {
    let (mut narrow, mut wide) = (8, 8u64);
    for (which, parts) in ATTRIBUTES.iter().filter(|a| all & a.0 != 0) {
        for p in *parts {
            let size = if *p == N { 4 } else { 8 };
            wide = wide.next_multiple_of(size);
            f(*which, *p, narrow, wide);
            narrow += 4;
            wide += size;
        }
        wide = wide.next_multiple_of(8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_in_both_forms() {
        let form = Form { header: HEADER, narrow: true };
        // A view, a context and a handle; the last is not there.
        let mut from = [0x7000_0000u32, 0x6000_0000, 1, 0xFFFF_FFFE, 0x9000_0000, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 99];
        let a = Attributes::new(form, from.as_mut_ptr() as u64);
        let wide: [u64; 12] = unsafe { vm::read(a.at()) };
        assert_eq!(wide[..5], [0x6000_0000_7000_0000, 1, -2i64 as u64, 0x9000_0000, 4]);
        assert_eq!(wide[5..9], [5, 6, 7 | 8 << 32, 9]);
        assert_eq!(wide[9..], [10, 11, 12 | 13 << 32]);
        unsafe {
            vm::write(a.at() + 4, 0x3000_0000u32);
            vm::write(a.at() + 8, [20u64; 11]);
        }
        a.give();
        assert_eq!(from[..6], [0x7000_0000, 0x3000_0000, 1, 0xFFFF_FFFE, 0x9000_0000, 4]);
        assert_eq!(from[6..], [20, 20, 20, 0, 20, 20, 20, 20, 0, 99]);
    }

    #[test]
    fn messages_in_both_forms() {
        let mut b = [0u32; 16];
        let p = b.as_mut_ptr() as u64;
        let short = Form { header: NARROW_HEADER, narrow: true };
        assert_eq!(write(p, short, Some(0x1B), 7, 2, (3, 4), &[9; 4]), Err(BUFFER_TOO_SMALL));
        assert_eq!(write(p, short, Some(0x1C), 7, 2, (3, 4), &[9; 4]), Ok(0x1C));
        assert_eq!(b[..8], [0x1C_0004, 2, 3, 4, 7, 0, 0x0909_0909, 0]);
        assert_eq!(write(p, Form::WIDE, None, 7, 2, (3, 4), &[9; 4]), Ok(0x2C));
        assert_eq!(b[..11], [0x2C_0004, 2, 3, 0, 4, 0, 7, 0, 0, 0, 0x0909_0909]);
        assert_eq!((id(p), sender(p), read(p).data), (7, [3, 4], vec![9; 4]));
    }
}

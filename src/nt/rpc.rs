//! The kernel as a client of a service that is called through RPC on the same machine: a binding to
//! one interface, and calls that wait for their answer. What the messages look like was seen in
//! those between programs and services here; the parameters are in the network data representation
//! (DCE 1.1: RPC, chapter 14), little-endian and with pointers of four bytes.
use super::alpc::{Line, Port};
use crate::status::*;
use std::{sync::Arc, time::Instant};

const BIND: u32 = 1;
const FAULT: u32 = 2;
const RESPONSE: u32 = 3;
/// Of the ways to write parameters, the one that is above.
const NDR: u32 = 1;
const UNKNOWN_IF: Status = 0xC002_0012;
const CALL_FAILED: Status = 0xC002_001B;
const PROTOCOL_ERROR: Status = 0xC002_001D;

/// An identifier and its version, major and minor.
pub struct Interface(pub [u8; 16], pub [u16; 2]);

fn word(b: &[u8], i: usize) -> Option<u32> {
    b.get(4 * i..4 * i + 4).map(|w| u32::from_le_bytes(w.try_into().unwrap()))
}

fn bind(i: &Interface) -> Vec<u8> {
    let mut b = vec![0; 0x48];
    b[..4].copy_from_slice(&BIND.to_le_bytes());
    b[0xC..0x1C].copy_from_slice(&i.0);
    b[0x1C..0x1E].copy_from_slice(&i.1[0].to_le_bytes());
    b[0x1E..0x20].copy_from_slice(&i.1[1].to_le_bytes());
    b[0x20..0x24].copy_from_slice(&NDR.to_le_bytes());
    b
}
fn is_bound(b: &[u8]) -> Result<()> {
    let ok = word(b, 0) == Some(BIND) && word(b, 2) == Some(0) && word(b, 8) == Some(NDR);
    if ok { Ok(()) } else { Err(UNKNOWN_IF) }
}
fn request(call: u32, procedure: u32, parameters: &[u8]) -> Vec<u8> {
    // The fifth word is which of the ways is taken, by its place.
    let mut b: Vec<u8> = [0, 0, 0, call, 0, procedure].map(u32::to_le_bytes).concat();
    b.resize(0x40, 0);
    b.extend(parameters);
    b
}
/// The results in an answer.
fn response(b: &[u8], call: u32) -> Result<&[u8]> {
    if word(b, 3) != Some(call) {
        return Err(PROTOCOL_ERROR);
    }
    match word(b, 0) {
        Some(RESPONSE) => b.get(0x18..).ok_or(PROTOCOL_ERROR),
        Some(FAULT) => {
            note!("a call of the kernel's fails with {:x?}", word(b, 2));
            Err(CALL_FAILED)
        }
        _ => Err(PROTOCOL_ERROR),
    }
}

/// A connection to a service for one interface.
pub struct Binding {
    line: Line,
    calls: u32,
}
impl Binding {
    pub fn new(server: &Arc<Port>, i: &Interface, until: Instant) -> Result<Binding> {
        let line = Line::new(server, until)?;
        is_bound(&line.ask(bind(i), until)?)?;
        Ok(Binding { line, calls: 0 })
    }
    /// Calls a procedure and gives its results. After an error the binding is to be let go.
    pub fn call(&mut self, procedure: u32, parameters: &[u8], until: Instant) -> Result<Vec<u8>> {
        self.calls += 1;
        let answer = self.line.ask(request(self.calls, procedure, parameters), until)?;
        response(&answer, self.calls).map(<[u8]>::to_vec)
    }
}

/// Parameters as they are written down.
#[derive(Default)]
pub struct Parameters {
    pub data: Vec<u8>,
    pointers: u32,
}
impl Parameters {
    fn align(&mut self, to: usize) {
        self.data.resize(self.data.len().next_multiple_of(to), 0);
    }
    /// Also an enumeration, which has two bytes.
    pub fn short(&mut self, v: u16) -> &mut Self {
        self.align(2);
        self.data.extend(v.to_le_bytes());
        self
    }
    pub fn long(&mut self, v: u32) -> &mut Self {
        self.align(4);
        self.data.extend(v.to_le_bytes());
        self
    }
    pub fn guid(&mut self, v: &[u8; 16]) -> &mut Self {
        self.align(4);
        self.data.extend(v);
        self
    }
    /// A pointer in a structure; what it leads to comes after that.
    pub fn pointer(&mut self, is: bool) -> &mut Self {
        if !is {
            return self.long(0);
        }
        self.pointers += 1;
        self.long(0x2_0000 + 4 * (self.pointers - 1))
    }
    /// The bytes that a pointer leads to, with their number.
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.long(v.len() as u32);
        self.data.extend(v);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_are_aligned_and_pointers_numbered() {
        let mut p = Parameters::default();
        p.short(1).long(2).pointer(true).pointer(false).pointer(true).bytes(&[9, 8, 7]).short(5).long(6);
        let want = [
            &[1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 4, 0, 2, 0, 3, 0, 0, 0, 9, 8, 7, 0, 5, 0, 0, 0][..],
            &[6, 0, 0, 0],
        ];
        assert_eq!(p.data, want.concat());
    }
    #[test]
    fn binds() {
        let i = Interface([7; 16], [1, 0]);
        let mut b = bind(&i);
        assert_eq!((b.len(), word(&b, 0), word(&b, 7), word(&b, 8)), (0x48, Some(1), Some(1), Some(1)));
        assert_eq!(is_bound(&b), Ok(()));
        // The other way of writing was chosen, or none.
        b[0x20] = 2;
        assert_eq!(is_bound(&b), Err(UNKNOWN_IF));
        assert_eq!(is_bound(&b[..0x20]), Err(UNKNOWN_IF));
        assert_eq!(is_bound(&[]), Err(UNKNOWN_IF));
    }
    #[test]
    fn answers() {
        let words = |w: &[u32]| w.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
        let r = request(3, 8, &[1, 2]);
        assert_eq!((r.len(), word(&r, 0), word(&r, 3), word(&r, 5)), (0x42, Some(0), Some(3), Some(8)));
        let b = words(&[3, 0, 0, 3, 0, 0, 0x57]);
        assert_eq!(response(&b, 3), Ok(&[0x57, 0, 0, 0][..]));
        assert_eq!(response(&b, 4), Err(PROTOCOL_ERROR));
        for n in 0..0x18 {
            assert!(response(&b[..n], 3).is_err());
        }
        assert_eq!(response(&words(&[2, 0, 0x8032_0003, 3, 1]), 3), Err(CALL_FAILED));
        assert_eq!(response(&words(&[9, 0, 0, 3, 1]), 3), Err(PROTOCOL_ERROR));
    }
}

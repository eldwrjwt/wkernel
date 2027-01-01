//! What of an executable file is signed: all but the sum in its header, where the signature is, and
//! the signature, which has to be the end of the file.
use crate::{Error::*, Hash, Result};
use std::ops::Range;

pub struct Pe<'a> {
    file: &'a [u8],
    checksum: usize,
    /// The entry of the header that says where the signatures are.
    entry: usize,
    signatures: Range<usize>,
}

fn word<const N: usize>(b: &[u8], at: usize) -> Result<[u8; N]> {
    b.get(at..).and_then(|b| b.first_chunk()).copied().ok_or(Broken)
}
fn u32_at(b: &[u8], at: usize) -> Result<usize> {
    Ok(u32::from_le_bytes(word(b, at)?) as usize)
}

impl<'a> Pe<'a> {
    pub fn parse(file: &'a [u8]) -> Result<Self> {
        let at = u32_at(file, 0x3C)?;
        if !file.starts_with(b"MZ") || word(file, at)? != *b"PE\0\0" {
            return Err(Broken);
        }
        let optional = at + 24;
        let list = optional + match u16::from_le_bytes(word(file, optional)?) {
            0x10B => 92,
            0x20B => 108,
            _ => return Err(Broken),
        };
        // The fifth entry is where the signatures are, by their place in the file.
        let entry = list + 4 + 4 * 8;
        let none = file.len()..file.len();
        let size = usize::from(u16::from_le_bytes(word(file, at + 20)?));
        if u32_at(file, list)? <= 4 || entry + 8 > optional + size {
            return Err(Unsigned);
        }
        let (start, len) = (u32_at(file, entry)?, u32_at(file, entry + 4)?);
        let signatures = match (start, len) {
            (0, 0) => none,
            _ if start >= entry + 8 && start.checked_add(len) == Some(file.len()) => start..file.len(),
            _ => return Err(Broken),
        };
        Ok(Pe { file, checksum: optional + 64, entry, signatures })
    }

    pub fn sum(&self, hash: Hash) -> Vec<u8> {
        let (f, end) = (self.file, self.signatures.start);
        let parts = [&f[..self.checksum], &f[self.checksum + 4..self.entry], &f[self.entry + 8..end]];
        // Who signs fills up the file to a multiple of eight.
        let fill = end.next_multiple_of(8) - end;
        hash.sum(parts.into_iter().chain([&[0; 8][..fill]]))
    }

    /// The signatures in the file: WIN_CERTIFICATE, of which only the kind for these is taken.
    pub fn signatures(&self) -> impl Iterator<Item = Result<&'a [u8]>> {
        let mut rest = &self.file[self.signatures.clone()];
        std::iter::from_fn(move || {
            while !rest.is_empty() {
                let Ok((len, kind)) = u32_at(rest, 0).and_then(|n| Ok((n, word::<4>(rest, 4)?))) else {
                    rest = &[];
                    return Some(Err(Broken));
                };
                let Some(data) = rest.get(8..len) else {
                    rest = &[];
                    return Some(Err(Broken));
                };
                rest = rest.get(len.next_multiple_of(8)..).unwrap_or_default();
                // Revision 2, PKCS_SIGNED_DATA
                if kind == [0, 2, 2, 0] {
                    return Some(Ok(data));
                }
            }
            None
        })
    }
}

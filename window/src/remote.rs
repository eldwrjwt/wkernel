//! The other end: a server of the remote framebuffer protocol, RFC 6143, which is wkernel with
//! `--vnc`, but may be any that asks for no password.
use std::{
    io::{BufReader, Error, ErrorKind, Read, Result, Write},
    net::TcpStream,
};

const RAW: i32 = 0;
const HEXTILE: i32 = 5;
/// QEMU's messages with the scan codes of keys.
const SCAN_CODES: i32 = -258;
/// The screen has another size from now on.
const SIZE: i32 = -223;
/// Four bytes: blue, green, red and one without a meaning.
const FORMAT: [u8; 16] = [32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0];
const PIXEL: usize = 4;
/// Larger screens than this are not believed.
const MOST: usize = 1 << 14;

fn bad(why: &str) -> Error {
    Error::new(ErrorKind::InvalidData, why)
}

pub enum Line {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
}
impl Line {
    /// A path, which has a slash, `HOST:PORT`, or `:N` for display N of this machine.
    pub fn open(place: &str) -> Result<Line> {
        if place.contains(['/', '\\']) {
            #[cfg(unix)]
            return std::os::unix::net::UnixStream::connect(place).map(Line::Unix);
            #[cfg(not(unix))]
            return Err(Error::new(ErrorKind::Unsupported, "sockets with a path are for Unix only"));
        }
        let s = match place.strip_prefix(':').map(|n| n.parse::<u16>()) {
            Some(Ok(n)) if n < 100 => TcpStream::connect(("127.0.0.1", 5900 + n))?,
            Some(_) => return Err(Error::new(ErrorKind::InvalidInput, "displays have the numbers 0 to 99")),
            None => TcpStream::connect(place)?,
        };
        s.set_nodelay(true)?;
        Ok(Line::Tcp(s))
    }
    pub fn another(&self) -> Result<Line> {
        Ok(match self {
            Line::Tcp(s) => Line::Tcp(s.try_clone()?),
            #[cfg(unix)]
            Line::Unix(s) => Line::Unix(s.try_clone()?),
        })
    }
}
impl Read for Line {
    fn read(&mut self, b: &mut [u8]) -> Result<usize> {
        match self {
            Line::Tcp(s) => s.read(b),
            #[cfg(unix)]
            Line::Unix(s) => s.read(b),
        }
    }
}
impl Write for Line {
    fn write(&mut self, b: &[u8]) -> Result<usize> {
        match self {
            Line::Tcp(s) => s.write(b),
            #[cfg(unix)]
            Line::Unix(s) => s.write(b),
        }
    }
    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

pub struct Picture {
    pub w: usize,
    pub h: usize,
    pub pixels: Vec<u8>,
    /// The lines that are new since somebody last looked: the first, and that after the last.
    pub new: (usize, usize),
}
impl Picture {
    fn new(w: usize, h: usize) -> Picture {
        Picture { w, h, pixels: vec![0; w * h * PIXEL], new: (0, h) }
    }
    pub fn line(&self) -> usize {
        self.w * PIXEL
    }
    fn row(&mut self, x: usize, y: usize, w: usize) -> &mut [u8] {
        let at = (y * self.w + x) * PIXEL;
        &mut self.pixels[at..at + w * PIXEL]
    }
    fn fill(&mut self, r: Rect, colour: [u8; PIXEL]) {
        for y in r.y..r.y + r.h {
            self.row(r.x, y, r.w).as_chunks_mut().0.fill(colour);
        }
    }
    fn copy(&mut self, r: Rect, pixels: &[u8]) {
        for (y, from) in (r.y..).zip(pixels.chunks_exact(r.w * PIXEL)) {
            self.row(r.x, y, r.w).copy_from_slice(from);
        }
    }
}

#[derive(Clone, Copy)]
struct Rect {
    x: usize,
    y: usize,
    w: usize,
    h: usize,
}

pub struct Remote<R> {
    from: R,
    pub name: String,
}
impl<R: Read> Remote<R> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut b = [0; N];
        self.from.read_exact(&mut b)?;
        Ok(b)
    }
    fn word(&mut self) -> Result<usize> {
        Ok(u16::from_be_bytes(self.take()?).into())
    }
    fn many(&mut self, n: usize) -> Result<Vec<u8>> {
        let mut b = vec![0; n];
        self.from.read_exact(&mut b)?;
        Ok(b)
    }
    /// A text with its length before it.
    fn text(&mut self) -> Result<String> {
        match u32::from_be_bytes(self.take()?) {
            n if n > 1 << 20 => Err(bad("a text that is too long")),
            n => Ok(String::from_utf8_lossy(&self.many(n as usize)?).into_owned()),
        }
    }

    /// The greeting, up to the size of the screen.
    pub fn greet(from: R, to: &mut impl Write) -> Result<(Self, Picture)> {
        let mut s = Remote { from, name: String::new() };
        let version: [u8; 12] = s.take()?;
        if !version.starts_with(b"RFB ") {
            return Err(bad("this is no VNC server"));
        }
        if version < *b"RFB 003.008\n" {
            return Err(bad("the server's version of the protocol is too old"));
        }
        to.write_all(b"RFB 003.008\n")?;
        let kinds = s.take::<1>()?[0];
        if kinds == 0 {
            return Err(bad(&s.text()?));
        }
        if !s.many(kinds.into())?.contains(&1) {
            return Err(bad("the server asks for a password, which this program has none for"));
        }
        to.write_all(&[1])?;
        if s.take::<4>()? != [0; 4] {
            return Err(bad(&s.text()?));
        }
        // Others may look on.
        to.write_all(&[1])?;
        let (w, h) = (s.word()?, s.word()?);
        s.take::<16>()?;
        s.name = s.text()?;
        if !(1..=MOST).contains(&w) || !(1..=MOST).contains(&h) {
            return Err(bad("a screen of an impossible size"));
        }
        let mut b = vec![0, 0, 0, 0];
        b.extend(FORMAT);
        b.extend([2, 0, 0, 4]);
        [HEXTILE, SCAN_CODES, SIZE, RAW].iter().for_each(|e| b.extend(e.to_be_bytes()));
        to.write_all(&b)?;
        Ok((s, Picture::new(w, h)))
    }

    /// Reads messages up to one that changes the picture, or also its size. `with` gives the picture for a moment.
    pub fn update(&mut self, size: &mut (usize, usize), with: &mut dyn FnMut(&mut dyn FnMut(&mut Picture))) -> Result<()> {
        loop {
            match self.take::<1>()?[0] {
                0 => break,
                1 => {
                    // Colours of a palette, which we have not asked for.
                    self.take::<3>()?;
                    let n = self.word()?;
                    self.many(6 * n)?;
                }
                2 => {}
                3 => {
                    self.take::<3>()?;
                    self.text()?;
                }
                _ => return Err(bad("an unknown message of the server")),
            }
        }
        self.take::<1>()?;
        for _ in 0..self.word()? {
            let r = Rect { x: self.word()?, y: self.word()?, w: self.word()?, h: self.word()? };
            let kind = i32::from_be_bytes(self.take()?);
            if kind == SCAN_CODES {
                continue;
            }
            if kind == SIZE {
                if !(1..=MOST).contains(&r.w) || !(1..=MOST).contains(&r.h) {
                    return Err(bad("a screen of an impossible size"));
                }
                *size = (r.w, r.h);
                with(&mut |p| *p = Picture::new(r.w, r.h));
                continue;
            }
            if r.x + r.w > size.0 || r.y + r.h > size.1 {
                return Err(bad("a part that is outside of the picture"));
            }
            if r.w == 0 || r.h == 0 {
                continue;
            }
            match kind {
                RAW => {
                    let b = self.many(r.w * r.h * PIXEL)?;
                    with(&mut |p| p.copy(r, &b));
                }
                HEXTILE => self.hextile(r, with)?,
                _ => return Err(bad("an encoding that we have not asked for")),
            }
            with(&mut |p| p.new = (p.new.0.min(r.y), p.new.1.max(r.y + r.h)));
        }
        Ok(())
    }
    fn hextile(&mut self, all: Rect, with: &mut dyn FnMut(&mut dyn FnMut(&mut Picture))) -> Result<()> {
        let (mut back, mut front) = ([0; PIXEL], [0; PIXEL]);
        for y in (all.y..all.y + all.h).step_by(16) {
            for x in (all.x..all.x + all.w).step_by(16) {
                let r = Rect { x, y, w: 16.min(all.x + all.w - x), h: 16.min(all.y + all.h - y) };
                let kind = self.take::<1>()?[0];
                if kind & 1 != 0 {
                    let b = self.many(r.w * r.h * PIXEL)?;
                    with(&mut |p| p.copy(r, &b));
                    continue;
                }
                if kind & 2 != 0 {
                    back = self.take()?;
                }
                if kind & 4 != 0 {
                    front = self.take()?;
                }
                let mut parts = vec![(r, back)];
                if kind & 8 != 0 {
                    for _ in 0..self.take::<1>()?[0] {
                        let colour = if kind & 16 != 0 { self.take()? } else { front };
                        let [at, size] = self.take()?.map(usize::from);
                        let part = Rect { x: at >> 4, y: at & 15, w: (size >> 4) + 1, h: (size & 15) + 1 };
                        if part.x + part.w > r.w || part.y + part.h > r.h {
                            return Err(bad("a part that is outside of its tile"));
                        }
                        parts.push((Rect { x: x + part.x, y: y + part.y, ..part }, colour));
                    }
                }
                with(&mut |p| parts.iter().for_each(|(r, colour)| p.fill(*r, *colour)));
            }
        }
        Ok(())
    }
}
impl Remote<BufReader<Line>> {
    pub fn connect(place: &str) -> Result<(Self, Picture, Line)> {
        let mut to = Line::open(place)?;
        let (s, p) = Remote::greet(BufReader::with_capacity(1 << 16, to.another()?), &mut to)?;
        Ok((s, p, to))
    }
}

/// Asks for the picture, or for what will have changed in it.
pub fn ask(changes: bool, w: usize, h: usize) -> [u8; 10] {
    let ([a, b], [c, d]) = ((w as u16).to_be_bytes(), (h as u16).to_be_bytes());
    [3, changes.into(), 0, 0, 0, 0, a, b, c, d]
}
pub fn key(code: u8, down: bool) -> [u8; 12] {
    [255, 0, 0, down.into(), 0, 0, 0, 0, 0, 0, 0, code]
}
pub fn pointer(buttons: u8, x: u16, y: u16) -> [u8; 6] {
    let ([a, b], [c, d]) = (x.to_be_bytes(), y.to_be_bytes());
    [5, buttons, a, b, c, d]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn greeting(w: u16, h: u16) -> Vec<u8> {
        let mut b = b"RFB 003.008\n\x01\x01\0\0\0\0".to_vec();
        b.extend(w.to_be_bytes());
        b.extend(h.to_be_bytes());
        b.extend(FORMAT);
        b.extend(b"\0\0\0\x02me");
        b
    }
    /// A server that says `b` after the greeting, and a picture of 20 by 18.
    fn after(b: &[u8]) -> Result<Picture> {
        let all = [&greeting(20, 18), b].concat();
        let (mut s, mut p) = Remote::greet(&all[..], &mut vec![])?;
        assert_eq!(s.name, "me");
        p.new = (usize::MAX, 0);
        s.update(&mut (20, 18), &mut |f| f(&mut p))?;
        Ok(p)
    }
    fn at(p: &Picture, x: usize, y: usize) -> u8 {
        p.pixels[(y * p.w + x) * PIXEL]
    }

    #[test]
    fn raw() {
        // A bell before the picture.
        let p = after(b"\x02\0\0\0\x01\0\x03\0\x04\0\x02\0\x01\0\0\0\0\x07\x07\x07\x07\x08\x08\x08\x08").unwrap();
        assert_eq!((at(&p, 2, 4), at(&p, 3, 4), at(&p, 4, 4), at(&p, 5, 4), p.new), (0, 7, 8, 0, (4, 5)));
    }
    #[test]
    fn tiles() {
        let mut b = b"\0\0\0\x01\0\0\0\0\0\x14\0\x12\0\0\0\x05".to_vec();
        // Two colours and a part; the same ground at the right; a part with a colour of its own; pixels.
        b.extend(b"\x0E\x01\x01\x01\x01\x02\x02\x02\x02\x01\x12\x10\0\x18\x01\x09\x09\x09\x09\x00\x00\x01");
        b.extend([5; 4 * 2 * PIXEL]);
        let p = after(&b).unwrap();
        assert_eq!([at(&p, 0, 0), at(&p, 1, 2), at(&p, 2, 2), at(&p, 3, 2), at(&p, 1, 3)], [1, 2, 2, 1, 1]);
        assert_eq!([at(&p, 19, 15), at(&p, 0, 16), at(&p, 1, 16), at(&p, 16, 16), at(&p, 19, 17)], [1, 9, 1, 5, 5]);
        assert_eq!(p.new, (0, 18));
    }
    #[test]
    fn another_size() {
        // And a part that was outside before.
        let p = after(b"\0\0\0\x02\0\0\0\0\0\x1e\0\x05\xff\xff\xff\x21\0\x1d\0\x04\0\x01\0\x01\0\0\0\0\x07\x07\x07\x07").unwrap();
        assert_eq!((p.w, p.h, at(&p, 29, 4), at(&p, 28, 4), p.new), (30, 5, 7, 0, (0, 5)));
        assert!(after(b"\0\0\0\x01\0\0\0\0\0\0\0\x05\xff\xff\xff\x21").is_err());
    }
    #[test]
    fn nonsense() {
        // Outside of the picture, outside of a tile, not asked for, an unknown message, no end.
        assert!(after(b"\0\0\0\x01\0\x13\0\0\0\x02\0\x01\0\0\0\0").is_err());
        assert!(after(b"\0\0\0\x01\0\0\0\0\0\x04\0\x04\0\0\0\x05\x08\x01\x30\x10").is_err());
        assert!(after(b"\0\0\0\x01\0\0\0\0\0\x01\0\x01\0\0\0\x10").is_err());
        assert!(after(b"\x63").is_err());
        assert!(after(b"\0\0\0\x01").is_err());
        assert!(Remote::greet(&greeting(0, 5)[..], &mut vec![]).is_err());
        assert!(Remote::greet(&b"RFB 003.008\n\x01\x02"[..], &mut vec![]).is_err());
        assert!(Remote::greet(&b"HTTP/1.1 200 OK\r\n"[..], &mut vec![]).is_err());
    }
}

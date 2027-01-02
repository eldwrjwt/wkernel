//! The screen, keyboard and mouse for a VNC viewer: a server of the remote framebuffer protocol,
//! RFC 6143. It listens on a Unix socket, which only the user who started the system can open, or
//! on a port of the loopback interface, which everybody on this machine can. Nothing else is
//! possible, as the protocol has neither encryption nor a password worth the name: `ssh -L`
//! brings both to another machine.
//!
//! Viewers ask for a picture and get what has changed since the last one, so a slow one is sent
//! fewer pictures and not old ones. Keys come as scan codes from viewers that know QEMU's
//! extension, and as characters of a US keyboard from others.
//!
//! If the screen gets another size, viewers are told. Those that can ask for one are heard where
//! the screen can change.
use crate::{
    kernel::{self, kernel},
    lock::Mutex,
    nt::input,
};
use std::{
    io::{Error, ErrorKind, Read, Result, Write},
    net::{SocketAddr, TcpListener},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            fs::FileTypeExt,
            net::{UnixListener, UnixStream},
        },
    },
    sync::atomic::{AtomicU32, Ordering::*},
    time::{Duration, Instant},
};

/// Changes are looked for in squares of so many pixels; those of the hextile encoding are of 16.
const TILE: usize = 64;
/// How many may look at once.
const MOST: u32 = 8;

const RAW: i32 = 0;
const HEXTILE: i32 = 5;
/// QEMU's extended key event: keys as scan codes.
const SCAN_CODES: i32 = -258;
/// The screen has another size. The second form has a list of screens too, and with it viewers ask.
const SIZE: i32 = -223;
const SCREENS: i32 = -308;

static LOOKING: AtomicU32 = AtomicU32::new(0);
/// Keys and buttons that are down, as in the lines of scripts, and the viewer that holds them.
static DOWN: Mutex<Vec<(u32, String)>> = Mutex::new(vec![]);

fn bad(why: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, why)
}

/// A socket that is nobody's but the user's from the start.
fn socket(path: &str) -> Result<UnixListener> {
    // One that a system before has left behind.
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket()) && UnixStream::connect(path).is_err() {
        std::fs::remove_file(path)?;
    }
    let mut a: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    a.sun_family = libc::AF_UNIX as u16;
    // With a zero at the end.
    if path.len() >= a.sun_path.len() || path.contains('\0') {
        return Err(bad("the path is too long for a socket"));
    }
    a.sun_path.iter_mut().zip(path.bytes()).for_each(|(to, b)| *to = b as _);
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(Error::last_os_error());
        }
        let l = UnixListener::from_raw_fd(fd);
        let size = size_of_val(&a) as u32;
        // The file gets the mode of the socket.
        if libc::fchmod(fd, 0o600) < 0 || libc::bind(fd, (&raw const a).cast(), size) < 0 || libc::listen(fd, 16) < 0 {
            return Err(Error::last_os_error());
        }
        Ok(l)
    }
}

#[derive(Debug, PartialEq)]
enum Place<'a> {
    File(&'a str),
    Port(SocketAddr),
}
/// Where to listen: a path, `:N` for display N as other programs count them, or an address.
fn place(text: &str) -> Result<Place<'_>> {
    if text.contains('/') {
        return Ok(Place::File(text));
    }
    let a = match text.strip_prefix(':') {
        Some(n) => n.parse().ok().and_then(|n: u16| n.checked_add(5900)).map(|p| SocketAddr::from(([127, 0, 0, 1], p))),
        None => text.parse().ok(),
    };
    match a {
        Some(a) if a.ip().is_loopback() => Ok(Place::Port(a)),
        Some(_) => Err(bad("only loopback addresses; use ssh -L to look from another machine")),
        None => Err(bad("neither a path with a slash nor :N nor ADDRESS:PORT")),
    }
}

trait Stream: Read + Write + AsRawFd + Send {}
impl<T: Read + Write + AsRawFd + Send> Stream for T {}

fn accept<T: Stream + 'static>(mut next: impl FnMut() -> Result<T> + Send + 'static) {
    kernel::host_thread(1 << 18, move || {
        loop {
            match next() {
                Ok(s) => {
                    kernel::host_thread(1 << 18, move || {
                        if let Err(e) = Viewer::new(s).serve()
                            && e.kind() == ErrorKind::InvalidData
                        {
                            say!("wkernel: a viewer is sent away: {e}");
                        }
                    });
                }
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    });
}

/// The socket, if it is one with a path.
static FILE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// To be called when the system ends: who waits for the next one sees by the file when it is there.
pub fn end() {
    if let Some(f) = FILE.get() {
        _ = std::fs::remove_file(f);
    }
}

/// Serves viewers for as long as the system runs.
pub fn start(at: &str) {
    let r = place(at).and_then(|p| match p {
        Place::File(f) => socket(f).map(|l| {
            _ = FILE.set(f.into());
            accept(move || l.accept().map(|a| a.0))
        }),
        Place::Port(a) => TcpListener::bind(a).map(|l| {
            accept(move || {
                let s = l.accept()?.0;
                s.set_nodelay(true)?;
                Ok(s)
            })
        }),
    });
    if let Err(e) = r {
        say!("wkernel: no viewer can come to {at}: {e}");
    }
}

/// Notes that a viewer's key or button goes down or up. False if it is so already, as when a viewer
/// repeats a key, which the kernel does itself, or if another viewer still holds it.
fn changes(down: &mut Vec<(u32, String)>, who: u32, what: &str, goes_down: bool) -> bool {
    let at = down.iter().position(|d| d.0 == who && d.1 == what);
    match at {
        None if goes_down => down.push((who, what.into())),
        // Viewers say of all keys that they go up when they come to the front.
        Some(i) if !goes_down => _ = down.swap_remove(i),
        _ => return false,
    }
    !down.iter().any(|d| d.0 != who && d.1 == what)
}

/// Does something a person did, and remembers what stays down.
fn act(who: u32, what: &str, how: Option<bool>) {
    let mut down = DOWN.lock();
    let line = match how {
        Some(how) if !changes(&mut down, who, what, how) => return,
        Some(how) => format!("{what} {}", if how { "down" } else { "up" }),
        None => what.into(),
    };
    if let Err(e) = input::line(&line) {
        gap!("a viewer's input {line}: {e}");
    }
}

/// Somebody who looks. When it goes away, nothing that it held stays down.
struct Looking(u32);
impl Looking {
    fn new() -> Option<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let room = LOOKING.try_update(AcqRel, Acquire, |n| (n < MOST).then_some(n + 1)).is_ok();
        room.then(|| Looking(NEXT.fetch_add(1, Relaxed)))
    }
}
impl Drop for Looking {
    fn drop(&mut self) {
        let of = |d: &(u32, String)| (d.0 == self.0).then(|| d.1.clone());
        let held: Vec<String> = DOWN.lock().iter().filter_map(of).collect();
        held.iter().for_each(|what| act(self.0, what, Some(false)));
        LOOKING.fetch_sub(1, AcqRel);
    }
}

/// The kernel's memory of the screen, for one who looks.
struct Screen(*const u8, usize);
impl Screen {
    fn new() -> Option<Self> {
        let fd = kernel().screen.load(Acquire);
        if fd < 0 {
            return None;
        }
        let size = crate::screen::room() as usize;
        let at = unsafe { libc::mmap(std::ptr::null_mut(), size, libc::PROT_READ, libc::MAP_SHARED, fd, 0) };
        (at != libc::MAP_FAILED).then_some(Screen(at.cast(), size))
    }
    /// Takes what has changed in a rectangle into `last`. The picture begins at `from`.
    fn take(&self, from: usize, last: &mut Picture, r: Rect) -> bool {
        let mut changed = false;
        for y in r.y..r.y + r.h {
            let at = y * last.line + 4 * r.x;
            let n = 4 * r.w;
            let old = &mut last.bytes[at..at + n];
            // Drivers write at the same time; what is torn is right in the next picture.
            unsafe {
                let new = self.0.add(from + at);
                if libc::memcmp(old.as_ptr().cast(), new.cast(), n) != 0 {
                    std::ptr::copy_nonoverlapping(new, old.as_mut_ptr(), n);
                    changed = true;
                }
            }
        }
        changed
    }
}
impl Drop for Screen {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.0.cast_mut().cast(), self.1) };
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Rect {
    x: usize,
    y: usize,
    w: usize,
    h: usize,
}
impl Rect {
    fn common(&self, o: &Rect) -> Option<Rect> {
        let (x, y) = (self.x.max(o.x), self.y.max(o.y));
        let (right, end) = ((self.x + self.w).min(o.x + o.w), (self.y + self.h).min(o.y + o.h));
        (x < right && y < end).then(|| Rect { x, y, w: right - x, h: end - y })
    }
    fn tiles(self, size: usize) -> impl Iterator<Item = Rect> {
        let Rect { x, y, w, h } = self;
        let of = move |ty, tx| Rect { x: x + tx, y: y + ty, w: size.min(w - tx), h: size.min(h - ty) };
        (0..h).step_by(size).flat_map(move |ty| (0..w).step_by(size).map(move |tx| of(ty, tx)))
    }
}

/// How a viewer wants its pixels.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Format {
    bytes: u8,
    big: bool,
    max: [u16; 3],
    shift: [u8; 3],
}
/// As they are on the screen: blue, green, red, nothing.
const OWN: Format = Format { bytes: 4, big: false, max: [255; 3], shift: [16, 8, 0] };
impl Format {
    /// Bits for a pixel and for its color, byte order, true color, maxima, shifts.
    fn said(&self) -> [u8; 16] {
        let mut b = [0; 16];
        b[..4].copy_from_slice(&[self.bytes * 8, 24, self.big.into(), 1]);
        self.max.iter().enumerate().for_each(|(i, m)| b[4 + 2 * i..6 + 2 * i].copy_from_slice(&m.to_be_bytes()));
        b[10..13].copy_from_slice(&self.shift);
        b
    }
    fn read(b: &[u8]) -> Result<Format> {
        let max = [0, 1, 2].map(|i| u16::from_be_bytes([b[4 + 2 * i], b[5 + 2 * i]]));
        let f = Format { bytes: b[0] / 8, big: b[2] != 0, max, shift: [b[10], b[11], b[12]] };
        if !matches!(b[0], 8 | 16 | 32) || b[3] == 0 || f.shift.iter().any(|s| *s >= b[0]) {
            return Err(bad("pixels of another kind than true color"));
        }
        Ok(f)
    }
    fn put(&self, out: &mut Vec<u8>, p: u32) {
        if *self == OWN {
            return out.extend((p & 0xFF_FFFF).to_le_bytes());
        }
        let part = |i: usize| ((p >> (16 - 8 * i) & 255) * u32::from(self.max[i]) + 127) / 255;
        let v = (0..3).fold(0, |v, i| v | part(i) << self.shift[i]);
        let n = self.bytes as usize;
        match self.big {
            true => out.extend(&v.to_be_bytes()[4 - n..]),
            false => out.extend(&v.to_le_bytes()[..n]),
        }
    }
}

/// What a viewer has last been sent of the screen.
struct Picture {
    size: (u32, u32),
    whole: Rect,
    line: usize,
    bytes: Vec<u8>,
}
impl Picture {
    fn new(size: (u32, u32)) -> Picture {
        let (w, h) = (size.0 as usize, size.1 as usize);
        Picture { size, whole: Rect { x: 0, y: 0, w, h }, line: 4 * w, bytes: vec![0; 4 * w * h] }
    }
    fn pixel(&self, x: usize, y: usize) -> u32 {
        u32::from_le_bytes(self.bytes[y * self.line + 4 * x..][..4].try_into().unwrap()) & 0xFF_FFFF
    }
}

fn raw(out: &mut Vec<u8>, last: &Picture, r: Rect, f: &Format) {
    for y in r.y..r.y + r.h {
        (r.x..r.x + r.w).for_each(|x| f.put(out, last.pixel(x, y)));
    }
}

/// Squares of 16 pixels: one color; or one and rectangles of another or of others; or all pixels.
fn hextile(out: &mut Vec<u8>, last: &Picture, r: Rect, f: &Format) {
    const PIXELS: u8 = 1;
    const BACK: u8 = 2;
    const FRONT: u8 = 4;
    const PARTS: u8 = 8;
    const COLORED: u8 = 16;
    // Colors stay from square to square, as long as no square comes in between that is all pixels.
    let (mut back, mut front) = (None, None);
    for t in r.tiles(16) {
        let mut all = [[0u32; 16]; 16];
        let mut colors: [(u32, usize); 2] = [(last.pixel(t.x, t.y), 0), (0, 0)];
        let mut more = false;
        for y in 0..t.h {
            for x in 0..t.w {
                let p = last.pixel(t.x + x, t.y + y);
                all[y][x] = p;
                if p == colors[0].0 {
                    colors[0].1 += 1;
                } else if colors[1].1 == 0 || p == colors[1].0 {
                    colors[1] = (p, colors[1].1 + 1);
                } else {
                    more = true;
                }
            }
        }
        // The ground is the more frequent of the first two.
        let ground = colors[usize::from(colors[1].1 > colors[0].1)].0;
        let at = out.len();
        out.push(0);
        let mut kind = 0;
        if back != Some(ground) {
            kind |= BACK;
            f.put(out, ground);
        }
        let mut ink = None;
        if more {
            kind |= COLORED;
        } else if colors[1].1 > 0 {
            let c = colors[usize::from(colors[1].1 <= colors[0].1)].0;
            ink = Some(c);
            if front != Some(c) {
                kind |= FRONT;
                f.put(out, c);
            }
        }
        if more || ink.is_some() {
            kind |= PARTS;
            let count = out.len();
            out.push(0);
            let (mut n, full) = (0usize, 1 + t.w * t.h * f.bytes as usize);
            let mut done = [0u16; 16];
            for y in 0..t.h {
                for x in 0..t.w {
                    let p = all[y][x];
                    if p == ground || done[y] >> x & 1 != 0 {
                        continue;
                    }
                    let w = (x..t.w).take_while(|i| all[y][*i] == p && done[y] >> i & 1 == 0).count();
                    let bits = ((1u32 << w) - 1) << x;
                    let same = |i: &usize| all[*i][x..x + w].iter().all(|q| *q == p);
                    let h = (y..t.h).take_while(same).count();
                    done[y..y + h].iter_mut().for_each(|d| *d |= bits as u16);
                    if more {
                        f.put(out, p);
                    }
                    out.extend([(x << 4 | y) as u8, ((w - 1) << 4 | (h - 1)) as u8]);
                    n += 1;
                }
            }
            if n > 255 || out.len() - at > full {
                out.truncate(at);
                out.push(PIXELS);
                raw(out, last, t, f);
                (back, front) = (None, None);
                continue;
            }
            out[count] = n as u8;
        }
        out[at] = kind;
        back = Some(ground);
        // Rectangles with colors of their own leave it open which one stays.
        front = if more { None } else { ink.or(front) };
    }
}

/// The scan code for a character or key of X11, on a US keyboard.
fn scan_code(sym: u32) -> Option<u16> {
    const ROWS: [(u16, &str, &str); 4] = [
        (0x02, "1234567890-=", "!@#$%^&*()_+"),
        (0x10, "qwertyuiop[]", "QWERTYUIOP{}"),
        (0x1E, "asdfghjkl;'`", "ASDFGHJKL:\"~"),
        (0x2B, "\\zxcvbnm,./", "|ZXCVBNM<>?"),
    ];
    if let Some(c) = char::from_u32(sym).filter(|c| c.is_ascii_graphic()) {
        return ROWS.iter().find_map(|(from, a, b)| Some(from + a.find(c).or(b.find(c))? as u16));
    }
    Some(match sym {
        0x20 => 0x39,
        0xFF08 => 0x0E,
        // Tab, also with Shift.
        0xFF09 | 0xFE20 => 0x0F,
        0xFF0D => 0x1C,
        0xFF1B => 0x01,
        0xFF13 => 0xE046,
        0xFF14 => 0x46,
        0xFF50 => 0xE047,
        0xFF51 => 0xE04B,
        0xFF52 => 0xE048,
        0xFF53 => 0xE04D,
        0xFF54 => 0xE050,
        0xFF55 => 0xE049,
        0xFF56 => 0xE051,
        0xFF57 => 0xE04F,
        0xFF61 => 0xE037,
        0xFF63 => 0xE052,
        0xFF67 => 0xE05D,
        0xFF7F => 0x45,
        0xFFFF => 0xE053,
        0xFF8D => 0xE01C,
        0xFFAA => 0x37,
        0xFFAB => 0x4E,
        0xFFAD => 0x4A,
        // The separator, and the key without number lock.
        0xFFAC | 0xFFAE | 0xFF9F => 0x53,
        0xFFAF => 0xE035,
        // Home, left, up, right, down, page up, page down, end, middle, insert of the number block.
        n @ 0xFF95..=0xFF9E => [0x47, 0x4B, 0x48, 0x4D, 0x50, 0x49, 0x51, 0x4F, 0x4C, 0x52][n as usize - 0xFF95],
        n @ 0xFFB0..=0xFFB9 => [0x52, 0x4F, 0x50, 0x51, 0x4B, 0x4C, 0x4D, 0x47, 0x48, 0x49][n as usize - 0xFFB0],
        n @ 0xFFBE..=0xFFC7 => 0x3B + (n - 0xFFBE) as u16,
        0xFFC8 => 0x57,
        0xFFC9 => 0x58,
        0xFFE1 => 0x2A,
        0xFFE2 => 0x36,
        0xFFE3 => 0x1D,
        0xFFE4 => 0xE01D,
        0xFFE5 => 0x3A,
        // Alt, or Meta on a Mac; right Alt, also as AltGr.
        0xFFE7 | 0xFFE9 => 0x38,
        0xFFE8 | 0xFFEA | 0xFE03 => 0xE038,
        0xFFEB => 0xE05B,
        0xFFEC => 0xE05C,
        _ => return None,
    })
}
/// A scan code of QEMU's message, where the prefix is the eighth bit.
fn prefixed(code: u32) -> Option<u16> {
    match code {
        0x01..=0x7F => Some(code as u16),
        0x81..=0xFF => Some(0xE000 | code as u16 & 0x7F),
        0xE001..=0xE07F => Some(code as u16),
        _ => None,
    }
}

/// What a viewer says.
#[derive(Debug, PartialEq)]
enum Said {
    Format(Format),
    Encodings(Vec<i32>),
    Picture { changes: bool, of: Rect },
    Key { down: bool, code: Option<u16> },
    Pointer { buttons: u8, x: u16, y: u16 },
    Text,
    /// It wants the screen to have this size.
    Size(u32, u32),
}
/// Reads one message, and says how long it was. `None` if it is not all there.
fn said(b: &[u8]) -> Result<Option<(Said, usize)>> {
    let Some(&kind) = b.first() else { return Ok(None) };
    let w = |at: usize| b.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    let d = |at: usize| b.get(at..at + 4).map(|b| u32::from_be_bytes(b.try_into().unwrap()));
    let size = match kind {
        0 => 20,
        2 => match w(2) {
            Some(n) if n > 1024 => return Err(bad("too many encodings")),
            n => 4 + 4 * n.unwrap_or(0) as usize,
        },
        3 => 10,
        4 => 8,
        5 => 6,
        6 => match d(4) {
            Some(n) if n > 1 << 20 => return Err(bad("too much text")),
            n => 8 + n.unwrap_or(0) as usize,
        },
        251 => 8 + 16 * b.get(6).copied().unwrap_or(0) as usize,
        255 if b.get(1).is_none_or(|n| *n == 0) => 12,
        _ => return Err(bad("not a message of a viewer")),
    };
    if b.len() < size {
        return Ok(None);
    }
    let w = |at| w(at).unwrap();
    let m = match kind {
        0 => Said::Format(Format::read(&b[4..20])?),
        2 => Said::Encodings((4..size).step_by(4).map(|at| d(at).unwrap() as i32).collect()),
        3 => {
            let of = Rect { x: w(2).into(), y: w(4).into(), w: w(6).into(), h: w(8).into() };
            Said::Picture { changes: b[1] != 0, of }
        }
        4 => Said::Key { down: b[1] != 0, code: scan_code(d(4).unwrap()) },
        5 => Said::Pointer { buttons: b[1], x: w(2), y: w(4) },
        6 => Said::Text,
        251 => Said::Size(w(2).into(), w(4).into()),
        _ => Said::Key { down: w(2) != 0, code: prefixed(d(8).unwrap()).or_else(|| scan_code(d(4).unwrap())) },
    };
    Ok(Some((m, size)))
}

struct Viewer<S> {
    s: S,
    got: Vec<u8>,
    format: Format,
    hextile: bool,
    /// How it wants to hear of another size: `SIZE`, `SCREENS`, or not at all.
    sizes: Option<i32>,
    buttons: u8,
    at: (u16, u16),
}
impl<S: Stream> Viewer<S> {
    fn new(s: S) -> Self {
        Viewer { s, got: vec![], format: OWN, hextile: false, sizes: None, buttons: 0, at: (u16::MAX, 0) }
    }
    /// Waits for the viewer to say something, but no longer than `ms` if that is not negative.
    fn listen(&mut self, ms: i32) -> Result<()> {
        let fd: RawFd = self.s.as_raw_fd();
        let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        if unsafe { libc::poll(&mut p, 1, ms) } <= 0 {
            return Ok(());
        }
        let mut b = [0; 4096];
        let n = self.s.read(&mut b)?;
        if n == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        self.got.extend(&b[..n]);
        Ok(())
    }
    /// So many bytes of the greeting, which nobody may take long for.
    fn take(&mut self, n: usize, until: Instant) -> Result<Vec<u8>> {
        while self.got.len() < n {
            let left = until.saturating_duration_since(Instant::now()).as_millis() as i32;
            if left == 0 {
                return Err(ErrorKind::TimedOut.into());
            }
            self.listen(left)?;
        }
        Ok(self.got.drain(..n).collect())
    }

    /// Agrees on version 3.8, or 3.3 and 3.7 for old viewers, and on no password.
    fn greet(&mut self, (w, h): (u32, u32)) -> Result<()> {
        let until = Instant::now() + Duration::from_secs(10);
        self.s.write_all(b"RFB 003.008\n")?;
        let v = self.take(12, until)?;
        let minor = match v.strip_prefix(b"RFB 003.00").and_then(|v| v.strip_suffix(b"\n")) {
            Some([n @ b'3'..=b'8']) => n - b'0',
            _ => return Err(bad("not a VNC viewer of version 3")),
        };
        if minor < 7 {
            self.s.write_all(&1u32.to_be_bytes())?;
        } else {
            self.s.write_all(&[1, 1])?;
            if self.take(1, until)? != [1] {
                return Err(bad("it wants another kind of password than none"));
            }
            if minor >= 8 {
                self.s.write_all(&0u32.to_be_bytes())?;
            }
        }
        // Whether others may look too. They may.
        self.take(1, until)?;
        let name = b"wkernel";
        let mut b = [(w as u16).to_be_bytes(), (h as u16).to_be_bytes()].concat();
        b.extend(OWN.said());
        b.extend((name.len() as u32).to_be_bytes());
        b.extend(name);
        self.s.write_all(&b)
    }

    fn pointer(&mut self, who: u32, buttons: u8, x: u16, y: u16) {
        if self.at != (x, y) {
            self.at = (x, y);
            act(who, &format!("move {x} {y}"), None);
        }
        let changed = self.buttons ^ buttons;
        self.buttons = buttons;
        for (bit, what) in ["left", "middle", "right", "wheel 120", "wheel -120", "hwheel -120", "hwheel 120", "x1"].iter().enumerate() {
            let down = buttons >> bit & 1 != 0;
            match changed >> bit & 1 != 0 {
                false => {}
                true if what.contains("wheel") => {
                    if down {
                        act(who, what, None);
                    }
                }
                true => act(who, &format!("button {what}"), Some(down)),
            }
        }
    }

    fn serve(&mut self) -> Result<()> {
        let size = crate::screen::size();
        self.greet(size)?;
        let Some(looking) = Looking::new() else { return Err(bad("there are too many")) };
        let mut screen = None;
        let mut last = Picture::new(size);
        // What it waits for, and where it has to get what has not changed too.
        let (mut wants, mut anew): (Option<Rect>, Option<Rect>) = (None, None);
        let mut same = 0;
        let mut out = vec![];
        // It is to be told the size, and that is because it has asked for it.
        let (mut tell, mut asked) = (false, false);
        loop {
            while let Some((m, n)) = said(&self.got)? {
                self.got.drain(..n);
                match m {
                    Said::Format(f) => {
                        self.format = f;
                        anew = Some(last.whole);
                    }
                    Said::Encodings(all) => {
                        self.hextile = all.contains(&HEXTILE);
                        self.sizes = [SCREENS, SIZE].into_iter().find(|s| all.contains(s));
                        if all.contains(&SCAN_CODES) {
                            out.extend([0, 0, 0, 1]);
                            rect(&mut out, Rect { x: 0, y: 0, w: 0, h: 0 }, SCAN_CODES);
                        }
                    }
                    Said::Picture { changes, of } => {
                        let of = of.common(&last.whole);
                        wants = of.or(wants);
                        if !changes {
                            anew = of.or(anew);
                            tell |= self.sizes == Some(SCREENS);
                        }
                    }
                    Said::Key { down, code: Some(c) } => act(looking.0, &format!("key {c:x}"), Some(down)),
                    Said::Key { .. } | Said::Text => {}
                    Said::Pointer { buttons, x, y } => self.pointer(looking.0, buttons, x, y),
                    Said::Size(..) if self.sizes != Some(SCREENS) => {}
                    Said::Size(w, h) => {
                        let no = match (crate::screen::fits((w, h)), crate::screen::is_own()) {
                            (false, _) => 3,
                            (_, false) => 1,
                            _ => 0,
                        };
                        if no == 0 {
                            crate::screen::change((w, h), crate::screen::dpi());
                        }
                        // Else it hears of it when it is so.
                        asked = no == 0 && (w, h) != last.size;
                        if !asked {
                            out.extend([0, 0, 0, 1]);
                            resized(&mut out, SCREENS, (1, no), last.size);
                        }
                    }
                }
            }
            screen = screen.or_else(Screen::new);
            let (from, size) = kernel().screen_size.place();
            if size != last.size {
                if self.sizes.is_none() {
                    return Err(bad("the screen has another size now, which this viewer cannot follow"));
                }
                last = Picture::new(size);
                // What it waits for is of the old size.
                (wants, anew, tell) = (wants.and(Some(last.whole)), Some(last.whole), true);
            }
            if tell && wants.is_some() {
                out.extend([0, 0, 0, 1]);
                resized(&mut out, self.sizes.unwrap_or(SIZE), (asked.into(), 0), size);
                (tell, asked) = (false, false);
            }
            if let Some(of) = wants {
                let (mut n, head) = (0u16, out.len());
                out.extend([0; 4]);
                for t in last.whole.tiles(TILE).filter_map(|t| t.common(&of)) {
                    let changed = screen.as_ref().is_some_and(|s: &Screen| s.take(from, &mut last, t));
                    if !changed && anew.and_then(|a| a.common(&t)).is_none() {
                        continue;
                    }
                    rect(&mut out, t, if self.hextile { HEXTILE } else { RAW });
                    match self.hextile {
                        true => hextile(&mut out, &last, t, &self.format),
                        false => raw(&mut out, &last, t, &self.format),
                    }
                    n += 1;
                }
                if n == 0 {
                    out.truncate(head);
                    same += 1;
                } else {
                    out[head + 2..head + 4].copy_from_slice(&n.to_be_bytes());
                    (wants, anew, same) = (None, None, 0);
                }
            }
            if !out.is_empty() {
                self.s.write_all(&out)?;
                out.clear();
            }
            // Something may have come that is not looked at yet; else a picture is due at times.
            let ms = match wants {
                None => -1,
                Some(_) if same < 60 => 8,
                Some(_) => 25,
            };
            self.listen(ms)?;
        }
    }
}

fn rect(out: &mut Vec<u8>, r: Rect, encoding: i32) {
    out.extend([r.x, r.y, r.w, r.h].iter().flat_map(|v| (*v as u16).to_be_bytes()));
    out.extend(encoding.to_be_bytes());
}

/// The screen has this size. Why says 1 if this viewer has asked, and then whether it could be.
fn resized(out: &mut Vec<u8>, how: i32, (why, no): (u16, u16), (w, h): (u32, u32)) {
    let (w, h) = (w as usize, h as usize);
    if how == SIZE {
        return rect(out, Rect { x: 0, y: 0, w, h }, how);
    }
    rect(out, Rect { x: why.into(), y: no.into(), w, h }, how);
    // One screen, number 0, at 0, 0.
    out.extend([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.extend([w, h].iter().flat_map(|v| (*v as u16).to_be_bytes()));
    out.extend([0; 4]);
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: usize = 1280;
    const H: usize = 800;
    const WHOLE: Rect = Rect { x: 0, y: 0, w: W, h: H };

    /// As a viewer does it.
    fn unhextile(mut b: &[u8], r: Rect) -> Vec<u32> {
        let mut out = vec![0; W * H];
        fn color(b: &mut &[u8]) -> u32 {
            let c = u32::from_le_bytes(b[..4].try_into().unwrap());
            *b = &b[4..];
            c
        }
        let (mut back, mut front) = (None, None);
        for t in r.tiles(16) {
            let kind = b[0];
            b = &b[1..];
            let mut fill = |r: Rect, c: u32| (r.y..r.y + r.h).for_each(|y| out[y * W + r.x..][..r.w].fill(c));
            if kind & 1 != 0 {
                t.tiles(1).for_each(|p| fill(p, color(&mut b)));
                (back, front) = (None, None);
                continue;
            }
            if kind & 2 != 0 {
                back = Some(color(&mut b));
            }
            if kind & 4 != 0 {
                front = Some(color(&mut b));
            }
            fill(t, back.unwrap());
            if kind & 8 != 0 {
                let n = b[0];
                b = &b[1..];
                for _ in 0..n {
                    let c = if kind & 16 != 0 { color(&mut b) } else { front.unwrap() };
                    let (at, size) = (b[0] as usize, b[1] as usize);
                    b = &b[2..];
                    let part = Rect { x: t.x + (at >> 4), y: t.y + (at & 15), w: (size >> 4) + 1, h: (size & 15) + 1 };
                    assert_eq!(part.common(&t), Some(part));
                    fill(part, c);
                }
                if kind & 16 != 0 {
                    front = None;
                }
            }
        }
        assert!(b.is_empty());
        out
    }

    #[test]
    fn pictures_come_back() {
        let mut n = 1u32;
        let mut any = move || {
            n = n.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            n >> 8
        };
        // Nothing, noise, two colors, a few, slopes.
        let kinds: [&mut dyn FnMut(usize, usize) -> u32; 5] = [
            &mut |_, _| 0x12_3456,
            &mut |_, _| any(),
            &mut |x, y| if (x / 3 + y / 5) % 2 == 0 { 0xFF_FFFF } else { 0 },
            &mut |x, y| [0, 0xFF, 0xFF00, 0xFF_0000, 0xABCDEF][(x / 7 + y / 4) % 5],
            &mut |x, y| (x as u32 & 255) << 16 | (y as u32 / 9 & 255),
        ];
        let mut last = Picture::new((W as u32, H as u32));
        for (i, of) in kinds.into_iter().enumerate() {
            for y in 0..H {
                for x in 0..W {
                    last.bytes[4 * (y * W + x)..][..4].copy_from_slice(&of(x, y).to_le_bytes());
                }
            }
            for r in [Rect { x: 64, y: 128, w: 64, h: 64 }, Rect { x: 1270, y: 783, w: 10, h: 17 }] {
                let mut out = vec![];
                hextile(&mut out, &last, r, &OWN);
                let back = unhextile(&out, r);
                for t in r.tiles(1) {
                    assert_eq!(back[t.y * W + t.x], last.pixel(t.x, t.y), "{i} {t:?}");
                }
                assert!(out.len() <= r.w * r.h * 4 + r.w.div_ceil(16) * r.h.div_ceil(16), "{i}");
                assert!(i != 0 || out.len() <= 4 + 16);
            }
        }
    }

    #[test]
    fn rectangles() {
        let all: Vec<_> = WHOLE.tiles(64).collect();
        assert_eq!(all.iter().map(|r| r.w * r.h).sum::<usize>(), W * H);
        let r = Rect { x: 1200, y: 700, w: 500, h: 500 };
        assert_eq!(r.common(&WHOLE), Some(Rect { x: 1200, y: 700, w: 80, h: 100 }));
        assert_eq!(Rect { x: 1280, y: 0, w: 1, h: 1 }.common(&WHOLE), None);
    }

    #[test]
    fn formats() {
        assert_eq!(Format::read(&OWN.said()).unwrap(), OWN);
        let f = Format { bytes: 2, big: true, max: [31, 63, 31], shift: [11, 5, 0] };
        let mut b = vec![];
        [0xFF_0000, 0x00_FF00, 0x00_00FF].into_iter().for_each(|p| f.put(&mut b, p));
        assert_eq!(b, [0xF8, 0, 0x07, 0xE0, 0, 0x1F]);
        let mut said = OWN.said();
        said[3] = 0;
        assert!(Format::read(&said).is_err());
    }

    #[test]
    fn messages() {
        let one = |b: &[u8]| said(b).unwrap().unwrap();
        let all = [2, 0, 0, 2, 0, 0, 0, 5, 0xFF, 0xFF, 0xFE, 0xFE, 9];
        assert_eq!(one(&all), (Said::Encodings(vec![5, -258]), 12));
        assert_eq!(said(&all[..11]).unwrap(), None);
        assert_eq!(said(&[]).unwrap(), None);
        assert_eq!(one(&[3, 1, 0, 1, 0, 2, 0, 3, 0, 4]), (Said::Picture { changes: true, of: Rect { x: 1, y: 2, w: 3, h: 4 } }, 10));
        assert_eq!(one(&[5, 9, 1, 0, 0, 7]), (Said::Pointer { buttons: 9, x: 256, y: 7 }, 6));
        assert_eq!(one(&[6, 0, 0, 0, 0, 0, 0, 2, 65, 66]), (Said::Text, 10));
        let size = [&[251, 0, 4, 56, 9, 36, 1, 0][..], &[0; 16]].concat();
        assert_eq!((one(&size), said(&size[..23]).unwrap()), ((Said::Size(1080, 2340), 24), None));
        // By character, by scan code, and by character where there is no scan code.
        assert_eq!(one(&[4, 1, 0, 0, 0, 0, 0, 65]).0, Said::Key { down: true, code: Some(0x1E) });
        assert_eq!(one(&[255, 0, 0, 1, 0, 0, 0xFF, 0x52, 0, 0, 0, 0xC8]).0, Said::Key { down: true, code: Some(0xE048) });
        assert_eq!(one(&[255, 0, 0, 0, 0, 0, 0xFF, 0x52, 0, 0, 0, 0]).0, Said::Key { down: false, code: Some(0xE048) });
        for b in [&[9][..], &[255, 7], &[2, 0, 0xFF, 0xFF], &[6, 0, 0, 0, 0xFF, 0, 0, 0]] {
            assert!(said(b).is_err());
        }
    }

    #[test]
    fn another_size() {
        let mut b = vec![];
        resized(&mut b, SIZE, (1, 0), (1080, 2340));
        assert_eq!(b, [0, 0, 0, 0, 4, 56, 9, 36, 0xFF, 0xFF, 0xFF, 0x21]);
        b.clear();
        resized(&mut b, SCREENS, (1, 3), (1080, 2340));
        assert_eq!(b[..16], [0, 1, 0, 3, 4, 56, 9, 36, 0xFF, 0xFF, 0xFE, 0xCC, 1, 0, 0, 0]);
        assert_eq!(b[16..], [0, 0, 0, 0, 0, 0, 0, 0, 4, 56, 9, 36, 0, 0, 0, 0]);
    }

    #[test]
    fn keys_are_known_to_scripts() {
        for sym in (0x20..0x7F).chain(0xFF08..0x1_0000) {
            if let Some(c) = scan_code(sym) {
                assert!((1..0x80).contains(&(c & 0xFF)) && matches!(c >> 8, 0 | 0xE0), "{sym:#x}");
            } else {
                assert!(sym > 0x7F, "{sym:#x}");
            }
        }
        assert_eq!([b'1', b'=', b'p', b'}', b'~', b'|', b'?'].map(|c| scan_code(c.into())), [2, 13, 25, 27, 0x29, 0x2B, 0x35].map(Some));
    }

    #[test]
    fn a_key_is_down_once_and_up_when_nobody_holds_it() {
        let mut down = vec![];
        let mut go = |who, what, how| changes(&mut down, who, what, how);
        assert!(!go(1, "key 1e", false));
        assert!(go(1, "key 1e", true));
        assert!(!go(1, "key 1e", true));
        assert!(!go(2, "key 1e", true) && go(2, "key 1f", true));
        assert!(!go(1, "key 1e", false));
        assert!(go(2, "key 1e", false) && go(2, "key 1f", false));
        assert!(down.is_empty());
    }

    #[test]
    fn places() {
        assert_eq!(place("/run/x").unwrap(), Place::File("/run/x"));
        assert_eq!(place(":1").unwrap(), Place::Port("127.0.0.1:5901".parse().unwrap()));
        assert!(place("[::1]:5900").is_ok() && place("127.0.0.1:1").is_ok());
        for bad in ["", "x", ":", ":70000", ":65535", "0.0.0.0:5900", "[::]:5900", "192.168.0.1:5900", "localhost:1"] {
            assert!(place(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_socket_is_the_users() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("wkernel-vnc-{}", std::process::id()));
        let path = path.to_str().unwrap();
        let l = socket(path).unwrap();
        assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
        // It is in use, and later only left behind.
        assert!(socket(path).is_err());
        // A process that another test has just started may have it as well for a moment.
        unsafe { libc::shutdown(std::os::fd::AsRawFd::as_raw_fd(&l), libc::SHUT_RDWR) };
        drop(l);
        drop(socket(path).unwrap());
        std::fs::remove_file(path).unwrap();
        // What is no socket stays.
        std::fs::write(path, "x").unwrap();
        assert!(socket(path).is_err() && std::fs::read(path).unwrap() == b"x");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_greeting() {
        let (here, mut there) = UnixStream::pair().unwrap();
        there.write_all(b"RFB 003.008\n\x01\x01").unwrap();
        Viewer::new(here).greet((1280, 800)).unwrap();
        let mut b = vec![];
        there.read_to_end(&mut b).unwrap();
        assert_eq!(b[..18], *b"RFB 003.008\n\x01\x01\0\0\0\0");
        assert_eq!((b.len(), &b[18..22]), (18 + 24 + 7, &[5, 0, 3, 32][..]));
        let (here, mut there) = UnixStream::pair().unwrap();
        there.write_all(b"POST / HTTP/1.1\r\n").unwrap();
        assert!(Viewer::new(here).greet((1280, 800)).is_err());
    }
}

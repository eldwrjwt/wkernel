//! Pictures of the screen, for a host without a display: a PNG file that is written anew when
//! the screen has changed.
use crate::kernel::{self, kernel};
use std::{
    ffi::CString,
    os::fd::RawFd,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::*, fence},
    },
    time::{Duration, Instant},
};

/// Unless somebody says something else.
const USUAL: (u32, u32) = (1280, 800);
const LEAST: (u32, u32) = (640, 480);
/// A monitor can say no more of itself.
const MOST: (u32, u32) = (4095, 4095);

/// What the screen measures, in pixels of four bytes: height, width, and whether that is settled. It
/// is when Windows first asks, and stays so.
#[derive(Default)]
pub struct Size(AtomicU64);
impl Size {
    const SETTLED: u64 = 1 << 32;
    /// As the command line has it, if it does.
    pub fn given() -> Size {
        let v = GIVEN.load(Relaxed);
        Size(AtomicU64::new(if v == 0 { 0 } else { v | Self::SETTLED }))
    }
    fn pack((w, h): (u32, u32)) -> u64 {
        u64::from(w << 16 | h)
    }
    fn read(v: u64) -> (u32, u32) {
        if v as u32 == 0 { USUAL } else { (v as u32 >> 16, v as u32 & 0xFFFF) }
    }
    pub fn now(&self) -> (u32, u32) {
        Self::read(self.0.load(Acquire))
    }
    fn settle(&self) -> (u32, u32) {
        let v = self.0.load(Acquire);
        if v & Self::SETTLED != 0 {
            return Self::read(v);
        }
        Self::read(self.0.fetch_or(Self::SETTLED, AcqRel))
    }
}
static GIVEN: AtomicU64 = AtomicU64::new(0);
static DPI: AtomicU32 = AtomicU32::new(0);

/// WIDTHxHEIGHT, and @DPI if it is known. `None` if it is no such thing, or no size that a screen
/// may have.
fn read(text: &str) -> Option<((u32, u32), u32)> {
    let (size, dpi) = text.split_once('@').map_or((text, Some(0)), |(s, d)| (s, d.parse().ok().filter(|d| (40..=1200).contains(d))));
    let (w, h) = size.split_once('x')?;
    let size = (w.parse().ok()?, h.parse().ok()?);
    Some((size, dpi?)).filter(|_| nearest(size) == size)
}
/// Takes the size from the command line. False if it is none.
pub fn measure(text: &str) -> bool {
    let Some((size, dpi)) = read(text) else { return false };
    GIVEN.store(Size::pack(size), Relaxed);
    DPI.store(dpi, Relaxed);
    true
}
/// How close the pixels are, or 0 if nobody has said it.
pub fn dpi() -> u32 {
    DPI.load(Relaxed)
}
fn nearest((w, h): (u32, u32)) -> (u32, u32) {
    (w.clamp(LEAST.0, MOST.0), h.clamp(LEAST.1, MOST.1))
}
/// For who tells Windows, or others, and cannot take it back.
pub fn size() -> (u32, u32) {
    kernel().screen_size.settle()
}

/// How many bytes of memory are behind the screen.
pub fn room() -> u64 {
    let (w, h) = size();
    4 * u64::from(w) * u64::from(h)
}

static OWN: AtomicBool = AtomicBool::new(false);
pub fn want_own() {
    OWN.store(true, Relaxed)
}
/// Whether a driver of ours shows the screen, and not BasicDisplay.sys.
pub fn is_own() -> bool {
    OWN.load(Relaxed)
}

static FILE: OnceLock<String> = OnceLock::new();

pub fn want(file: String) {
    let _ = FILE.set(file);
}

pub fn wanted() -> bool {
    FILE.get().is_some()
}

/// How many frames the driver has begun and ended, so that a picture is of a whole one. Nobody
/// who draws waits for those who look.
#[derive(Default)]
pub struct Frames {
    begun: AtomicU64,
    ended: AtomicU64,
}
impl Frames {
    pub fn draw<T>(&self, f: impl FnOnce() -> T) -> T {
        self.begun.fetch_add(1, Relaxed);
        // Who sees something of the frame sees that it has begun.
        fence(Release);
        let r = f();
        self.ended.fetch_add(1, Release);
        r
    }
    /// Looks between two frames, again and again until none has begun meanwhile. False if that
    /// took too long; then what was seen last may be of two frames.
    fn look(&self, most: Duration, mut f: impl FnMut()) -> bool {
        let start = Instant::now();
        loop {
            let late = start.elapsed() > most;
            let ended = self.ended.load(Acquire);
            let quiet = self.begun.load(Acquire) == ended;
            if quiet || late {
                f();
                fence(Acquire);
                if quiet && self.begun.load(Relaxed) == ended {
                    return true;
                }
            }
            if late {
                return false;
            }
            std::thread::sleep(Duration::from_micros(500));
        }
    }
}

/// The screen exists now, as the memory behind `fd`, with so many pixels. `frames` counts what is drawn to it.
pub fn watch(fd: RawFd, (w, h): (u32, u32), frames: &'static Frames) {
    let Some(file) = FILE.get() else { return };
    let size = 4 * w as usize * h as usize;
    let at = unsafe { libc::mmap(std::ptr::null_mut(), size, libc::PROT_READ, libc::MAP_SHARED, fd, 0) };
    if at == libc::MAP_FAILED {
        return gap!("no memory to watch the screen");
    }
    let at = at as usize;
    let run = move || {
        let (mut last, mut now) = (vec![], vec![0; size]);
        loop {
            let copy = || unsafe { std::ptr::copy_nonoverlapping(at as *const u8, now.as_mut_ptr(), size) };
            if !frames.look(Duration::from_secs(1), copy) {
                gap!("a picture of the screen may be of two frames");
            }
            if last != now {
                last.clone_from(&now);
                crate::clock::tell(|| "the screen has changed".into());
                if !save(file, &png(w, h, &last)) {
                    return gap!("cannot write {file}");
                }
            }
            std::thread::sleep(Duration::from_millis(if crate::clock::on() { 50 } else { 1000 }));
        }
    };
    if !kernel::host_thread(1 << 18, run) {
        gap!("no thread to watch the screen");
    }
}

/// Whoever looks at the file sees all of a picture.
fn save(file: &str, data: &[u8]) -> bool {
    let new = format!("{file}.new");
    let (Ok(from), Ok(to)) = (CString::new(new.as_str()), CString::new(file)) else { return false };
    std::fs::write(&new, data).is_ok() && unsafe { libc::rename(from.as_ptr(), to.as_ptr()) } == 0
}

const fn crc_table() -> [u32; 256] {
    let mut t = [0; 256];
    let mut i = 0;
    while i < 256 {
        let (mut c, mut k) = (i as u32, 0);
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ c >> 1 } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
static CRC: [u32; 256] = crc_table();

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend((data.len() as u32).to_be_bytes());
    let from = out.len();
    out.extend(kind);
    out.extend(data);
    let crc = !out[from..].iter().fold(!0u32, |c, b| CRC[(c as u8 ^ b) as usize] ^ c >> 8);
    out.extend(crc.to_be_bytes());
}

/// From lines of blue, green, red and a byte nobody looks at. Not compressed.
fn png(width: u32, height: u32, pixels: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(pixels.len());
    for line in pixels.chunks_exact(4 * width as usize) {
        raw.push(0);
        raw.extend(line.chunks_exact(4).flat_map(|p| [p[2], p[1], p[0]]));
    }
    let mut z = vec![0x78, 1];
    let blocks = raw.chunks(0xFFFF);
    let last = blocks.len() - 1;
    for (i, b) in blocks.enumerate() {
        let n = b.len() as u16;
        z.push((i == last).into());
        z.extend(n.to_le_bytes());
        z.extend((!n).to_le_bytes());
        z.extend(b);
    }
    let (a, b) = raw.iter().fold((1u32, 0u32), |(a, b), v| {
        let a = (a + u32::from(*v)) % 65521;
        (a, (b + a) % 65521)
    });
    z.extend((b << 16 | a).to_be_bytes());
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut head = [width.to_be_bytes(), height.to_be_bytes()].concat();
    // Eight bits each of red, green and blue.
    head.extend([8, 2, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &head);
    chunk(&mut out, b"IDAT", &z);
    chunk(&mut out, b"IEND", &[]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn whole_frames() {
        const SIZE: usize = 4096;
        let (frames, done) = (Frames::default(), AtomicU64::new(0));
        let screen: Vec<AtomicU64> = (0..SIZE).map(|_| AtomicU64::new(0)).collect();
        std::thread::scope(|s| {
            s.spawn(|| {
                for n in 1.. {
                    frames.draw(|| screen.iter().for_each(|p| p.store(n, Relaxed)));
                    if done.load(Relaxed) != 0 {
                        break;
                    }
                    std::thread::sleep(Duration::from_micros(50));
                }
            });
            let mut seen = [0; SIZE];
            for _ in 0..200 {
                let copy = || seen.iter_mut().zip(&screen).for_each(|(to, p)| *to = p.load(Relaxed));
                assert!(frames.look(Duration::from_secs(20), copy));
                assert!(seen.iter().all(|n| *n == seen[0]));
            }
            done.store(1, Relaxed);
        });
        // In the middle of a frame there is no whole one.
        frames.draw(|| {
            let mut times = 0;
            assert!(!frames.look(Duration::from_millis(2), || times += 1));
            assert_eq!(times, 1);
        });
    }
    #[test]
    fn a_size_is_settled_once() {
        let s = Size::given();
        assert_eq!((s.now(), s.settle()), (USUAL, USUAL));
        for no in ["", "1280", "x", "1280x", "-1x900", "639x480", "4095x4096", "1280x800x4"] {
            assert!(read(no).is_none(), "{no}");
        }
        for (text, is) in [("1280x800", Some(0)), ("1080x2340@420", Some(420)), ("1280x800@", None), ("1280x800@0", None)] {
            assert_eq!(read(text).map(|r| r.1), is, "{text}");
        }
        assert_eq!(Size(Size::pack(MOST).into()).now(), MOST);
        assert_eq!(nearest((1080, 9000)), (1080, 4095));
    }
    #[test]
    fn picture() {
        // One red pixel; the checksums are those of other programs.
        let p = png(1, 1, &[0, 0, 255, 0]);
        assert_eq!(p[p.len() - 12..], *b"\0\0\0\0IEND\xAE\x42\x60\x82");
        let data = [0x78, 1, 1, 4, 0, 0xFB, 0xFF, 0, 255, 0, 0, 3, 1, 1, 0];
        assert_eq!(p[41..56], data);
    }
}

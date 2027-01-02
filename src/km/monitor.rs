//! The monitor: what is plugged in, what it says of itself (EDID, from VESA's public standard), and
//! which one is to take its place. It knows nothing of the driver that asks.
use crate::lock::Mutex;
use std::time::{Duration, Instant};

/// A monitor shows one size well. Another size is another monitor.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Monitor {
    pub size: (u32, u32),
    /// In thousandths of a hertz.
    pub refresh: u32,
    /// Dots per inch, or 0 if nobody knows.
    pub dpi: u32,
}
/// A mode's numbers: the whole signal with its blank parts, and pixels per second.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Timing {
    pub total: (u32, u32),
    pub clock: u64,
}
const BLANK: (u32, u32) = (160, 40);

impl Monitor {
    /// Nothing is scanned out, so the blank parts are only as large as EDID needs them. Its clock
    /// counts in steps of 10 kHz.
    pub fn timing(&self) -> Timing {
        let total = (self.size.0 + BLANK.0, self.size.1 + BLANK.1);
        let exact = u64::from(total.0) * u64::from(total.1) * u64::from(self.refresh) / 1000;
        Timing { total, clock: (exact / 10_000).clamp(1, 0xFFFF) * 10_000 }
    }
    /// The first block of EDID 1.4, and there is no other.
    pub fn edid(&self) -> [u8; 128] {
        let mut b = [0; 128];
        b[1..7].fill(0xFF);
        // Three letters of five bits for the maker. These are nobody's in the list of registered
        // ones, and are not registered by us either.
        let maker = b"WKN".iter().fold(0u16, |n, c| n << 5 | u16::from(c - b'A' + 1));
        b[8..10].copy_from_slice(&maker.to_be_bytes());
        // Windows keeps settings by the maker and the number of the model. Each size is a model of
        // its own, so that it does not get a mode of another one's.
        let model = [self.size.0, self.size.1, self.dpi].iter().fold(0x811C_9DC5u32, |n, v| (n ^ v).wrapping_mul(0x0100_0193));
        b[10..12].copy_from_slice(&((model >> 16 ^ model) as u16).to_le_bytes());
        // There is no serial number, which is 0, and no week. The year begins at 1990 and has no
        // code for one that is not known.
        b[18..20].copy_from_slice(&[1, 4]);
        // Digital, 8 bits a color; size in cm; gamma 2.2; sRGB, and the first timing is its own.
        let mm = |n: u32| if self.dpi == 0 { 0 } else { n * 254 / self.dpi / 10 };
        let (w, h) = (mm(self.size.0), mm(self.size.1));
        b[20..25].copy_from_slice(&[0xA0, (w / 10).min(255) as u8, (h / 10).min(255) as u8, 120, 0x06]);
        b[25..35].copy_from_slice(&[0xEE, 0x91, 0xA3, 0x54, 0x4C, 0x99, 0x26, 0x0F, 0x50, 0x54]);
        b[38..54].fill(1);
        let t = self.timing();
        let (x, y) = self.size;
        let d = &mut b[54..72];
        d[..2].copy_from_slice(&((t.clock / 10_000) as u16).to_le_bytes());
        for (at, (n, blank)) in [(2, (x, BLANK.0)), (5, (y, BLANK.1))] {
            d[at..at + 3].copy_from_slice(&[n as u8, blank as u8, (n >> 8 << 4 | blank >> 8) as u8]);
        }
        // Where the pulses are in the blank parts: after 48 and 3, 32 and 6 long.
        d[8..12].copy_from_slice(&[48, 32, 3 << 4 | 6, 0]);
        d[12..15].copy_from_slice(&[w as u8, h as u8, (w >> 8 << 4 | h >> 8) as u8]);
        // Separate pulses, both positive.
        d[17] = 0x1E;
        b[72..90].copy_from_slice(b"\0\0\0\xFC\0wkernel\n     ");
        for at in [90, 108] {
            b[at + 3] = 0x10;
        }
        b[127] = b.iter().fold(0u8, |n, v| n.wrapping_sub(*v));
        b
    }
}

/// What is plugged in now, and what is to be, with the time at which somebody said so.
#[derive(Default)]
pub struct Plug(Mutex<Option<Monitor>>, Mutex<Option<(Monitor, Instant)>>);
impl Plug {
    pub fn now(&self) -> Option<Monitor> {
        *self.0.lock()
    }
    pub fn put(&self, m: Option<Monitor>) {
        *self.0.lock() = m;
    }
    /// The last one counts.
    pub fn wish(&self, m: Monitor, now: Instant) {
        *self.1.lock() = Some((m, now));
    }
    /// The monitor whose turn it is, or when to ask again. A window that is being made larger wishes
    /// for many, so there has to be some quiet after one.
    pub fn next(&self, now: Instant) -> (Option<Monitor>, Option<Instant>) {
        const QUIET: Duration = Duration::from_millis(200);
        let mut w = self.1.lock();
        match *w {
            Some((m, t)) if t + QUIET <= now => {
                *w = None;
                (Some(m).filter(|_| self.now() != Some(m)), None)
            }
            Some((_, t)) => (None, Some(t + QUIET)),
            None => (None, None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_last_wish_counts_after_some_quiet() {
        let (p, t) = (Plug::default(), Instant::now());
        let ms = |n| t + Duration::from_millis(n);
        let of = |w| Monitor { size: (w, 800), refresh: 60_000, dpi: 0 };
        p.put(Some(of(1280)));
        assert_eq!(p.next(t), (None, None));
        (0..10).for_each(|i| p.wish(of(1000 + i), ms(100 * u64::from(i))));
        assert_eq!(p.next(ms(1000)), (None, Some(ms(1100))));
        assert_eq!(p.next(ms(1100)), (Some(of(1009)), None));
        assert_eq!(p.next(ms(1100)), (None, None));
        // Away and back again.
        p.wish(of(1000), t);
        p.wish(of(1280), t);
        assert_eq!(p.next(ms(200)), (None, None));
    }
    #[test]
    fn edid() {
        let m = Monitor { size: (1080, 2340), refresh: 60_000, dpi: 0 };
        let b = m.edid();
        assert_eq!(b.iter().fold(0u8, |n, v| n.wrapping_add(*v)), 0);
        assert_eq!(b[..8], [0, 255, 255, 255, 255, 255, 255, 0]);
        assert_eq!((b[21], b[22], b[66], b[67]), (0, 0, 0, 0));
        let d = &b[54..72];
        assert_eq!(((d[4] as u32 >> 4) << 8 | d[2] as u32, (d[7] as u32 >> 4) << 8 | d[5] as u32), m.size);
        assert_eq!(u64::from(u16::from_le_bytes([d[0], d[1]])) * 10_000, m.timing().clock);
        // The model is another one for each size, and for each size of its pixels.
        let model = |m: Monitor| m.edid()[10..12].to_vec();
        let others = [m, Monitor { size: (2340, 1080), ..m }, Monitor { size: (1280, 800), ..m }, Monitor { dpi: 420, ..m }].map(model);
        assert!((0..4).all(|i| !others[..i].contains(&others[i])));
        let b = Monitor { dpi: 254, ..m }.edid();
        assert_eq!((b[21], b[22], b[66], b[67]), (10, 23, 108, 234));
    }
}

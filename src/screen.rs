//! Pictures of the screen, for a host without a display: a PNG file that is written anew when
//! the screen has changed.
use crate::{
    kernel,
    km::pnp::{HEIGHT, WIDTH},
};
use std::{ffi::CString, os::fd::RawFd, sync::OnceLock, time::Duration};

static FILE: OnceLock<String> = OnceLock::new();

pub fn want(file: String) {
    let _ = FILE.set(file);
}

/// The screen exists now, as the memory behind `fd`.
pub fn watch(fd: RawFd) {
    let Some(file) = FILE.get() else { return };
    let size = WIDTH as usize * HEIGHT as usize * 4;
    let at = unsafe { libc::mmap(std::ptr::null_mut(), size, libc::PROT_READ, libc::MAP_SHARED, fd, 0) };
    if at == libc::MAP_FAILED {
        return gap!("no memory to watch the screen");
    }
    let at = at as usize;
    let run = move || {
        let mut last = vec![];
        loop {
            // Drivers write at the same time; what is torn is right in the next picture.
            let now = unsafe { std::slice::from_raw_parts(at as *const u8, size) };
            if last != now {
                last = now.to_vec();
                crate::clock::tell(|| "the screen has changed".into());
                if !save(file, &png(WIDTH, HEIGHT, &last)) {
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
    fn picture() {
        // One red pixel; the checksums are those of other programs.
        let p = png(1, 1, &[0, 0, 255, 0]);
        assert_eq!(p[p.len() - 12..], *b"\0\0\0\0IEND\xAE\x42\x60\x82");
        let data = [0x78, 1, 1, 4, 0, 0xFB, 0xFF, 0, 255, 0, 0, 3, 1, 1, 0];
        assert_eq!(p[41..56], data);
    }
}

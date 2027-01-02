//! Large pages, each of which is as 512 of the smallest to the processor and to a new process, that
//! else gets a fault for every few pages that it touches. All of this may fail without harm.
use crate::libc;
use std::ops::Range;

pub const SIZE: usize = 1 << 21;

/// Makes one of unused shared memory. It works whether the host's setting for shared memory is on
/// or not, but there has to be something in the range.
pub fn shared(at: usize) {
    const MADV_COLLAPSE: libc::c_int = 25;
    unsafe {
        (at as *mut u8).write_volatile(0);
        libc::madvise(at as *mut _, SIZE, MADV_COLLAPSE);
    }
}

/// Puts our own code into such pages. To be called before there are other threads. The linker is
/// told in build.rs to have it begin where one can.
pub fn own_code() {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    for at in places(&maps, own_code as *const () as usize) {
        unsafe {
            // Twice as much, to have one in it that begins where it has to.
            let (rw, flags) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS);
            let room = libc::mmap(std::ptr::null_mut(), 2 * SIZE, rw, flags, -1, 0);
            if room == libc::MAP_FAILED {
                return;
            }
            let new = room.add(room.align_offset(SIZE));
            libc::madvise(new, SIZE, libc::MADV_HUGEPAGE);
            std::ptr::copy_nonoverlapping(at.start as *const u8, new.cast(), at.len());
            crate::arch::flush_code(new as u64, SIZE as u64);
            if libc::mprotect(new, SIZE, libc::PROT_READ | libc::PROT_EXEC) == 0 {
                libc::mremap(new, SIZE, SIZE, libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED, at.start as *mut libc::c_void);
            }
            let rest = [(room as usize, new as usize), (new as usize + SIZE, room as usize + 2 * SIZE)];
            rest.iter().filter(|r| r.0 < r.1).for_each(|r| _ = libc::munmap(r.0 as *mut _, r.1 - r.0));
        }
    }
}

/// The parts of the mapping with the address `of` that can each have a large page for itself.
fn places(maps: &str, of: usize) -> Vec<Range<usize>> {
    let range = |l: &str| {
        let (from, to) = l.split_once(' ')?.0.split_once('-')?;
        Some(usize::from_str_radix(from, 16).ok()?..usize::from_str_radix(to, 16).ok()?)
    };
    let all: Vec<Range<usize>> = maps.lines().filter_map(range).collect();
    let Some(i) = all.iter().position(|r| r.contains(&of)) else { return vec![] };
    let end = all[i].end;
    let free = all.get(i + 1).map_or(end, |r| r.start);
    let starts = (all[i].start.next_multiple_of(SIZE)..end).step_by(SIZE);
    starts.take_while(|a| a + SIZE <= free).map(|a| a..end.min(a + SIZE)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_large_pages_fit() {
        let maps = |next: &str| format!("555555000000-555555100000 r--p 0 0:0 1 /a\n555555100000-555555630000 r-xp 0 0:0 1 /a\n{next}-555555900000 rw-p 0 0:0 1 /a\n");
        let (one, two) = (0x5555_5520_0000..0x5555_5540_0000, 0x5555_5540_0000..0x5555_5560_0000);
        // The last one has room behind the end of the code only if nothing is there.
        assert_eq!(places(&maps("555555800000"), 0x5555_5510_0000), [one.clone(), two.clone(), 0x5555_5560_0000..0x5555_5563_0000]);
        assert_eq!(places(&maps("555555700000"), 0x5555_5562_FFFF), [one, two]);
        assert!(places(&maps("555555700000"), 0x10).is_empty());
    }

    #[test]
    fn code_still_runs_in_another_place() {
        own_code();
        own_code();
        assert_eq!("12".parse(), Ok(12));
    }
}

//! The one disk and the one volume on it, as programs see them that ask for more than files.
//!
//! Neither is a device of the host. The volume is the file system that the guest's root directory
//! is in, and as large; the disk is that and what a partition table takes. The table is of the old
//! kind, and its numbers are those of the name of the volume that lasts. What is asked for is
//! answered from that; the blocks themselves cannot be read.
use super::{
    Blob, Cx, access, etw::guid, sddl,
    swdevice::{Interface, Software},
    token,
};
use crate::{
    fs,
    km::pnp,
    ob::{self, File, Object, Tables},
    status::*,
};
use std::{
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::PathBuf,
    sync::OnceLock,
};

pub const DISK: &str = r"\Device\Harddisk0\DR0";
/// The disk's signature, and where its one partition begins.
const SIGNATURE: u32 = 0x1D00_C0DE;
const START: u64 = 1 << 20;
const SECTOR: u32 = 512;
/// The type of a partition with NTFS, and the size of an entry of the table.
const NTFS: u8 = 7;
const ENTRY: usize = 144;

const DISK_LINK: &str = r"\??\WKERNEL#Disk&Ven_wkernel&Prod_disk#0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}";
const VOLUME_LINK: &str =
    r"\??\STORAGE#Volume#{1d00c0de-0000-0000-0000-000000000000}#0000000000100000#{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";
const PARTITION_LINK: &str =
    r"\??\STORAGE#Volume#{1d00c0de-0000-0000-0000-000000000000}#0000000000100000#{53f5630a-b6bf-11d0-94f2-00a0c91efb8b}";
const DISK_DEVICE: &str = r"WKERNEL\Disk&Ven_wkernel&Prod_disk\0";
const VOLUME_DEVICE: &str = r"STORAGE\Volume\{1d00c0de-0000-0000-0000-000000000000}#0000000000100000";
const DISK_NAMES: [&str; 4] = [r"\??\PhysicalDrive0", DISK, r"\Device\Harddisk0\Partition0", DISK_LINK];
pub const VOLUME_NAMES: [&str; 4] =
    [r"\??\Harddisk0Partition1", r"\Device\Harddisk0\Partition1", VOLUME_LINK, PARTITION_LINK];

/// Whether a path names the disk.
pub fn is_disk(path: &str) -> bool {
    DISK_NAMES.iter().any(|n| path.eq_ignore_ascii_case(n))
}

/// The rights that an open of the disk or the volume gets. Everybody may ask what they are; what is
/// on them is for the system and administrators.
pub fn admit(want: u32) -> Result<u32> {
    const MAP: access::Mapping = [0x12_0089, 0x12_0116, 0x12_00A0, 0x1F_01FF];
    if crate::km::is_caller() {
        return Ok(want);
    }
    let d = sddl::parse("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GX;;;WD)(A;;GX;;;RC)")?;
    access::granted(&d, &token::effective(), want, &MAP)
}

/// The devices and the links to them in the namespace.
pub fn names(t: &mut Tables) {
    t.found(Object::Directory { path: r"\Device\Harddisk0".into() }, r"\Device\Harddisk0");
    t.found(Object::Opaque("Device"), DISK);
    let ends = [(&DISK_NAMES[..], DISK), (&VOLUME_NAMES[..], super::mount::DEVICE)];
    for (from, to) in ends.into_iter().flat_map(|(all, to)| all.iter().map(move |n| (*n, to))).filter(|n| n.0 != DISK) {
        t.found(Object::Link { target: to.into() }, from);
        if let Some(name) = from.strip_prefix(r"\??\") {
            t.found(Object::Link { target: to.into() }, &format!(r"\GLOBAL??\{name}"));
        }
    }
}

/// Has the plug and play manager know of both.
pub fn report() {
    let interface = |link: &str| {
        let class = guid(&link[link.len() - 38..]).expect("it ends with a GUID");
        Interface::new(class, link.replacen(r"\??\", r"\\?\", 1))
    };
    let disk = Software::built_in(
        DISK_DEVICE,
        "disk",
        ("DiskDrive", "{4d36e967-e325-11ce-bfc1-08002be10318}"),
        vec![interface(DISK_LINK)],
    );
    let volume = Software::built_in(
        VOLUME_DEVICE,
        "volume",
        ("Volume", "{71a27cdd-812a-11d0-bec7-08002be2092f}"),
        vec![interface(VOLUME_LINK), interface(PARTITION_LINK)],
    );
    let about: [&[(&str, &str)]; 2] = [
        &[("DeviceDesc", "@disk.inf,%disk_devdesc%;Disk drive"), ("FriendlyName", "wkernel disk"), ("Mfg", "wkernel")],
        &[("DeviceDesc", "@volume.inf,%volumedevicedesc%;Volume"), ("Mfg", "wkernel")],
    ];
    let hardware = [r"WKERNEL\Disk", r"STORAGE\Volume"];
    for ((d, texts), hardware) in [disk, volume].into_iter().zip(about).zip(hardware) {
        if let Err(e) = d.write_down(hardware, texts) {
            note!("{} is not in the registry: {e:#x}", d.name);
        }
        pnp::software().lock().push(d);
    }
}

/// What the disk of the host that the root directory is on has done: how many requests to read,
/// bytes and time they took, the same to write, those under way, and the time there were any. Others
/// on the host use it too.
#[derive(Debug, PartialEq)]
struct Traffic {
    reads: [u64; 3],
    writes: [u64; 3],
    waiting: u64,
    busy: u64,
}
/// Times of the host are in ms, those of NT in units of 100 ns.
const MS: u64 = 10_000;

impl Traffic {
    /// From `/sys/dev/block/NUMBER/stat`, where sectors have 512 bytes whatever the disk has.
    fn parse(text: &str) -> Option<Self> {
        let n: Vec<u64> = text.split_whitespace().map_while(|v| v.parse().ok()).collect();
        let &[r, _, rs, rt, w, _, ws, wt, waiting, busy, ..] = &n[..] else { return None };
        Some(Self { reads: [r, rs * 512, rt * MS], writes: [w, ws * 512, wt * MS], waiting, busy: busy * MS })
    }

    /// DISK_PERFORMANCE
    fn answer(&self, disk: bool) -> Blob {
        let now = fs::nt_time(std::time::SystemTime::now());
        let up = host_uptime();
        let ([r, read, rt], [w, written, wt]) = (self.reads, self.writes);
        let b = Blob::default().q(read).q(written).q(rt).q(wt).q(up.saturating_sub(self.busy));
        let b = b.d(r as u32).d(w as u32).d(self.waiting as u32).d(0).q(now);
        // Who has counted, and the number of the disk or volume there.
        b.d(u32::from(!disk)).wide(if disk { "Partmgr " } else { "VOLMGR  " }).d(0)
    }
}
fn host_uptime() -> u64 {
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) };
    t.tv_sec as u64 * 1000 * MS + t.tv_nsec as u64 / 100
}
fn traffic() -> Option<Traffic> {
    static PLACE: OnceLock<Option<PathBuf>> = OnceLock::new();
    let place = PLACE.get_or_init(|| {
        let of = |d: u64| PathBuf::from(format!("/sys/dev/block/{}:{}/stat", libc::major(d), libc::minor(d)));
        let root = fs::resolve(r"\??\C:\").ok()?.metadata().ok()?.dev();
        if of(root).exists() {
            return Some(of(root));
        }
        // What is written to an overlay goes to a directory somewhere else.
        let mounts = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
        let upper = upper(&mounts, &format!("{}:{}", libc::major(root), libc::minor(root)))?;
        Some(of(std::fs::metadata(upper).ok()?.dev())).filter(|p| p.exists())
    });
    Traffic::parse(&std::fs::read_to_string(place.as_ref()?).ok()?)
}
/// What WMI has of both in its block about disks: the name of the device and what it has done, with
/// the name by which it is opened.
pub fn for_wmi() -> Option<Vec<(String, Vec<u8>)>> {
    let t = traffic()?;
    let of = |(disk, device, name): (bool, &str, &str)| {
        let data = t.answer(disk).w(name.len() as u16 * 2).wide(name).0;
        (format!("{device}_0"), data)
    };
    Some([(true, DISK_DEVICE, DISK_NAMES[2]), (false, VOLUME_DEVICE, super::mount::DEVICE)].map(of).into())
}
/// The directory with the changes of the overlay with a number.
fn upper<'a>(mounts: &'a str, number: &str) -> Option<&'a str> {
    let line = mounts.lines().find(|l| l.split(' ').nth(2) == Some(number))?;
    line.rsplit(' ').next()?.split(',').find_map(|o| o.strip_prefix("upperdir="))
}

/// Which of the two is asked, and how large the volume is.
struct Asked {
    disk: bool,
    size: u64,
}
/// An answer, the least room there has to be, and how the request ends if it does not fit in whole.
type Answer = (Blob, usize, Status);

fn whole(b: Blob) -> Answer {
    let n = b.0.len();
    (b, n, SUCCESS)
}

impl Asked {
    fn disk_size(&self) -> u64 {
        START + self.size
    }

    /// Disks have no cylinders any more, but the numbers still have to be there.
    fn geometry(&self, b: Blob) -> Blob {
        const FIXED: u32 = 12;
        const HEADS: u32 = 255;
        const SECTORS: u32 = 63;
        b.q(self.disk_size() / u64::from(HEADS * SECTORS * SECTOR)).d(FIXED).d(HEADS).d(SECTORS).d(SECTOR)
    }

    /// An entry of the partition table; the other three are empty.
    fn partition(&self, b: Blob) -> Blob {
        let id = guid(&fs::VOLUME[fs::VOLUME.len() - 38..]).expect("it ends with a GUID");
        let b = b.d(0).d(0).q(START).q(self.size).d(1).d(0);
        // Active, known, and how many sectors are before it.
        b.b(NTFS).b(1).b(1).b(0).d((START / u64::from(SECTOR)) as u32).bytes(&id).zero(ENTRY - 56)
    }

    fn table(&self) -> Blob {
        self.partition(Blob::default().d(0).d(4).d(SIGNATURE).at(48)).zero(3 * ENTRY)
    }

    fn property(&self, property: u32) -> Result<Blob> {
        const VIRTUAL: u32 = 0xE;
        let b = Blob::default();
        Ok(match property {
            // The device: not removable, with a queue; the places of its maker, what it is, its
            // version and its serial number, of which it has only the first two.
            0 => b.d(0x28).d(0x35).b(0).b(0).b(0).b(1).d(0x28).d(0x30).d(0).d(0).d(VIRTUAL).d(0).d(0).bytes(b"wkernel\0disk\0"),
            // What it is connected to: the longest transfer and its pages, no alignment, a queue.
            1 => b.d(0x20).d(0x20).d(1 << 20).d(257).d(0).b(0).b(0).b(1).b(1).b(VIRTUAL as u8).b(0).w(0).d(0),
            // Alignment: cache line, logical and physical sector.
            6 => b.d(0x1C).d(0x1C).d(64).d(0).d(SECTOR).d(4096).d(0),
            // Seeking costs nothing; unused blocks can be given back.
            7 | 8 => b.d(12).d(12).d(u32::from(property == 8)),
            _ => {
                note!("storage property {property}");
                return Err(INVALID_DEVICE_REQUEST);
            }
        })
    }

    /// The answer to a request, or none if it is not one for a disk or a volume.
    fn answer(&self, code: u32, input: &[u32]) -> Option<Result<Answer>> {
        const DEVICE_NAME: u32 = 0x4D_0008;
        const GEOMETRY: u32 = 0x7_0000;
        const WRITABLE: u32 = 0x7_0024;
        const PERFORMANCE: u32 = 0x7_0020;
        const PARTITION: u32 = 0x7_0048;
        const TABLE: u32 = 0x7_0050;
        const GEOMETRY_AND_SIZE: u32 = 0x7_00A0;
        const ATTRIBUTES: u32 = 0x7_00F0;
        const LENGTH: u32 = 0x7_405C;
        const THERE: u32 = 0x2D_0800;
        const THERE_TO_READ: u32 = 0x2D_4800;
        const MEDIA: u32 = 0x2D_0C04;
        const REMOVAL: u32 = 0x2D_0C14;
        const NUMBER: u32 = 0x2D_1080;
        const PROPERTY: u32 = 0x2D_1400;
        const EXTENTS: u32 = 0x56_0000;
        const IS_OFFLINE: u32 = 0x56_0010;
        const IS_PARTITION: u32 = 0x56_0028;
        const IS_CLUSTERED: u32 = 0x56_0030;
        const GPT_ATTRIBUTES: u32 = 0x56_0038;
        let b = Blob::default();
        Some(Ok(match code {
            DEVICE_NAME => {
                let name = if self.disk { DISK } else { super::mount::DEVICE };
                (b.w(name.len() as u16 * 2).wide(name), 0, BUFFER_OVERFLOW)
            }
            GEOMETRY => whole(self.geometry(b)),
            GEOMETRY_AND_SIZE => {
                // The table's kind and signature, and that the firmware has said nothing.
                let b = self.geometry(b).q(self.disk_size()).d(0x18).d(0).d(SIGNATURE).at(32 + 0x18);
                (b.d(0x38).at(32 + 0x18 + 0x38), 32, SUCCESS)
            }
            PERFORMANCE => match traffic() {
                Some(t) => whole(t.answer(self.disk)),
                // As if nobody counted.
                None => return Some(Err(INVALID_DEVICE_REQUEST)),
            },
            PARTITION if self.disk => {
                whole(b.d(0).d(0).q(0).q(self.disk_size()).at(ENTRY))
            }
            PARTITION => whole(self.partition(b)),
            TABLE => whole(self.table()),
            LENGTH => whole(b.q(if self.disk { self.disk_size() } else { self.size })),
            // A disk, the first, and its first partition or none.
            NUMBER => whole(b.d(7).d(0).d(u32::from(!self.disk))),
            MEDIA => whole(self.geometry(b.d(7).d(1)).d(1).d(0x8000_0008)),
            // Nothing can be taken out.
            REMOVAL => whole(b.d(8).d(0)),
            // Neither offline nor read-only.
            ATTRIBUTES => whole(b.d(16).d(0).q(0)),
            // Yes, as the request succeeds.
            WRITABLE | THERE | THERE_TO_READ => whole(b),
            EXTENTS if !self.disk => whole(b.d(1).d(0).d(0).d(0).q(START).q(self.size)),
            IS_PARTITION if !self.disk => whole(b),
            GPT_ATTRIBUTES if !self.disk => whole(b.q(0)),
            // No, as they fail.
            IS_OFFLINE if !self.disk => return Some(Err(UNSUCCESSFUL)),
            IS_CLUSTERED => return Some(Err(UNSUCCESSFUL)),
            PROPERTY => match input {
                // The caller may only want to know whether there is an answer.
                [property, query, ..] => match self.property(*property) {
                    Ok(_) if *query == 1 => whole(b),
                    Ok(b) => (b, 0, SUCCESS),
                    Err(e) => return Some(Err(e)),
                },
                _ => return Some(Err(INVALID_PARAMETER)),
            },
            // Requests that neither knows, those for disks with SCSI or ATA, and for volumes only.
            0x2D_5928 | 0x7_000C | 0x2D_0C00 | 0x56_00A0 | 0x4_1018 | 0x7_4080 => return Some(Err(INVALID_DEVICE_REQUEST)),
            c if self.disk && c >> 16 == 0x56 => return Some(Err(INVALID_DEVICE_REQUEST)),
            _ if self.disk => {
                gap!("disk request {code:#x}");
                return Some(Err(INVALID_DEVICE_REQUEST));
            }
            _ => return None,
        }))
    }
}

/// A request to the disk, the volume, or a file on it: what to answer, and in which way. None if it
/// is not about them.
pub fn control(cx: &Cx, f: &File, code: u32) -> Option<Result<Answer>> {
    let disk = is_disk(&f.path);
    if f.host.starts_with("/dev") {
        return None;
    }
    let size = {
        let mut v: libc::statvfs = unsafe { std::mem::zeroed() };
        unsafe { libc::fstatvfs(f.fd.as_raw_fd(), &mut v) };
        v.f_blocks as u64 * v.f_frsize as u64
    };
    let input = cx.at::<[u32; 2]>(6).ok().filter(|_| cx.d(7) >= 8);
    let answer = Asked { disk, size }.answer(code, input.as_ref().map_or(&[], |i| &i[..]))?;
    // The code says what the handle has to be good for.
    Some(answer.and_then(|a| ob::tables().find(cx.a(0), code >> 14 & 3).map(|_| a)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Asked; 2] = [Asked { disk: true, size: 1 << 30 }, Asked { disk: false, size: 1 << 30 }];
    fn word(b: &Blob, at: usize) -> u32 {
        u32::from_le_bytes(b.0[at..at + 4].try_into().unwrap())
    }
    fn get(a: &Asked, code: u32) -> Blob {
        a.answer(code, &[]).unwrap().unwrap().0
    }

    #[test]
    fn answers_are_as_long_as_their_structures() {
        for a in &ALL {
            let sizes = [(0x7_0000, 24), (0x7_00A0, 112), (0x7_0048, 144), (0x7_0050, 48 + 4 * 144), (0x2D_0C04, 40)];
            sizes.iter().for_each(|(code, n)| assert_eq!(get(a, *code).0.len(), *n, "{code:#x}"));
            for p in [0, 1, 6, 7, 8] {
                let b = a.property(p).unwrap();
                assert_eq!(word(&b, 4) as usize, b.0.len());
            }
        }
    }

    #[test]
    fn the_disk_holds_the_partition() {
        let [disk, volume] = &ALL;
        let (table, entry) = (get(disk, 0x7_0050), get(volume, 0x7_0048));
        assert_eq!(table.0[48..192], entry.0);
        assert_eq!((word(&entry, 8), word(&entry, 16), word(&entry, 24), word(&entry, 36)), (1 << 20, 1 << 30, 1, 2048));
        assert_eq!((word(&get(disk, 0x7_405C), 0), word(&get(volume, 0x7_405C), 0)), ((1 << 30) + (1 << 20), 1 << 30));
        assert_eq!((word(&table, 8), word(&entry, 40)), (SIGNATURE, SIGNATURE));
    }

    #[test]
    fn a_volume_has_extents_and_a_disk_does_not() {
        let [disk, volume] = &ALL;
        assert!(disk.answer(0x56_0000, &[]).unwrap().is_err() && disk.answer(0x56_0028, &[]).unwrap().is_err());
        assert_eq!(get(volume, 0x56_0000).0.len(), 32);
        assert_eq!((word(&get(disk, 0x2D_1080), 8), word(&get(volume, 0x2D_1080), 8)), (0, 1));
    }

    #[test]
    fn traffic_of_the_host_s_disk() {
        let t = Traffic::parse("  10 1 8 30 20 2 16 40 3 50 70 0 0\n").unwrap();
        assert_eq!(t, Traffic { reads: [10, 4096, 300_000], writes: [20, 8192, 400_000], waiting: 3, busy: 500_000 });
        assert_eq!((t.answer(true).0.len(), word(&t.answer(false), 64), Traffic::parse("1 2")), (88, 1, None));
        let mounts = "1 0 8:1 / / rw - ext4 /dev/a rw\n2 1 0:45 / /r rw - overlay overlay rw,lowerdir=/l,upperdir=/u/p,workdir=/w\n";
        assert_eq!((upper(mounts, "0:45"), upper(mounts, "8:1"), upper(mounts, "0:4")), (Some("/u/p"), None, None));
    }

    #[test]
    fn names_lead_to_one_of_them() {
        assert!(is_disk(r"\??\physicaldrive0") && !is_disk(r"\??\PhysicalDrive1") && !is_disk(r"\??\PhysicalDrive0\a"));
        for n in VOLUME_NAMES {
            assert_eq!(fs::by_letter(format!(r"{n}\a")), r"\??\C:\a");
        }
        assert_eq!(fs::by_letter(r"\??\GlobalRoot\Device\Harddisk0\Partition0".into()), DISK_NAMES[2]);
    }
}

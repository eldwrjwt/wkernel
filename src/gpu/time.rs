//! The clock of the host's GPU, which the kernel is asked for when a program measures how long the
//! GPU works. Vulkan reads it only for who has a device, so a process of its own does that. It has
//! no library until the first question, and ends with the last descriptor that leads to it.
use super::host::{self, Found};
use crate::lock::Mutex;
use libc::{c_char, c_void};
use std::{
    ffi::{CStr, CString},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    process::{Command, Stdio},
    sync::OnceLock,
};

/// The option under which this program is started for that.
pub const OPTION: &str = "--gpu-clock-of";

/// Both clocks at one moment.
#[derive(Clone, Copy, Default, Debug, PartialEq)]
#[repr(C)]
pub struct Time {
    /// Which question this answers: who asked before may have been killed.
    question: u64,
    /// Ticks of the GPU's in a second. 0 if its clock cannot be read.
    pub frequency: u64,
    pub gpu: u64,
    /// The host's monotonic clock, in ns.
    pub host: u64,
}

/// The way to that process. All processes of the system have the same descriptors.
static ASKED: OnceLock<OwnedFd> = OnceLock::new();

/// What all processes know of it.
#[derive(Default)]
pub struct State(Mutex<Questions>);
#[derive(Default)]
struct Questions {
    last: u64,
    /// It does not answer, or has no clock.
    none: bool,
}

/// Starts the process that waits for questions. Before there is a second one of the system's.
pub fn start(library: &str) {
    let Some((ours, its)) = pair() else { return };
    let mut c = Command::new("/proc/self/exe");
    c.args([OPTION, library]).stdin(Stdio::from(its)).stdout(Stdio::null()).stderr(Stdio::null());
    match c.spawn() {
        Ok(_) => _ = ASKED.set(ours),
        Err(e) => say!("wkernel: nobody reads the clock of the host's GPU: {e}"),
    }
}
fn pair() -> Option<(OwnedFd, OwnedFd)> {
    let mut ends = [0; 2];
    let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
    let r = unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, ends.as_mut_ptr()) };
    (r == 0).then(|| unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) })
}

/// Reads both clocks.
pub fn now() -> Option<Time> {
    let to = ASKED.get()?;
    let mut q = crate::kernel::kernel().gpu_time.0.lock();
    if q.none {
        return None;
    }
    q.last += 1;
    let t = question(to, q.last).filter(|t| t.frequency != 0);
    if t.is_none() {
        q.none = true;
        gap!("the clock of the host's GPU cannot be read");
    }
    t
}
fn question(to: &OwnedFd, n: u64) -> Option<Time> {
    let fd = to.as_raw_fd();
    unsafe {
        if whole(|| libc::send(fd, (&raw const n).cast(), 8, libc::MSG_NOSIGNAL)) != 8 {
            return None;
        }
        loop {
            // A library that does not come back is none.
            let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            if whole(|| libc::poll(&mut p, 1, 20_000) as isize) <= 0 {
                return None;
            }
            let mut t = Time::default();
            if whole(|| libc::recv(fd, (&raw mut t).cast(), size_of::<Time>(), 0)) != size_of::<Time>() as isize {
                return None;
            }
            if t.question == n {
                return Some(t);
            }
        }
    }
}
/// A call of the host's, again if a signal came: a thread that is to end gets one, and says nothing of the clock.
fn whole(mut call: impl FnMut() -> isize) -> isize {
    loop {
        let r = call();
        if r >= 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return r;
        }
    }
}

/// What the program does that was started for this.
pub fn tell(library: &str) {
    let Ok(library) = CString::new(library) else { return };
    let mut clock = None;
    answer(0, || clock.get_or_insert_with(|| Clock::of(&library)).as_ref()?.read());
}
/// Answers until nobody can ask any more.
fn answer(fd: i32, mut read: impl FnMut() -> Option<Time>) {
    let mut question = 0u64;
    while whole(|| unsafe { libc::recv(fd, (&raw mut question).cast(), 8, 0) }) == 8 {
        let t = Time { question, ..read().unwrap_or_default() };
        unsafe { libc::send(fd, (&raw const t).cast(), size_of::<Time>(), libc::MSG_NOSIGNAL) };
    }
}

/// VkDeviceCreateInfo
#[repr(C)]
struct DeviceInfo {
    kind: u32,
    next: u64,
    flags: u32,
    queues: u32,
    queue: *const QueueInfo,
    layers: [u64; 2],
    extensions: u32,
    names: *const *const c_char,
    features: u64,
}
/// VkDeviceQueueCreateInfo
#[repr(C)]
struct QueueInfo {
    kind: u32,
    next: u64,
    flags: u32,
    family: u32,
    count: u32,
    priorities: *const f32,
}
/// VkCalibratedTimestampInfoKHR
#[repr(C)]
struct Which {
    kind: u32,
    next: u64,
    clock: u32,
}
const OF_DEVICE: u32 = 0;
const MONOTONIC: u32 = 1;

type Read = unsafe extern "C" fn(u64, u32, *const Which, *mut u64, *mut u64) -> i32;

struct Clock {
    read: Read,
    device: u64,
    frequency: u64,
}
impl Clock {
    fn of(library: &CStr) -> Option<Clock> {
        let Found { get, instance, gpu, names, period, .. } = host::find(library)?;
        let all: [(&CStr, &CStr, &CStr); 2] = [
            (c"VK_KHR_calibrated_timestamps", c"vkGetCalibratedTimestampsKHR", c"vkGetPhysicalDeviceCalibrateableTimeDomainsKHR"),
            (c"VK_EXT_calibrated_timestamps", c"vkGetCalibratedTimestampsEXT", c"vkGetPhysicalDeviceCalibrateableTimeDomainsEXT"),
        ];
        let (name, read, clocks) = all.into_iter().find(|(n, ..)| names.iter().any(|a| a.starts_with(n.to_bytes_with_nul())))?;
        let find = |n: &CStr| Some(unsafe { get(instance, n.as_ptr()) }).filter(|p: &*mut c_void| !p.is_null());
        unsafe {
            let clocks: unsafe extern "C" fn(u64, *mut u32, *mut u32) -> i32 = std::mem::transmute(find(clocks)?);
            let (mut n, mut some) = (16, [u32::MAX; 16]);
            if clocks(gpu, &mut n, some.as_mut_ptr()) < 0 || ![OF_DEVICE, MONOTONIC].iter().all(|c| some.contains(c)) {
                return None;
            }
            let create: unsafe extern "C" fn(u64, *const DeviceInfo, u64, *mut u64) -> i32 = std::mem::transmute(find(c"vkCreateDevice")?);
            let queue = QueueInfo { kind: 2, next: 0, flags: 0, family: 0, count: 1, priorities: &1.0 };
            let (mut device, name) = (0, name.as_ptr());
            let info = DeviceInfo { kind: 3, next: 0, flags: 0, queues: 1, queue: &queue, layers: [0; 2], extensions: 1, names: &name, features: 0 };
            if create(gpu, &info, 0, &mut device) != 0 {
                return None;
            }
            Some(Clock { read: std::mem::transmute::<*mut c_void, Read>(find(read)?), device, frequency: frequency(period)? })
        }
    }
    fn read(&self) -> Option<Time> {
        let which = [OF_DEVICE, MONOTONIC].map(|clock| Which { kind: 1_000_184_000, next: 0, clock });
        let (mut times, mut apart) = ([0; 2], 0);
        let r = unsafe { (self.read)(self.device, 2, which.as_ptr(), times.as_mut_ptr(), &mut apart) };
        (r == 0).then_some(Time { question: 0, frequency: self.frequency, gpu: times[0], host: times[1] })
    }
}
/// How often a clock ticks in a second that needs so many ns for a tick.
fn frequency(period: f32) -> Option<u64> {
    let f = 1e9 / f64::from(period);
    (f.is_finite() && f >= 1.0).then_some(f as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout() {
        use std::mem::offset_of;
        assert_eq!((size_of::<DeviceInfo>(), size_of::<QueueInfo>(), size_of::<Which>()), (72, 40, 24));
        assert_eq!((offset_of!(DeviceInfo, names), offset_of!(QueueInfo, priorities)), (56, 32));
    }

    #[test]
    fn frequencies() {
        assert_eq!((frequency(1.0), frequency(10.0)), (Some(1_000_000_000), Some(100_000_000)));
        assert_eq!((frequency(0.0), frequency(f32::NAN)), (None, None));
    }

    #[test]
    fn an_answer_to_another_is_left_out() {
        let (ours, its) = pair().unwrap();
        let there = std::thread::spawn(move || {
            let mut n = 0;
            answer(its.as_raw_fd(), || {
                n += 1;
                (n < 4).then_some(Time { question: 0, frequency: 5, gpu: n, host: 2 * n })
            });
        });
        // Somebody was killed who had asked.
        assert_eq!(unsafe { libc::send(ours.as_raw_fd(), (&raw const *&7u64).cast(), 8, 0) }, 8);
        assert_eq!(question(&ours, 8), Some(Time { question: 8, frequency: 5, gpu: 2, host: 4 }));
        assert_eq!(question(&ours, 9).unwrap().gpu, 3);
        assert_eq!(question(&ours, 10).unwrap().frequency, 0);
        drop(ours);
        there.join().unwrap();
    }

    #[test]
    fn nobody_there() {
        let (ours, its) = pair().unwrap();
        drop(its);
        assert_eq!(question(&ours, 1), None);
    }
}

//! The network adapter that guests find with `--net`: an Ethernet card with the addresses, the
//! gateway and the size of packets of the interface over which the host reaches others.
//!
//! What is not the host's: the hardware address, and the server for names, [`RESOLVER`]. That one
//! is no machine. What is sent to its port 53 goes to the server that the host itself asks.
use super::{Blob, Cx, registry};
use crate::{status::*, vm};
use std::{
    net::Ipv4Addr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicPtr, Ordering::*},
    },
};

/// From a range that is kept for documentation, so nobody has it.
pub const RESOLVER: [u8; 4] = [192, 0, 2, 53];

/// The adapter's number and identifiers. The long number has the type, 6 for Ethernet, on top.
pub const INDEX: u32 = 2;
pub const LUID: u64 = 6 << 48 | 0x8000 << 24;
/// The type of Ethernet.
pub const KIND: u32 = (LUID >> 48) as u32;
pub const GUID: [u8; 16] = [0x3A, 0x0E, 0x5D, 0x77, 0x2C, 0xB1, 0x52, 0x4E, 0x8F, 0x46, 0x19, 0xC4, 0xA2, 0x7B, 0x60, 0xD8];
/// The physical medium: Ethernet again.
pub const MEDIUM: u32 = 14;
pub const NAME: &str = "Ethernet";
pub const DESCRIPTION: &str = "Network of the host";
/// Locally administered.
pub const HARDWARE: [u8; 6] = [0x02, 0x77, 0x6B, 0x00, 0x00, 0x01];

/// The interface that every system has, over which guests reach each other.
pub const LOOPBACK: u32 = 1;
pub const LOOPBACK_LUID: u64 = 24 << 48;
pub const LOOPBACK_GUID: [u8; 16] = [0x5C, 0x91, 0x3E, 0xD2, 0x08, 0x6F, 0xA7, 0x4B, 0xB6, 0x1D, 0x70, 0x35, 0xE9, 0x0C, 0x44, 0xAB];
/// Whether it has an address of version 6, which is for the host to say. Found before there are
/// other processes.
pub static LOOPBACK_6: AtomicBool = AtomicBool::new(false);

/// An address and how many of its bits are those of the network.
pub type Address<const N: usize> = ([u8; N], u8);

#[derive(Debug, Clone, PartialEq)]
pub struct Adapter {
    /// What the host calls it.
    pub name: String,
    /// Whether it leads to others now. If not, the rest is how it was.
    pub on: bool,
    /// The number that is another one each time it leads to others again.
    pub epoch: u32,
    pub v4: Address<4>,
    pub gate4: [u8; 4],
    /// Of version 6 only if the host has a way to others with that.
    pub v6: Vec<Address<16>>,
    pub gate6: Option<[u8; 16]>,
    /// The longest packet.
    pub mtu: u32,
    /// In bits per second, if the host says it.
    pub speed: Option<u64>,
    pub limits: Limits,
}

/// What the host does with packets of version 4.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    /// Over how many machines they go.
    pub life: u32,
    /// For how many seconds the parts of one are kept.
    pub parts: u32,
}
impl Limits {
    /// In the network namespace of the caller.
    pub fn read() -> Limits {
        let number = |what: &str| {
            let text = std::fs::read_to_string(format!("/proc/sys/net/ipv4/{what}")).ok()?;
            text.trim().parse().ok()
        };
        Limits { life: number("ip_default_ttl").unwrap_or(64), parts: number("ipfrag_time").unwrap_or(30) }
    }
}

/// Where it is, which is the same for all processes of guests. One that is no longer the case stays
/// in memory, as somebody may be reading it: the host's network seldom changes.
static ADAPTER: OnceLock<&AtomicPtr<Adapter>> = OnceLock::new();

/// None without `--net`.
pub fn adapter() -> Option<&'static Adapter> {
    ADAPTER.get().map(|a| unsafe { &*a.load(Acquire) })
}
/// The same, if it leads to others now.
pub fn connected() -> Option<&'static Adapter> {
    adapter().filter(|a| a.on)
}

/// Looks for it. To be called in the host's namespace, before there are other processes and before
/// the registry is read.
pub fn find() {
    let a = look().unwrap_or_else(|| {
        gap!("the host has no default route of version 4 with an address, so the network adapter is not connected");
        Adapter::unconnected()
    });
    let _ = ADAPTER.set(Box::leak(Box::new(AtomicPtr::new(Box::leak(Box::new(a))))));
}
/// Looks at the host again, in its namespace. Gives how the adapter was, and how it is, if that is
/// not the same. Not for two threads at once.
pub fn again() -> Option<[&'static Adapter; 2]> {
    let old = adapter()?;
    let new = old.then(look());
    if new == *old {
        return None;
    }
    let new: &Adapter = Box::leak(Box::new(new));
    ADAPTER.get()?.store((&raw const *new).cast_mut(), Release);
    Some([old, new])
}
impl Adapter {
    /// One that was never connected, of which little is known.
    fn unconnected() -> Adapter {
        let (v4, limits) = (([0; 4], 0), Limits::read());
        Adapter { name: String::new(), on: false, epoch: 0, v4, gate4: [0; 4], v6: vec![], gate6: None, mtu: 1500, speed: None, limits }
    }
    /// What it has become, if the host now has `found`.
    fn then(&self, found: Option<Adapter>) -> Adapter {
        let Some(mut new) = found else { return Adapter { on: false, ..self.clone() } };
        new.epoch = self.epoch + u32::from(!self.on || self.name != new.name);
        new
    }
}

/// The adapter as the host has it now.
fn look() -> Option<Adapter> {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    // The first thread, which the host would show to all, is in another namespace later.
    let (name, gate4) = way(&read("/proc/thread-self/net/route"))?;
    let (v4, mut v6) = addresses(&name);
    let v4 = v4?;
    let gate6 = way6(&read("/proc/thread-self/net/ipv6_route"), &name);
    if gate6.is_none() {
        v6.clear();
    }
    let number = |what: &str| read(&format!("/sys/class/net/{name}/{what}")).trim().parse::<u32>().ok();
    Some(Adapter {
        on: true,
        epoch: 0,
        v4,
        gate4,
        v6,
        gate6,
        mtu: mtu(&name).unwrap_or(1500),
        speed: number("speed").filter(|s| *s != 0).map(|s| u64::from(s) * 1_000_000),
        limits: Limits::read(),
        name,
    })
}

/// The longest packet of an interface in the caller's namespace. Asked for so, as /sys may be that of another namespace.
pub fn mtu(name: &str) -> Option<u32> {
    let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if s < 0 {
        return None;
    }
    let s = unsafe { OwnedFd::from_raw_fd(s) };
    let mut r: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, from) in r.ifr_name[..libc::IFNAMSIZ - 1].iter_mut().zip(name.bytes()) {
        *to = from as _;
    }
    let ok = unsafe { libc::ioctl(s.as_raw_fd(), libc::SIOCGIFMTU as _, &mut r) } == 0;
    ok.then(|| unsafe { r.ifr_ifru.ifru_mtu } as u32)
}

/// The interface and the gateway of the best default route in the host's table.
fn way(table: &str) -> Option<(String, [u8; 4])> {
    let lines = table.lines().skip(1).filter_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let hex = |i: usize| u32::from_str_radix(f.get(i)?, 16).ok();
        // Up, and not one that refuses.
        let fits = hex(1)? == 0 && hex(7)? == 0 && hex(3)? & 0x201 == 1;
        let metric: u32 = f.get(6)?.parse().ok()?;
        // The words of the address are in the host's order.
        fits.then(|| (metric, f[0].to_string(), hex(2).unwrap_or(0).to_ne_bytes()))
    });
    lines.min_by_key(|l| l.0).map(|l| (l.1, l.2))
}

/// The gateway of version 6 on that interface.
fn way6(table: &str, name: &str) -> Option<[u8; 16]> {
    table.lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let all = f.len() == 10 && f[9] == name && f[0].bytes().all(|b| b == b'0') && f[1] == "00";
        let flags = u32::from_str_radix(f.get(8)?, 16).ok()?;
        let gate = u128::from_str_radix(f.get(4)?, 16).ok()?;
        (all && flags & 0x201 == 1 && gate != 0).then(|| gate.to_be_bytes())
    })
}

/// The first address of version 4 of an interface, and those of version 6 that others know.
fn addresses(name: &str) -> (Option<Address<4>>, Vec<Address<16>>) {
    let (mut v4, mut v6) = (None, vec![]);
    let mut all = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut all) } < 0 {
        return (v4, v6);
    }
    let mut at = all;
    while let Some(i) = unsafe { at.as_ref() } {
        at = i.ifa_next;
        let called = unsafe { std::ffi::CStr::from_ptr(i.ifa_name) };
        if called.to_bytes() != name.as_bytes() || i.ifa_addr.is_null() || i.ifa_netmask.is_null() {
            continue;
        }
        match i32::from(unsafe { (*i.ifa_addr).sa_family }) {
            libc::AF_INET => {
                let of = |a: *mut libc::sockaddr| unsafe { (*a.cast::<libc::sockaddr_in>()).sin_addr.s_addr };
                v4 = v4.or(Some((of(i.ifa_addr).to_ne_bytes(), of(i.ifa_netmask).count_ones() as u8)));
            }
            libc::AF_INET6 => {
                let of = |a: *mut libc::sockaddr| unsafe { (*a.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr };
                let a = of(i.ifa_addr);
                if !(a[0] == 0xFE && a[1] & 0xC0 == 0x80) {
                    v6.push((a, u128::from_ne_bytes(of(i.ifa_netmask)).count_ones() as u8));
                }
            }
            _ => {}
        }
    }
    unsafe { libc::freeifaddrs(all) };
    (v4, v6)
}

/// The server that the host asks for names now.
pub fn server() -> Option<[u8; 4]> {
    first(&std::fs::read_to_string("/etc/resolv.conf").ok()?)
}
/// The first one of version 4, which sockets of both versions reach.
fn first(text: &str) -> Option<[u8; 4]> {
    text.lines().find_map(|l| {
        let mut words = l.split_whitespace();
        let named = words.next() == Some("nameserver");
        words.next().filter(|_| named)?.parse().ok().map(|a: Ipv4Addr| a.octets())
    })
}

/// Where the network setup service has the interfaces that it knows, by their identifiers.
pub const SET_UP: &str = r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\NetworkSetup2\Interfaces";

/// The name of the adapter, which its user may have changed.
pub fn name() -> String {
    let given = registry::text(&format!(r"{SET_UP}\{}\Kernel", guid()), "IfAlias");
    given.filter(|n| !n.is_empty()).map_or_else(|| NAME.into(), |n| n.chars().take(128).collect())
}

/// The identifier as names of keys have it.
pub fn guid() -> String {
    let [a, b, c, d, e, f, g, h, rest @ ..] = GUID;
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02X}")).collect::<String>();
    format!("{{{}-{}-{}-{}-{}}}", hex(&[d, c, b, a]), hex(&[f, e]), hex(&[h, g]), hex(&rest[..2]), hex(&rest[2..]))
}

/// Whether a path names the adapter's device, and there is an adapter.
pub fn is_device(path: &str) -> bool {
    let name = [r"\device\", r"\??\", r"\dosdevices\", r"\global??\"].iter().find_map(|d| {
        let (start, name) = path.split_at_checked(d.len())?;
        start.eq_ignore_ascii_case(d).then_some(name)
    });
    name.is_some_and(|n| n.eq_ignore_ascii_case(&guid())) && adapter().is_some()
}
/// IOCTL_NDIS_QUERY_GLOBAL_STATS: what the driver says of the adapter, by the number of an object.
const QUERY: u32 = 0x17_0002;
/// The same for a list of numbers.
const QUERY_ALL: u32 = 0x17_003E;
/// Passes a request to the driver. Its result is in the structure, at 0x24, and the number of what it
/// is about at 4.
const PASS: u32 = 0x17_009C;
pub fn control(cx: &mut Cx) -> Result<u64> {
    let (code, given) = (cx.d(5), cx.d(7).min(0x1000) as usize);
    let what: Vec<_> = unsafe { vm::bytes(cx.a(6), given) }.as_chunks().0.iter().map(|w| u32::from_le_bytes(*w)).collect();
    let a = adapter().ok_or(NOT_FOUND)?;
    let found = match (code, &what[..]) {
        (QUERY, []) => return Err(INVALID_PARAMETER),
        (QUERY, [n, ..]) => object(a, *n).ok_or_else(|| {
            gap!("object {n:#x} of the network adapter");
            NOT_SUPPORTED
        })?,
        (QUERY_ALL, all) => objects(a, all),
        // These are about what hardware does by itself, and there is none.
        (PASS, all) if all.len() >= 11 => {
            note!("request {:x?} to the driver of the network adapter", &all[..11]);
            let mut b = all.to_vec();
            b[9] = NOT_SUPPORTED;
            b[..11].iter().fold(Blob::default(), |b, w| b.d(*w))
        }
        _ => {
            gap!("request {code:#x} to the network adapter");
            return Err(INVALID_DEVICE_REQUEST);
        }
    };
    if (cx.d(9) as usize) < found.0.len() {
        return Err(BUFFER_TOO_SMALL);
    }
    unsafe { vm::store(cx.a(8), &found.0) };
    Ok(found.0.len() as u64)
}
/// Each behind its number and its size. Those that nobody knows are left out.
fn objects(a: &Adapter, all: &[u32]) -> Blob {
    let known = all.iter().filter_map(|n| Some((*n, object(a, *n)?)));
    known.fold(Blob::default(), |b, (n, v)| b.d(n).d(v.0.len() as u32).bytes(&v.0))
}
fn object(a: &Adapter, what: u32) -> Option<Blob> {
    const HEADER: u32 = 14;
    let b = Blob::default();
    Some(match what {
        // The medium, as it can be and as it is: Ethernet.
        0x1_0103 | 0x1_0104 => b.d(0),
        // The longest packet, without what Ethernet puts before it and with that.
        0x1_0106 => b.d(a.mtu),
        0x1_0111 => b.d(a.mtu + HEADER),
        // In steps of 100 bits per second.
        0x1_0107 => b.d((a.speed? / 100).try_into().unwrap_or(u32::MAX)),
        0x1_010D => b.bytes(DESCRIPTION.as_bytes()).b(0),
        // Whether it is connected, where 1 is for no.
        0x1_0114 => b.d(u32::from(!a.on)),
        0x1_0202 => b.d(MEDIUM),
        0x101_0101 | 0x101_0102 => b.bytes(&HARDWARE),
        _ => return None,
    })
}

/// What the registry says of the adapter, below `Services` of the control set: how each version
/// of the protocol is set up on it. The host's search list for names is left out.
pub fn settings(a: &Adapter) -> Vec<(String, Vec<(&'static str, Setting)>)> {
    let ip = |a: [u8; 4]| Ipv4Addr::from(a).to_string();
    let mask = u32::MAX.checked_shl(32 - u32::from(a.v4.1)).unwrap_or(0);
    let mut own = vec![("EnableDHCP", Setting::Number(0)), ("NameServer", Setting::Text(ip(RESOLVER)))];
    // As long as it was never connected it has none.
    if a.v4.0 != [0; 4] {
        own.push(("IPAddress", Setting::List(ip(a.v4.0))));
        own.push(("SubnetMask", Setting::List(ip(mask.to_be_bytes()))));
        own.push(("DefaultGateway", Setting::List(ip(a.gate4))));
    }
    vec![
        (format!(r"Tcpip\Parameters\Interfaces\{}", guid()), own),
        (format!(r"Tcpip6\Parameters\Interfaces\{}", guid()), vec![("EnableDHCP", Setting::Number(0))]),
        // From here others get to the first one.
        (
            format!(r"Tcpip\Parameters\Adapters\{}", guid()),
            vec![("IpConfig", Setting::List(format!(r"Tcpip\Parameters\Interfaces\{}", guid())))],
        ),
    ]
}
#[derive(PartialEq)]
pub enum Setting {
    Number(u32),
    Text(String),
    /// With a single entry.
    List(String),
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn one() -> Adapter {
        let v6 = vec![([0x20, 1, 0xD, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7], 64)];
        let gate6 = Some([0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let limits = Limits { life: 100, parts: 20 };
        let (v4, gate4) = (([10, 1, 130, 7], 17), [10, 1, 128, 1]);
        Adapter { name: "e0".into(), on: true, epoch: 0, v4, gate4, v6, gate6, mtu: 1400, speed: None, limits }
    }

    #[test]
    fn a_driver_answers() {
        let (on, off) = (one(), Adapter { on: false, speed: Some(1_000_000_000), ..one() });
        let of = |a, what| object(a, what).map(|b| b.0);
        assert_eq!([of(&on, 0x1_0114), of(&off, 0x1_0114)], [Some(vec![0; 4]), Some(vec![1, 0, 0, 0])]);
        assert_eq!([of(&on, 0x1_0107), of(&off, 0x1_0107)], [None, Some(10_000_000u32.to_le_bytes().to_vec())]);
        assert_eq!(of(&on, 0x101_0102), Some(HARDWARE.to_vec()));
        // Without the speed, which nobody knows.
        let all = [0x1_0114u32, 4, 0, 0x1_0202, 4, MEDIUM].iter().flat_map(|n| n.to_le_bytes()).collect::<Vec<_>>();
        assert_eq!(objects(&on, &[0x1_0114, 0x1_0107, 0x1_0202]).0, all);
    }

    #[test]
    fn changes() {
        let a = one();
        assert_eq!(a.then(Some(one())), a);
        let off = a.then(None);
        assert_eq!(off, Adapter { on: false, ..one() });
        assert_eq!(off.then(None), off);
        assert_eq!(off.then(Some(one())), Adapter { epoch: 1, ..one() });
        let other = Adapter { name: "e1".into(), v4: ([10, 2, 0, 1], 24), ..one() };
        assert_eq!(a.then(Some(other.clone())), Adapter { epoch: 1, ..other });
        assert_eq!(a.then(Some(Adapter { mtu: 1300, ..one() })).epoch, 0);
        // The host is offline when the system starts.
        let first = Adapter::unconnected();
        assert_eq!((first.on, settings(&first)[0].1.len()), (false, 2));
        let later = first.then(Some(one()));
        assert_eq!((later.on, later.epoch, settings(&later)[0].1.len()), (true, 1, 5));
    }

    #[test]
    fn ways() {
        let head = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";
        let line = |n, to, by: [u8; 4], flags, metric| {
            format!("{n}\t{to}\t{:08X}\t{flags}\t0\t0\t{metric}\t00000000\t0\t0\t0\n", u32::from_ne_bytes(by))
        };
        let all = [
            head.to_string(),
            line("e0", "0011000A", [0; 4], "0001", 0),
            line("e1", "00000000", [10, 0, 0, 9], "0003", 200),
            line("e2", "00000000", [10, 0, 0, 1], "0003", 100),
            line("e3", "00000000", [0; 4], "0201", 1),
        ];
        assert_eq!(way(&all.concat()), Some(("e2".into(), [10, 0, 0, 1])));
        assert_eq!(way(head), None);

        let zero = "0".repeat(32);
        let gate = format!("fe80{}1", "0".repeat(27));
        let six = |n, flags| format!("{zero} 00 {zero} 00 {gate} 00000400 00000001 00000000 {flags} {n}\n");
        assert_eq!(way6(&six("e0", "00000003"), "e0").map(|g| (g[0], g[15])), Some((0xFE, 1)));
        assert_eq!(way6(&six("lo", "00200200"), "lo"), None);
        assert_eq!(way6(&six("e0", "00000003"), "e1"), None);
    }

    #[test]
    fn servers() {
        let text = "# nameserver 1.1.1.1\nsearch a.example\nnameserver 2001:db8::1\nnameserver 127.0.0.11\nnameserver 10.0.0.2\n";
        assert_eq!(first(text), Some([127, 0, 0, 11]));
        assert_eq!(first("nameserver\noptions ndots:0\n"), None);
    }

    #[test]
    fn identifier() {
        assert_eq!(guid(), "{775D0E3A-B12C-4E52-8F46-19C4A27B60D8}");
    }
}

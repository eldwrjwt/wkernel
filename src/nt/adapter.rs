//! The network adapter that guests find with `--net`: an Ethernet card with the addresses, the
//! gateway and the size of packets of the interface over which the host reaches others.
//!
//! What is not the host's: the hardware address, and the server for names, [`RESOLVER`]. That one
//! is no machine. What is sent to its port 53 goes to the server that the host itself asks.
use std::{net::Ipv4Addr, sync::OnceLock};

/// From a range that is kept for documentation, so nobody has it.
pub const RESOLVER: [u8; 4] = [192, 0, 2, 53];

/// The adapter's number and identifiers. The long number has the type, 6 for Ethernet, on top.
pub const INDEX: u32 = 2;
pub const LUID: u64 = 6 << 48 | 0x8000 << 24;
/// The type of Ethernet.
pub const KIND: u32 = (LUID >> 48) as u32;
/// The number that is another one after each change of its medium: there are none.
pub const EPOCH: u32 = 0;
pub const GUID: [u8; 16] = [0x3A, 0x0E, 0x5D, 0x77, 0x2C, 0xB1, 0x52, 0x4E, 0x8F, 0x46, 0x19, 0xC4, 0xA2, 0x7B, 0x60, 0xD8];
pub const NAME: &str = "Ethernet";
pub const DESCRIPTION: &str = "Network of the host";
/// Locally administered.
pub const HARDWARE: [u8; 6] = [0x02, 0x77, 0x6B, 0x00, 0x00, 0x01];

/// An address and how many of its bits are those of the network.
pub type Address<const N: usize> = ([u8; N], u8);

#[derive(Debug, Clone, PartialEq)]
pub struct Adapter {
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

static ADAPTER: OnceLock<Adapter> = OnceLock::new();

/// None without `--net`, or if the host itself reaches nobody.
pub fn adapter() -> Option<&'static Adapter> {
    ADAPTER.get()
}

/// Looks at the host. To be called in its namespace, before the registry is read.
pub fn find() {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let Some((name, gate4)) = way(&read("/proc/net/route")) else {
        return gap!("the host has no default route of version 4, so guests find no network adapter");
    };
    let (v4, mut v6) = addresses(&name);
    let Some(v4) = v4 else { return gap!("the host's interface {name} has no address") };
    let gate6 = way6(&read("/proc/net/ipv6_route"), &name);
    if gate6.is_none() {
        v6.clear();
    }
    let number = |what: &str| read(&format!("/sys/class/net/{name}/{what}")).trim().parse::<u32>().ok();
    let _ = ADAPTER.set(Adapter {
        v4,
        gate4,
        v6,
        gate6,
        mtu: number("mtu").unwrap_or(1500),
        speed: number("speed").filter(|s| *s != 0).map(|s| u64::from(s) * 1_000_000),
        limits: Limits::read(),
    });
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

/// The identifier as names of keys have it.
pub fn guid() -> String {
    let [a, b, c, d, e, f, g, h, rest @ ..] = GUID;
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02X}")).collect::<String>();
    format!("{{{}-{}-{}-{}-{}}}", hex(&[d, c, b, a]), hex(&[f, e]), hex(&[h, g]), hex(&rest[..2]), hex(&rest[2..]))
}

/// What the registry says of the adapter, below `Services` of the control set: how each version
/// of the protocol is set up on it. The host's search list for names is left out.
pub fn settings() -> Vec<(String, Vec<(&'static str, Setting)>)> {
    let Some(a) = adapter() else { return vec![] };
    let ip = |a: [u8; 4]| Ipv4Addr::from(a).to_string();
    let mask = u32::MAX.checked_shl(32 - u32::from(a.v4.1)).unwrap_or(0);
    vec![
        (
            format!(r"Tcpip\Parameters\Interfaces\{}", guid()),
            vec![
                ("EnableDHCP", Setting::Number(0)),
                ("IPAddress", Setting::List(ip(a.v4.0))),
                ("SubnetMask", Setting::List(ip(mask.to_be_bytes()))),
                ("DefaultGateway", Setting::List(ip(a.gate4))),
                ("NameServer", Setting::Text(ip(RESOLVER))),
            ],
        ),
        (format!(r"Tcpip6\Parameters\Interfaces\{}", guid()), vec![("EnableDHCP", Setting::Number(0))]),
        // From here others get to the first one.
        (
            format!(r"Tcpip\Parameters\Adapters\{}", guid()),
            vec![("IpConfig", Setting::List(format!(r"Tcpip\Parameters\Interfaces\{}", guid())))],
        ),
    ]
}
pub enum Setting {
    Number(u32),
    Text(String),
    /// With a single entry.
    List(String),
}

#[cfg(test)]
mod tests {
    use super::*;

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

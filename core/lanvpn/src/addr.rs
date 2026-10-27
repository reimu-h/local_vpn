//! Address helpers: tunnel subnet allocation and local interface enumeration (`getifaddrs`).

use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::keys::{random_bytes, random_u32};

/// Picks a random `10.x.y.0/24` for a new gateway, to make clashes with real LANs unlikely.
pub fn random_tunnel_subnet_v4() -> Ipv4Net {
    let r = random_u32();
    let second = 64 + (r % 190) as u8; // 64..=253
    let third = (r >> 8) as u8;
    Ipv4Net::new(Ipv4Addr::new(10, second, third, 0), 24).expect("valid prefix")
}

/// Picks a random RFC 4193 unique local `/64` for a new gateway.
pub fn random_tunnel_subnet_v6() -> Ipv6Net {
    let mut g = [0u8; 5];
    random_bytes(&mut g);
    let segments =
        [0xfd00 | g[0] as u16, (g[1] as u16) << 8 | g[2] as u16, (g[3] as u16) << 8 | g[4] as u16, 0, 0, 0, 0, 0];
    Ipv6Net::new(Ipv6Addr::from(segments), 64).expect("valid prefix")
}

/// The `n`-th address of an IPv4 network (`n = 1` is the gateway).
pub fn nth_host_v4(net: &Ipv4Net, n: u32) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(net.network()).wrapping_add(n))
}

/// The `n`-th address of an IPv6 network (`n = 1` is the gateway).
pub fn nth_host_v6(net: &Ipv6Net, n: u128) -> Ipv6Addr {
    Ipv6Addr::from(u128::from(net.network()).wrapping_add(n))
}

/// One address of a local network interface.
#[derive(Debug, Clone)]
pub struct InterfaceAddr {
    pub name: String,
    pub addr: IpAddr,
    pub prefix: u8,
    pub up: bool,
    pub loopback: bool,
    pub point_to_point: bool,
}

impl InterfaceAddr {
    pub fn network(&self) -> Option<IpNet> {
        IpNet::new(self.addr, self.prefix).ok().map(|n| n.trunc())
    }
}

/// Lists the addresses of all local interfaces.
pub fn interface_addrs() -> Vec<InterfaceAddr> {
    let mut out = Vec::new();
    // SAFETY: getifaddrs allocates a linked list that we walk read-only and free afterwards.
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return out;
        }
        let mut cur = head;
        while !cur.is_null() {
            let ifa = &*cur;
            cur = ifa.ifa_next;
            if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
                continue;
            }
            let Some(addr) = sockaddr_to_ip(ifa.ifa_addr) else {
                continue;
            };
            let prefix = if ifa.ifa_netmask.is_null() {
                if addr.is_ipv4() { 32 } else { 128 }
            } else {
                netmask_prefix(ifa.ifa_netmask).unwrap_or(if addr.is_ipv4() { 32 } else { 128 })
            };
            let flags = ifa.ifa_flags as i64;
            out.push(InterfaceAddr {
                name: CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned(),
                addr,
                prefix,
                up: flags & libc::IFF_UP as i64 != 0,
                loopback: flags & libc::IFF_LOOPBACK as i64 != 0,
                point_to_point: flags & libc::IFF_POINTOPOINT as i64 != 0,
            });
        }
        libc::freeifaddrs(head);
    }
    out
}

unsafe fn sockaddr_to_ip(sa: *const libc::sockaddr) -> Option<IpAddr> {
    // SAFETY: the caller guarantees `sa` points to a valid sockaddr of the advertised family.
    unsafe {
        match (*sa).sa_family as i32 {
            libc::AF_INET => {
                let sin = &*(sa as *const libc::sockaddr_in);
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))))
            }
            libc::AF_INET6 => {
                let sin6 = &*(sa as *const libc::sockaddr_in6);
                #[allow(unused_mut)]
                let mut octets = sin6.sin6_addr.s6_addr;
                // BSD/Apple kernels embed the link-local interface index in bytes 2..4 (KAME).
                #[cfg(any(target_os = "ios", target_os = "macos", target_os = "tvos"))]
                if octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80 {
                    octets[2] = 0;
                    octets[3] = 0;
                }
                Some(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            _ => None,
        }
    }
}

#[cfg(not(any(target_os = "ios", target_os = "macos", target_os = "tvos")))]
unsafe fn netmask_prefix(sa: *const libc::sockaddr) -> Option<u8> {
    // SAFETY: same contract as `sockaddr_to_ip`.
    let mask = unsafe { sockaddr_to_ip(sa)? };
    Some(match mask {
        IpAddr::V4(m) => u32::from(m).count_ones() as u8,
        IpAddr::V6(m) => u128::from(m).count_ones() as u8,
    })
}

/// BSD netmask sockaddrs may be shorter than `sockaddr_in`/`sockaddr_in6` (trailing zero bytes
/// are omitted and `sa_len` says how many are present), so only `sa_len` bytes may be read.
#[cfg(any(target_os = "ios", target_os = "macos", target_os = "tvos"))]
unsafe fn netmask_prefix(sa: *const libc::sockaddr) -> Option<u8> {
    let mut buf = [0u8; std::mem::size_of::<libc::sockaddr_in6>()];
    // SAFETY: the caller guarantees `sa` is valid for `sa_len` bytes.
    let (len, family) = unsafe { ((*sa).sa_len as usize, (*sa).sa_family as i32) };
    // SAFETY: copies at most `sa_len` bytes into a buffer of sufficient size.
    unsafe { std::ptr::copy_nonoverlapping(sa as *const u8, buf.as_mut_ptr(), len.min(buf.len())) };
    match family {
        libc::AF_INET => Some(u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]).count_ones() as u8),
        libc::AF_INET6 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&buf[8..24]);
            Some(u128::from_be_bytes(a).count_ones() as u8)
        }
        _ => None,
    }
}

/// Interfaces that never face the LAN: tunnels, cellular, CLAT, Apple peer-to-peer links.
pub(crate) fn is_non_lan_interface(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "lo",
        "tun",
        "utun",
        "ipsec",
        "ppp",
        "wg",
        "rmnet",
        "ccmni",
        "pdp_ip",
        "v4-",
        "clat",
        "dummy",
        "gif",
        "stf",
        "awdl",
        "llw",
        "anpi",
        "ip6tnl",
        "sit",
        "rev_rmnet",
        "r_rmnet",
        "epdg",
    ];
    PREFIXES.iter().any(|p| name.starts_with(p))
}

/// Resolves an OS interface index (`scope_id`) to its interface name, if it exists.
pub(crate) fn interface_name_from_index(index: u32) -> Option<String> {
    if index == 0 {
        return None;
    }
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: `buf` is at least `IF_NAMESIZE` bytes long, as required by `if_indextoname`.
    let ptr = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `if_indextoname` returns a NUL-terminated string in `buf` on success.
    let name = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned();
    Some(name)
}

/// IPv4 addresses on which LAN peers can probably reach this device, best candidates first.
pub fn lan_ipv4_addresses() -> Vec<Ipv4Addr> {
    let mut addrs: Vec<Ipv4Addr> = interface_addrs()
        .into_iter()
        .filter(|a| a.up && !a.loopback && !a.point_to_point && !is_non_lan_interface(&a.name))
        .filter_map(|a| match a.addr {
            IpAddr::V4(v4) if !v4.is_link_local() && !v4.is_unspecified() => Some(v4),
            _ => None,
        })
        .collect();
    addrs.sort_by_key(|a| (!a.is_private(), u32::from(*a)));
    addrs.dedup();
    addrs
}

/// Non-link-local IPv6 addresses on which LAN peers can reach this device, ULA before global.
pub fn lan_ipv6_addresses() -> Vec<Ipv6Addr> {
    let mut addrs: Vec<Ipv6Addr> = interface_addrs()
        .into_iter()
        .filter(|a| a.up && !a.loopback && !a.point_to_point && !is_non_lan_interface(&a.name))
        .filter_map(|a| match a.addr {
            IpAddr::V6(v6)
                if !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast() && !v6.is_unicast_link_local() =>
            {
                Some(v6)
            }
            _ => None,
        })
        .collect();
    addrs.sort_by_key(|a| ((a.segments()[0] & 0xfe00) != 0xfc00, a.octets()));
    addrs.dedup();
    addrs
}

/// IPv4 and non-link-local IPv6 addresses on which LAN peers can reach this device.
pub fn lan_ip_addresses() -> Vec<IpAddr> {
    lan_ipv4_addresses().into_iter().map(IpAddr::V4).chain(lan_ipv6_addresses().into_iter().map(IpAddr::V6)).collect()
}

/// The directly connected network that contains `ip`, if any.
pub fn subnet_containing(ip: IpAddr) -> Option<IpNet> {
    interface_addrs()
        .into_iter()
        .filter(|a| a.up && !a.loopback && !is_non_lan_interface(&a.name))
        .filter_map(|a| a.network())
        .filter(|n| n.contains(&ip))
        .max_by_key(|n| n.prefix_len())
}

/// All directly connected LAN interface subnets (excluding loopback, link-local, point-to-point,
/// and non-LAN interfaces).
pub fn lan_subnets(include_v6: bool) -> Vec<IpNet> {
    let mut nets: Vec<IpNet> = interface_addrs()
        .into_iter()
        .filter(|a| a.up && !a.loopback && !a.point_to_point && !is_non_lan_interface(&a.name))
        .filter(|a| a.prefix > 0)
        .filter(|a| match a.addr {
            IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_unspecified(),
            IpAddr::V6(v6) => {
                include_v6
                    && !v6.is_loopback()
                    && !v6.is_unspecified()
                    && !v6.is_multicast()
                    && !v6.is_unicast_link_local()
            }
        })
        .filter_map(|a| a.network())
        .collect();
    nets.sort_by_key(|n| n.to_string());
    nets.dedup();
    nets
}

/// Returns `(has_ipv4, has_ipv6)` for usable addresses currently assigned to `iface_name`.
pub fn interface_ip_families(iface_name: &str) -> (bool, bool) {
    let mut v4 = false;
    let mut v6 = false;
    for a in interface_addrs() {
        if a.up && !a.loopback && a.name == iface_name {
            match a.addr {
                IpAddr::V4(ip) if !ip.is_unspecified() && !ip.is_link_local() => v4 = true,
                IpAddr::V6(ip) if !ip.is_unspecified() && !ip.is_unicast_link_local() => v6 = true,
                _ => {}
            }
        }
    }
    (v4, v6)
}

static OWN_IPS_CACHE: Mutex<Option<(Instant, Vec<IpAddr>)>> = Mutex::new(None);
const OWN_IPS_TTL: Duration = Duration::from_secs(2);

/// Returns true if `ip` is currently assigned to one of this host's own network interfaces.
pub fn is_own_interface_ip(ip: IpAddr) -> bool {
    let now = Instant::now();
    let mut guard = OWN_IPS_CACHE.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((fetched_at, ips)) = guard.as_ref()
        && now.duration_since(*fetched_at) < OWN_IPS_TTL
    {
        return ips.contains(&ip);
    }
    let ips: Vec<IpAddr> = interface_addrs().into_iter().map(|a| a.addr).collect();
    let matched = ips.contains(&ip);
    *guard = Some((now, ips));
    matched
}

/// True for addresses that the gateway must never connect to on behalf of a client.
pub fn is_forbidden_destination(ip: IpAddr, allow_loopback: bool) -> bool {
    let canonical = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    let special = match canonical {
        IpAddr::V4(v4) => {
            (v4.is_loopback() && !allow_loopback)
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            (v6.is_loopback() && !allow_loopback)
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
        }
    };
    if special {
        return true;
    }
    !allow_loopback && is_own_interface_ip(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnets_are_valid() {
        for _ in 0..100 {
            let v4 = random_tunnel_subnet_v4();
            assert_eq!(v4.prefix_len(), 24);
            assert_eq!(v4.network().octets()[0], 10);
            assert!(v4.network().octets()[1] >= 64);
            let v6 = random_tunnel_subnet_v6();
            assert_eq!(v6.prefix_len(), 64);
            assert_eq!(v6.network().segments()[0] & 0xff00, 0xfd00);
        }
        let net: Ipv4Net = "10.70.1.0/24".parse().unwrap();
        assert_eq!(nth_host_v4(&net, 1), Ipv4Addr::new(10, 70, 1, 1));
        let net6: Ipv6Net = "fd12:3456:789a::/64".parse().unwrap();
        assert_eq!(nth_host_v6(&net6, 2), "fd12:3456:789a::2".parse::<Ipv6Addr>().unwrap());
    }

    #[test]
    fn enumerates_interfaces() {
        let all = interface_addrs();
        assert!(all.iter().any(|a| a.loopback), "expected a loopback interface: {all:?}");
        assert!(subnet_containing("127.0.0.1".parse().unwrap()).is_none());
        for a in lan_ipv4_addresses() {
            assert!(!a.is_loopback());
        }
        for a in lan_ipv6_addresses() {
            assert!(!a.is_loopback() && !a.is_unicast_link_local() && !a.is_unspecified());
        }
        assert!(is_non_lan_interface("r_rmnet_data0"));
        assert!(is_non_lan_interface("v4-wlan0"));
    }

    #[test]
    fn forbidden_destinations() {
        assert!(is_forbidden_destination("127.0.0.1".parse().unwrap(), false));
        assert!(!is_forbidden_destination("127.0.0.1".parse().unwrap(), true));
        assert!(is_forbidden_destination("::ffff:127.0.0.1".parse().unwrap(), false));
        assert!(is_forbidden_destination("169.254.1.10".parse().unwrap(), true));
        assert!(is_forbidden_destination("fe80::1".parse().unwrap(), true));
        assert!(is_forbidden_destination("224.0.0.251".parse().unwrap(), true));
        assert!(!is_forbidden_destination("1.1.1.1".parse().unwrap(), false));
        assert!(is_forbidden_destination("::1".parse().unwrap(), false));
        for own_lan in lan_ipv4_addresses() {
            assert!(
                is_forbidden_destination(IpAddr::V4(own_lan), false),
                "gateway's own LAN IP {own_lan} must be forbidden when allow_loopback is false"
            );
        }
    }
}

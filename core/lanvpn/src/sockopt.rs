//! Socket helpers, in particular pinning sockets to a specific network.
//!
//! * Android: a phone on a Wi-Fi network without internet keeps cellular as its default network,
//!   so LAN-facing sockets must be bound to the Wi-Fi `Network` (`android_setsocknetwork`) or the
//!   replies would be routed out of the cellular interface.
//! * iOS/macOS: `IP_BOUND_IF` pins a socket to an interface such as `pdp_ip0` (cellular).
//! * Linux: `SO_BINDTODEVICE` (needs CAP_NET_RAW; only used for testing).

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};

/// How to pin a socket to a network.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Enum)]
pub enum SocketBinding {
    /// Let the OS route the socket (its default network).
    #[default]
    Default,
    /// An Android `Network.getNetworkHandle()` value.
    AndroidNetwork { handle: u64 },
    /// An interface name, e.g. `en0` or `pdp_ip0` on iOS.
    Interface { name: String },
}

#[cfg(target_os = "android")]
mod android {
    use std::ffi::c_int;

    #[link(name = "android")]
    unsafe extern "C" {
        /// `<android/multinetwork.h>`, available since API 23.
        pub fn android_setsocknetwork(network: u64, fd: c_int) -> c_int;
    }
}

/// Applies `binding` to a socket that has not been connected yet.
pub fn apply_binding(fd: RawFd, binding: &SocketBinding, ipv6: bool) -> io::Result<()> {
    let _ = (fd, ipv6);
    match binding {
        SocketBinding::Default => Ok(()),
        SocketBinding::AndroidNetwork { handle } => {
            #[cfg(target_os = "android")]
            {
                // SAFETY: plain FFI call with a valid fd.
                let rc = unsafe { android::android_setsocknetwork(*handle, fd) };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            }
            #[cfg(not(target_os = "android"))]
            {
                let _ = handle;
                Err(io::Error::new(io::ErrorKind::Unsupported, "Android network binding on a non-Android OS"))
            }
        }
        SocketBinding::Interface { name } => bind_to_interface(fd, name, ipv6),
    }
}

#[cfg(any(target_os = "ios", target_os = "macos", target_os = "tvos"))]
fn bind_to_interface(fd: RawFd, name: &str, ipv6: bool) -> io::Result<()> {
    let cname = std::ffi::CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: valid C string.
    let index: libc::c_uint = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if index == 0 {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("no interface named {name}")));
    }
    let (level, option) =
        if ipv6 { (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF) } else { (libc::IPPROTO_IP, libc::IP_BOUND_IF) };
    // SAFETY: option value is a c_uint as documented for IP_BOUND_IF.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            &index as *const libc::c_uint as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_to_interface(fd: RawFd, name: &str, _ipv6: bool) -> io::Result<()> {
    // SAFETY: the fd stays owned by the caller; SockRef only borrows it.
    let sock = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
    SockRef::from(&sock).bind_device(Some(name.as_bytes()))
}

#[cfg(not(any(
    target_os = "ios",
    target_os = "macos",
    target_os = "tvos",
    target_os = "linux",
    target_os = "android"
)))]
fn bind_to_interface(_fd: RawFd, _name: &str, _ipv6: bool) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

/// Creates a non-blocking UDP socket bound to `addr`, pinned with `binding`.
///
/// Must be called from within a tokio runtime.
pub fn bind_udp(
    addr: SocketAddr,
    binding: &SocketBinding,
    buffer_size: Option<usize>,
) -> io::Result<tokio::net::UdpSocket> {
    let domain = if addr.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    if addr.port() != 0 {
        let _ = socket.set_reuse_address(true);
    }
    apply_binding(socket.as_raw_fd(), binding, addr.is_ipv6())?;
    if let Some(size) = buffer_size {
        // Best effort: the kernel may clamp these.
        let _ = socket.set_recv_buffer_size(size);
        let _ = socket.set_send_buffer_size(size);
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    tokio::net::UdpSocket::from_std(socket.into())
}

/// RFC 6052 well-known `/96` NAT64 prefix (`64:ff9b::/96`).
pub const WELL_KNOWN_NAT64_PREFIX: [u8; 12] = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];

/// Synthesizes an IPv6 address from a `/96` NAT64 prefix and an IPv4 address.
pub fn synthesize_nat64(prefix: [u8; 12], v4: Ipv4Addr) -> Ipv6Addr {
    let mut octets = [0u8; 16];
    octets[..12].copy_from_slice(&prefix);
    octets[12..16].copy_from_slice(&v4.octets());
    Ipv6Addr::from(octets)
}

/// Extracts the embedded IPv4 address if `v6` begins with `prefix`.
pub fn extract_nat64_v4(prefix: [u8; 12], v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let octets = v6.octets();
    if octets[..12] == prefix { Some(Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15])) } else { None }
}

/// A cached NAT64 decision: `prefix == None` means "no NAT64 needed / none found".
struct CachedNat64 {
    at: Instant,
    ttl: Duration,
    prefix: Option<[u8; 12]>,
}

static NAT64_CACHE: LazyLock<Mutex<HashMap<String, CachedNat64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
/// Interfaces with a discovery in progress (discovery is single-flight per interface).
static NAT64_INFLIGHT: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

const NAT64_DISCOVERED_TTL: Duration = Duration::from_secs(60);
const NAT64_FALLBACK_TTL: Duration = Duration::from_secs(15);
/// How long "this interface is not IPv6-only" / "no NAT64 here" is remembered.
const NAT64_NEGATIVE_TTL: Duration = Duration::from_secs(15);

fn extract_rfc7050_prefix(addrs: &[IpAddr]) -> Option<[u8; 12]> {
    for addr in addrs {
        if let IpAddr::V6(v6) = addr {
            let octets = v6.octets();
            // RFC 7050 `ipv4only.arpa.` embeds 192.0.0.170 or 192.0.0.171 in the trailing 32 bits.
            if octets[12..15] == [192, 0, 0] && (octets[15] == 170 || octets[15] == 171) {
                let mut prefix = [0u8; 12];
                prefix.copy_from_slice(&octets[..12]);
                return Some(prefix);
            }
        }
    }
    None
}

fn interface_is_ipv6_only(name: &str) -> bool {
    let (has_v4, has_v6) = crate::addr::interface_ip_families(name);
    !has_v4 && has_v6
}

/// Discovers (or returns from cache) the `/96` NAT64 prefix when `binding` pins an IPv6-only
/// interface (such as iOS cellular `pdp_ip*` on T-Mobile, AT&T, Verizon, or Google Fi).
pub async fn async_nat64_prefix(binding: &SocketBinding) -> Option<[u8; 12]> {
    let SocketBinding::Interface { name } = binding else {
        return None;
    };
    if let Some(cached) = cached_nat64_prefix(name) {
        return cached;
    }
    discover_nat64_prefix(name).await
}

/// Looks the prefix up (RFC 7050) without consulting the cache, and caches the result.
async fn discover_nat64_prefix(name: &str) -> Option<[u8; 12]> {
    if !interface_is_ipv6_only(name) {
        store_nat64_prefix(name, None, NAT64_NEGATIVE_TTL);
        return None;
    }
    let iface = name.to_string();
    let discovered = tokio::task::spawn_blocking(move || {
        crate::dnssd::lookup_on_interface("ipv4only.arpa.", &iface, true, Duration::from_secs(2))
            .ok()
            .and_then(|addrs| extract_rfc7050_prefix(&addrs))
    })
    .await
    .ok()
    .flatten();

    let (prefix, ttl) = match discovered {
        Some(p) => (p, NAT64_DISCOVERED_TTL),
        None => (WELL_KNOWN_NAT64_PREFIX, NAT64_FALLBACK_TTL),
    };
    store_nat64_prefix(name, Some(prefix), ttl);
    Some(prefix)
}

/// Non-blocking counterpart to [`async_nat64_prefix`] for synchronous UDP/ICMP packet paths.
/// Costs a hash lookup per packet; interface enumeration only happens when the cache expires.
pub fn sync_nat64_prefix(binding: &SocketBinding) -> Option<[u8; 12]> {
    let SocketBinding::Interface { name } = binding else {
        return None;
    };
    if let Some(cached) = cached_nat64_prefix(name) {
        return cached;
    }
    if !interface_is_ipv6_only(name) {
        store_nat64_prefix(name, None, NAT64_NEGATIVE_TTL);
        return None;
    }
    // Use the well-known prefix until discovery finishes.
    store_nat64_prefix(name, Some(WELL_KNOWN_NAT64_PREFIX), NAT64_FALLBACK_TTL);
    warm_nat64_prefix(binding);
    Some(WELL_KNOWN_NAT64_PREFIX)
}

/// Starts a background NAT64 discovery for an interface binding (at most one at a time).
pub fn warm_nat64_prefix(binding: &SocketBinding) {
    let SocketBinding::Interface { name } = binding else {
        return;
    };
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    if !NAT64_INFLIGHT.lock().unwrap_or_else(|p| p.into_inner()).insert(name.clone()) {
        return;
    }
    let key = name.clone();
    tokio::spawn(async move {
        let _ = discover_nat64_prefix(&key).await;
        NAT64_INFLIGHT.lock().unwrap_or_else(|p| p.into_inner()).remove(&key);
    });
}

fn cached_nat64_prefix(key: &str) -> Option<Option<[u8; 12]>> {
    let guard = NAT64_CACHE.lock().unwrap_or_else(|p| p.into_inner());
    let entry = guard.get(key)?;
    (entry.at.elapsed() < entry.ttl).then_some(entry.prefix)
}

fn store_nat64_prefix(key: &str, prefix: Option<[u8; 12]>, ttl: Duration) {
    let mut guard = NAT64_CACHE.lock().unwrap_or_else(|p| p.into_inner());
    guard.insert(key.to_owned(), CachedNat64 { at: Instant::now(), ttl, prefix });
}

const DEFAULT_NAT64_KEY: &str = "@default";

async fn default_nat64_prefix() -> Option<[u8; 12]> {
    if let Some(cached) = cached_nat64_prefix(DEFAULT_NAT64_KEY) {
        return cached;
    }
    let discovered = tokio::task::spawn_blocking(|| {
        crate::dns::system_lookup("ipv4only.arpa.").ok().and_then(|addrs| extract_rfc7050_prefix(&addrs))
    })
    .await
    .ok()
    .flatten();
    let ttl = if discovered.is_some() { NAT64_DISCOVERED_TTL } else { NAT64_NEGATIVE_TTL * 4 };
    store_nat64_prefix(DEFAULT_NAT64_KEY, discovered, ttl);
    discovered
}

/// Returns the cached NAT64 prefix for `SocketBinding::Default`, if already discovered.
pub fn sync_default_nat64_prefix() -> Option<[u8; 12]> {
    cached_nat64_prefix(DEFAULT_NAT64_KEY).flatten()
}

/// Starts a background NAT64 discovery for `SocketBinding::Default` (at most one at a time).
pub fn warm_default_nat64_prefix() {
    if cached_nat64_prefix(DEFAULT_NAT64_KEY).is_some() {
        return;
    }
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    if !NAT64_INFLIGHT.lock().unwrap_or_else(|p| p.into_inner()).insert(DEFAULT_NAT64_KEY.to_owned()) {
        return;
    }
    tokio::spawn(async {
        let _ = default_nat64_prefix().await;
        NAT64_INFLIGHT.lock().unwrap_or_else(|p| p.into_inner()).remove(DEFAULT_NAT64_KEY);
    });
}

/// Connects a TCP stream to `addr`, pinned with `binding`.
pub async fn tcp_connect(
    addr: SocketAddr,
    binding: &SocketBinding,
    timeout: Duration,
) -> io::Result<tokio::net::TcpStream> {
    let target = match addr {
        SocketAddr::V4(v4) => match async_nat64_prefix(binding).await {
            Some(prefix) => SocketAddr::new(IpAddr::V6(synthesize_nat64(prefix, *v4.ip())), v4.port()),
            None => addr,
        },
        SocketAddr::V6(_) => addr,
    };

    match tcp_connect_once(target, binding, timeout).await {
        Ok(stream) => Ok(stream),
        Err(err)
            if matches!(binding, SocketBinding::Default)
                && target.is_ipv4()
                && !addr.ip().is_loopback()
                && matches!(err.raw_os_error(), Some(libc::ENETUNREACH | libc::EADDRNOTAVAIL | libc::EHOSTUNREACH)) =>
        {
            if let SocketAddr::V4(v4) = addr
                && let Some(prefix) = default_nat64_prefix().await
            {
                let v6_target = SocketAddr::new(IpAddr::V6(synthesize_nat64(prefix, *v4.ip())), v4.port());
                return tcp_connect_once(v6_target, binding, timeout).await;
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

async fn tcp_connect_once(
    addr: SocketAddr,
    binding: &SocketBinding,
    timeout: Duration,
) -> io::Result<tokio::net::TcpStream> {
    let socket = if addr.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
    apply_binding(socket.as_raw_fd(), binding, addr.is_ipv6())?;
    let stream = tokio::time::timeout(timeout, socket.connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("connect to {addr} timed out")))??;
    stream.set_nodelay(true)?;
    let _ = SockRef::from(&stream).set_tcp_keepalive(&TcpKeepalive::new().with_time(Duration::from_secs(60)));
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn udp_and_tcp_helpers_work_with_default_binding() {
        let udp = bind_udp("127.0.0.1:0".parse().unwrap(), &SocketBinding::Default, Some(1 << 20)).unwrap();
        let addr = udp.local_addr().unwrap();
        let other = bind_udp("127.0.0.1:0".parse().unwrap(), &SocketBinding::Default, None).unwrap();
        other.send_to(b"hi", addr).await.unwrap();
        let mut buf = [0u8; 8];
        let (n, _) = udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hi");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let (client, server) =
            tokio::join!(tcp_connect(target, &SocketBinding::Default, Duration::from_secs(2)), listener.accept());
        client.unwrap();
        server.unwrap();
    }

    #[test]
    fn android_binding_is_rejected_elsewhere() {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let r = apply_binding(s.as_raw_fd(), &SocketBinding::AndroidNetwork { handle: 1 }, false);
        assert!(r.is_err());
    }

    #[test]
    fn nat64_synthesis_and_extraction_round_trip() {
        let v4 = Ipv4Addr::new(142, 250, 80, 46);
        let v6 = synthesize_nat64(WELL_KNOWN_NAT64_PREFIX, v4);
        assert_eq!(v6, "64:ff9b::8efa:502e".parse::<Ipv6Addr>().unwrap());
        assert_eq!(extract_nat64_v4(WELL_KNOWN_NAT64_PREFIX, v6), Some(v4));
        assert_eq!(extract_nat64_v4(WELL_KNOWN_NAT64_PREFIX, "2606:4700:4700::1111".parse().unwrap()), None);

        let rfc7050 = [
            IpAddr::V6("2001:db8:64:ff9b::c000:00aa".parse().unwrap()),
            IpAddr::V6("2001:db8:64:ff9b::c000:00ab".parse().unwrap()),
        ];
        let custom_prefix = extract_rfc7050_prefix(&rfc7050).unwrap();
        let custom_v6 = synthesize_nat64(custom_prefix, Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(custom_v6, "2001:db8:64:ff9b::101:101".parse::<Ipv6Addr>().unwrap());
        assert_eq!(extract_nat64_v4(custom_prefix, custom_v6), Some(Ipv4Addr::new(1, 1, 1, 1)));
    }
}

//! The gateway's DNS responder (listening on the gateway's tunnel address, port 53).
//!
//! A/AAAA questions are answered with the gateway OS resolver (`getaddrinfo`), so clients see
//! exactly what the gateway sees: carrier DNS, private DNS, split DNS of a VPN running on the
//! gateway, DNS64, and no AAAA records when the gateway has no IPv6. Other record types (HTTPS,
//! TXT, SRV, ...) are relayed verbatim to the gateway's own DNS servers (passed in by the
//! platform, or read from the OS configuration); on Apple platforms they are resolved with the
//! system resolver directly.

use std::ffi::CString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::sockopt::{self, SocketBinding};

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_NOTIMP: u8 = 4;
const ANSWER_TTL: u32 = 30;
const MAX_ANSWERS: usize = 16;

/// The question of a DNS query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub id: u16,
    pub flags: u16,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Offset just past the question section.
    pub end: usize,
}

/// Parses a standard query with exactly one question.
pub fn parse_query(msg: &[u8]) -> Option<Question> {
    if msg.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    let is_query = flags & 0x8000 == 0;
    let opcode = (flags >> 11) & 0x0f;
    if !is_query || opcode != 0 || qdcount != 1 {
        return None;
    }
    let mut pos = 12;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = *msg.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 || labels.len() > 127 {
            return None; // compression pointers are not expected in a question
        }
        let label = msg.get(pos..pos + len)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        pos += len;
    }
    let qtype = u16::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]);
    let qclass = u16::from_be_bytes([*msg.get(pos + 2)?, *msg.get(pos + 3)?]);
    Some(Question { id, flags, name: labels.join("."), qtype, qclass, end: pos + 4 })
}

/// Builds a response to `query` (the raw query bytes) with the given rcode and A/AAAA answers.
pub fn build_response(query: &[u8], q: &Question, rcode: u8, answers: &[IpAddr]) -> Vec<u8> {
    let answers: Vec<&IpAddr> = answers.iter().take(MAX_ANSWERS).collect();
    let mut out = Vec::with_capacity(q.end + answers.len() * 28);
    out.extend_from_slice(&q.id.to_be_bytes());
    // QR=1, opcode=0, AA=0, TC=0, RD copied, RA=1, rcode.
    let flags: u16 = 0x8000 | (q.flags & 0x0100) | 0x0080 | rcode as u16;
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(&query[12..q.end]);
    for addr in answers {
        out.extend_from_slice(&[0xc0, 0x0c]); // pointer to the question name
        match addr {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&TYPE_A.to_be_bytes());
                out.extend_from_slice(&CLASS_IN.to_be_bytes());
                out.extend_from_slice(&ANSWER_TTL.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&TYPE_AAAA.to_be_bytes());
                out.extend_from_slice(&CLASS_IN.to_be_bytes());
                out.extend_from_slice(&ANSWER_TTL.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    out
}

/// Builds an error response for a query that could not even be parsed fully.
fn error_response_raw(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut out = query[..12].to_vec();
    let flags = u16::from_be_bytes([query[2], query[3]]);
    let new_flags = 0x8000 | (flags & 0x7900) | 0x0080 | rcode as u16;
    out[2..4].copy_from_slice(&new_flags.to_be_bytes());
    out[4..12].fill(0);
    Some(out)
}

#[derive(Debug, PartialEq, Eq)]
pub enum LookupError {
    NxDomain,
    Failed,
    /// The lookup method does not exist on this platform.
    Unsupported,
}

/// Resolves `name` with the OS resolver (blocking).
pub fn system_lookup(name: &str) -> Result<Vec<IpAddr>, LookupError> {
    let cname = CString::new(name).map_err(|_| LookupError::NxDomain)?;
    // SAFETY: standard getaddrinfo usage; the result list is freed below.
    unsafe {
        let mut hints: libc::addrinfo = std::mem::zeroed();
        hints.ai_family = libc::AF_UNSPEC;
        hints.ai_socktype = libc::SOCK_STREAM;
        let mut res: *mut libc::addrinfo = std::ptr::null_mut();
        let rc = libc::getaddrinfo(cname.as_ptr(), std::ptr::null(), &hints, &mut res);
        if rc != 0 {
            return Err(if rc == libc::EAI_NONAME { LookupError::NxDomain } else { LookupError::Failed });
        }
        let mut out = Vec::new();
        let mut cur = res;
        while !cur.is_null() {
            let ai = &*cur;
            cur = ai.ai_next;
            if ai.ai_addr.is_null() {
                continue;
            }
            match ai.ai_family {
                libc::AF_INET => {
                    let sin = &*(ai.ai_addr as *const libc::sockaddr_in);
                    out.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))));
                }
                libc::AF_INET6 => {
                    let sin6 = &*(ai.ai_addr as *const libc::sockaddr_in6);
                    out.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
                }
                _ => {}
            }
        }
        libc::freeaddrinfo(res);
        out.dedup();
        Ok(out)
    }
}

/// Answers DNS queries on behalf of clients.
pub struct DnsResponder {
    upstreams: std::sync::RwLock<Vec<SocketAddr>>,
}

impl DnsResponder {
    pub fn new(upstreams: Vec<SocketAddr>) -> Self {
        Self { upstreams: std::sync::RwLock::new(upstreams) }
    }

    /// Snapshot of the servers used for relayed queries.
    pub fn upstreams(&self) -> Vec<SocketAddr> {
        self.upstreams.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Replaces the relay servers (e.g. after the uplink network changed).
    pub fn set_upstreams(&self, upstreams: Vec<SocketAddr>) {
        *self.upstreams.write().unwrap_or_else(|p| p.into_inner()) = upstreams;
    }

    /// Produces the response to a raw DNS query received over UDP, or `None` if it should be dropped.
    pub async fn respond(&self, query: &[u8], binding: &SocketBinding) -> Option<Vec<u8>> {
        self.respond_with_transport(query, binding, false).await
    }

    /// Produces the response to a raw DNS query received over TCP (no UDP truncation).
    pub async fn respond_tcp(&self, query: &[u8], binding: &SocketBinding) -> Option<Vec<u8>> {
        self.respond_with_transport(query, binding, true).await
    }

    /// Serves RFC 1035 / RFC 7766 DNS-over-TCP framing (`u16 len || message`) on `stream`.
    pub async fn serve_tcp<S>(self: Arc<Self>, mut stream: S, binding: SocketBinding)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        const IDLE: Duration = Duration::from_secs(15);
        loop {
            let mut len_buf = [0u8; 2];
            if !matches!(tokio::time::timeout(IDLE, stream.read_exact(&mut len_buf)).await, Ok(Ok(_))) {
                break;
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            if len == 0 {
                break;
            }
            let mut query = vec![0u8; len];
            if !matches!(tokio::time::timeout(IDLE, stream.read_exact(&mut query)).await, Ok(Ok(_))) {
                break;
            }
            let Some(resp) = self.respond_tcp(&query, &binding).await else {
                break;
            };
            let Ok(resp_len) = u16::try_from(resp.len()) else {
                break;
            };
            let mut frame = Vec::with_capacity(2 + resp.len());
            frame.extend_from_slice(&resp_len.to_be_bytes());
            frame.extend_from_slice(&resp);
            if stream.write_all(&frame).await.is_err() || stream.flush().await.is_err() {
                break;
            }
        }
        let _ = stream.shutdown().await;
    }

    async fn respond_with_transport(&self, query: &[u8], binding: &SocketBinding, tcp: bool) -> Option<Vec<u8>> {
        let Some(q) = parse_query(query) else {
            return error_response_raw(query, RCODE_NOTIMP);
        };
        if q.qclass == CLASS_IN && (q.qtype == TYPE_A || q.qtype == TYPE_AAAA) && !q.name.is_empty() {
            return Some(self.respond_addr(query, &q, binding, tcp).await);
        }
        match self.relay_for_transport(query, binding, tcp).await {
            Some(resp) => Some(resp),
            None => Some(build_response(query, &q, RCODE_SERVFAIL, &[])),
        }
    }

    async fn respond_addr(&self, query: &[u8], q: &Question, binding: &SocketBinding, tcp: bool) -> Vec<u8> {
        let want_v6 = q.qtype == TYPE_AAAA;
        match binding {
            SocketBinding::Default => {
                let name = q.name.clone();
                let lookup = tokio::task::spawn_blocking(move || system_lookup(&name));
                match tokio::time::timeout(Duration::from_secs(8), lookup).await {
                    Ok(Ok(Ok(addrs))) => {
                        let wanted: Vec<IpAddr> =
                            addrs.into_iter().filter(|a| if want_v6 { a.is_ipv6() } else { a.is_ipv4() }).collect();
                        if wanted.is_empty()
                            && !want_v6
                            && !self.upstreams().is_empty()
                            && crate::addr::lan_ipv4_addresses().is_empty()
                            && let Some(resp) = self.relay_for_transport(query, binding, tcp).await
                        {
                            return resp;
                        }
                        build_response(query, q, 0, &wanted)
                    }
                    Ok(Ok(Err(LookupError::NxDomain))) => build_response(query, q, RCODE_NXDOMAIN, &[]),
                    _ => self
                        .relay_for_transport(query, binding, tcp)
                        .await
                        .unwrap_or_else(|| build_response(query, q, RCODE_SERVFAIL, &[])),
                }
            }
            #[cfg(any(target_os = "ios", target_os = "macos", target_os = "tvos"))]
            SocketBinding::Interface { name: iface } => {
                let name = q.name.clone();
                let iface_owned = iface.clone();
                let lookup = tokio::task::spawn_blocking(move || {
                    crate::dnssd::lookup_on_interface(&name, &iface_owned, want_v6, Duration::from_secs(4))
                });
                match lookup.await {
                    Ok(Ok(addrs)) => {
                        let wanted: Vec<IpAddr> =
                            addrs.into_iter().filter(|a| if want_v6 { a.is_ipv6() } else { a.is_ipv4() }).collect();
                        // On IPv6-only cellular, if mDNSResponder suppressed A records, ask an
                        // upstream resolver directly over IPv6/NAT64 so IPv4 clients still get A.
                        if wanted.is_empty()
                            && !want_v6
                            && !crate::addr::interface_ip_families(iface).0
                            && let Some(resp) = self.relay_for_transport(query, binding, tcp).await
                        {
                            return resp;
                        }
                        build_response(query, q, 0, &wanted)
                    }
                    Ok(Err(LookupError::NxDomain)) => build_response(query, q, RCODE_NXDOMAIN, &[]),
                    _ => self
                        .relay_for_transport(query, binding, tcp)
                        .await
                        .unwrap_or_else(|| build_response(query, q, RCODE_SERVFAIL, &[])),
                }
            }
            _ => {
                // Non-default binding on Android/Linux (`AndroidNetwork` / `SO_BINDTODEVICE`):
                // query upstream resolvers over a pinned socket first so DNS never leaks onto a
                // no-internet Wi-Fi LAN.
                if let Some(resp) = self.relay_for_transport(query, binding, tcp).await {
                    return resp;
                }
                let name = q.name.clone();
                let lookup = tokio::task::spawn_blocking(move || system_lookup(&name));
                match tokio::time::timeout(Duration::from_secs(6), lookup).await {
                    Ok(Ok(Ok(addrs))) => {
                        let wanted: Vec<IpAddr> =
                            addrs.into_iter().filter(|a| if want_v6 { a.is_ipv6() } else { a.is_ipv4() }).collect();
                        build_response(query, q, 0, &wanted)
                    }
                    Ok(Ok(Err(LookupError::NxDomain))) => build_response(query, q, RCODE_NXDOMAIN, &[]),
                    _ => build_response(query, q, RCODE_SERVFAIL, &[]),
                }
            }
        }
    }

    async fn relay_targets(&self, upstreams: &[SocketAddr], binding: &SocketBinding) -> Vec<SocketAddr> {
        let nat64 = sockopt::async_nat64_prefix(binding).await;
        let families = match binding {
            SocketBinding::Interface { name } => Some(crate::addr::interface_ip_families(name)),
            _ => None,
        };

        let mut targets: Vec<SocketAddr> = Vec::with_capacity(upstreams.len());
        if families == Some((false, true)) {
            for u in upstreams {
                if u.is_ipv6() {
                    targets.push(*u);
                }
            }
            if let Some(prefix) = nat64 {
                for u in upstreams {
                    if let SocketAddr::V4(v4) = u {
                        targets
                            .push(SocketAddr::new(IpAddr::V6(sockopt::synthesize_nat64(prefix, *v4.ip())), v4.port()));
                    }
                }
            }
        } else {
            for u in upstreams {
                match u {
                    SocketAddr::V4(v4) => {
                        if let Some(prefix) = nat64 {
                            targets.push(SocketAddr::new(
                                IpAddr::V6(sockopt::synthesize_nat64(prefix, *v4.ip())),
                                v4.port(),
                            ));
                        } else {
                            targets.push(*u);
                        }
                    }
                    SocketAddr::V6(_) => {
                        if families != Some((true, false)) {
                            targets.push(*u);
                        }
                    }
                }
            }
        }
        targets
    }

    /// Relays a raw query to the upstream servers over a `binding`-pinned socket. Without
    /// configured upstreams, Apple platforms ask the system resolver (scoped to the uplink
    /// interface) for the record instead.
    async fn relay_for_transport(&self, query: &[u8], binding: &SocketBinding, tcp: bool) -> Option<Vec<u8>> {
        let upstreams = self.upstreams();
        if upstreams.is_empty() {
            return self.system_record_response(query, binding, tcp).await;
        }
        let targets = self.relay_targets(&upstreams, binding).await;
        if tcp {
            Self::relay_tcp(query, binding, &targets).await
        } else {
            Self::relay_udp(query, binding, &targets).await
        }
    }

    async fn relay_udp(query: &[u8], binding: &SocketBinding, targets: &[SocketAddr]) -> Option<Vec<u8>> {
        for &upstream in targets {
            let bind: SocketAddr =
                if upstream.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
            let Ok(sock) = sockopt::bind_udp(bind, binding, None) else {
                continue;
            };
            if sock.send_to(query, upstream).await.is_err() {
                continue;
            }
            // Large enough for any UDP response, so EDNS answers are never cut short.
            let mut buf = vec![0u8; 65535];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                match tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await {
                    Ok(Ok((n, from))) if from == upstream && n >= 2 && buf[..2] == query[..2] => {
                        buf.truncate(n);
                        return Some(buf);
                    }
                    Ok(Ok(_)) => continue,
                    _ => break,
                }
            }
        }
        None
    }

    async fn relay_tcp(query: &[u8], binding: &SocketBinding, targets: &[SocketAddr]) -> Option<Vec<u8>> {
        let qlen = u16::try_from(query.len()).ok()?;
        let mut frame = Vec::with_capacity(2 + query.len());
        frame.extend_from_slice(&qlen.to_be_bytes());
        frame.extend_from_slice(query);
        for &upstream in targets {
            let Ok(mut stream) = sockopt::tcp_connect(upstream, binding, Duration::from_secs(2)).await else {
                continue;
            };
            let exchange = tokio::time::timeout(Duration::from_secs(2), async {
                stream.write_all(&frame).await?;
                stream.flush().await?;
                let mut len_buf = [0u8; 2];
                stream.read_exact(&mut len_buf).await?;
                let n = u16::from_be_bytes(len_buf) as usize;
                let mut resp = vec![0u8; n];
                stream.read_exact(&mut resp).await?;
                Ok::<_, std::io::Error>(resp)
            })
            .await;
            if let Ok(Ok(resp)) = exchange
                && resp.len() >= 2
                && resp[..2] == query[..2]
            {
                return Some(resp);
            }
        }
        None
    }

    /// Answers any record type through the OS resolver (Apple `DNSServiceQueryRecord`).
    async fn system_record_response(&self, query: &[u8], binding: &SocketBinding, tcp: bool) -> Option<Vec<u8>> {
        let q = parse_query(query)?;
        let iface = match binding {
            SocketBinding::Interface { name } => Some(name.clone()),
            _ => None,
        };
        let (name, qtype, qclass) = (q.name.clone(), q.qtype, q.qclass);
        let lookup = tokio::task::spawn_blocking(move || {
            crate::dnssd::query_record(&name, qtype, qclass, iface.as_deref(), Duration::from_secs(4))
        });
        match lookup.await.ok()? {
            Ok(records) => {
                let (limit, set_tc) =
                    if tcp { (u16::MAX as usize, false) } else { (client_udp_limit(query, &q), true) };
                Some(build_record_response_with_limit(query, &q, &records, limit, set_tc))
            }
            Err(LookupError::NxDomain) => Some(build_response(query, &q, RCODE_NXDOMAIN, &[])),
            Err(LookupError::Unsupported) => None,
            Err(LookupError::Failed) => Some(build_response(query, &q, RCODE_SERVFAIL, &[])),
        }
    }
}

/// One resource record returned by the OS resolver, with uncompressed RDATA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRecord {
    pub rrtype: u16,
    pub rrclass: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

/// The UDP payload size the client accepts (EDNS0 OPT record right after the question).
fn client_udp_limit(query: &[u8], q: &Question) -> usize {
    let counts_ok = query.len() >= 12 && query[6..10] == [0, 0, 0, 0] && query[10..12] != [0, 0];
    let opt = query.get(q.end..q.end + 5);
    match opt {
        Some([0, 0, 41, hi, lo]) if counts_ok => (u16::from_be_bytes([*hi, *lo]) as usize).clamp(512, 4096),
        _ => 512,
    }
}

/// Builds a response carrying raw records; sets TC when it would not fit the client's limit.
pub fn build_record_response(query: &[u8], q: &Question, records: &[RawRecord]) -> Vec<u8> {
    build_record_response_with_limit(query, q, records, client_udp_limit(query, q), true)
}

fn build_record_response_with_limit(
    query: &[u8],
    q: &Question,
    records: &[RawRecord],
    limit: usize,
    set_tc_on_overflow: bool,
) -> Vec<u8> {
    let mut out = build_response(query, q, 0, &[]);
    let mut count: u16 = 0;
    for r in records.iter().take(MAX_ANSWERS * 2) {
        let mut rr = Vec::with_capacity(12 + r.rdata.len());
        rr.extend_from_slice(&[0xc0, 0x0c]); // pointer to the question name
        rr.extend_from_slice(&r.rrtype.to_be_bytes());
        rr.extend_from_slice(&r.rrclass.to_be_bytes());
        rr.extend_from_slice(&r.ttl.min(3600).to_be_bytes());
        rr.extend_from_slice(&(r.rdata.len() as u16).to_be_bytes());
        rr.extend_from_slice(&r.rdata);
        if out.len() + rr.len() > limit {
            if set_tc_on_overflow {
                out[2] |= 0x02; // TC: the client retries over TCP
            }
            break;
        }
        out.extend_from_slice(&rr);
        count += 1;
    }
    out[6..8].copy_from_slice(&count.to_be_bytes());
    out
}

/// Nameservers of the OS resolver configuration, where the platform has one (`/etc/resolv.conf`
/// on Linux and macOS). Android and iOS have no such file: Android passes the uplink network's
/// servers explicitly, and Apple platforms query the system resolver directly.
pub fn system_servers() -> Vec<SocketAddr> {
    let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    parse_resolv_conf(&text)
}

fn parse_resolv_conf(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next()? == "nameserver").then(|| words.next()).flatten()
        })
        .filter_map(|s| s.parse::<IpAddr>().ok())
        // Link-local servers need a zone index, which a plain socket address cannot carry.
        .filter(|ip| !ip.is_unspecified() && !matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local()))
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

/// Parses DNS server strings ("1.1.1.1", "2606:4700::1111", "9.9.9.9:53").
pub fn parse_servers(list: &[String]) -> Vec<SocketAddr> {
    list.iter()
        .filter_map(|s| {
            let s = s.trim();
            s.parse::<SocketAddr>().ok().or_else(|| s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)))
        })
        .filter(|a| !a.ip().is_unspecified() && !a.ip().is_loopback())
        .collect()
}

/// Last resort when neither the platform nor the OS configuration provides DNS servers.
pub fn fallback_servers() -> Vec<SocketAddr> {
    parse_servers(&["1.1.1.1".into(), "2606:4700:4700::1111".into(), "8.8.8.8".into(), "2001:4860:4860::8888".into()])
}

/// Relay servers for a gateway: the platform's list (the uplink network's DNS servers), else the
/// OS resolver configuration. On Apple platforms an empty list makes the responder ask the
/// system resolver directly. Public resolvers are only used when nothing else is known.
pub fn choose_upstreams(explicit: &[String]) -> Vec<SocketAddr> {
    let servers = parse_servers(explicit);
    if !servers.is_empty() {
        return servers;
    }
    if cfg!(any(target_os = "ios", target_os = "tvos")) {
        return Vec::new();
    }
    let system = system_servers();
    if !system.is_empty() || cfg!(target_os = "macos") {
        return system;
    }
    log::warn!("no DNS servers known for the uplink; relaying non-address queries to public resolvers");
    fallback_servers()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&CLASS_IN.to_be_bytes());
        q
    }

    #[test]
    fn parses_and_builds() {
        let raw = query("example.com", TYPE_A);
        let q = parse_query(&raw).unwrap();
        assert_eq!(q.name, "example.com");
        assert_eq!(q.qtype, TYPE_A);
        assert_eq!(q.end, raw.len());
        let resp = build_response(&raw, &q, 0, &["93.184.216.34".parse().unwrap()]);
        assert_eq!(&resp[..2], &[0x12, 0x34]);
        assert_eq!(resp[2] & 0x80, 0x80, "QR bit");
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1, "ANCOUNT");
        assert_eq!(&resp[resp.len() - 4..], &[93, 184, 216, 34]);
    }

    #[test]
    fn rejects_non_queries() {
        let mut raw = query("example.com", TYPE_A);
        raw[2] |= 0x80;
        assert!(parse_query(&raw).is_none());
        assert!(parse_query(&[1, 2, 3]).is_none());
    }

    #[tokio::test]
    async fn answers_localhost_via_system_resolver() {
        let responder = DnsResponder::new(Vec::new());
        let raw = query("localhost", TYPE_A);
        let resp = responder.respond(&raw, &SocketBinding::Default).await.unwrap();
        let rcode = resp[3] & 0x0f;
        assert_eq!(rcode, 0);
        assert!(u16::from_be_bytes([resp[6], resp[7]]) >= 1);
        assert!(resp.windows(4).any(|w| w == [127, 0, 0, 1]));
    }

    #[tokio::test]
    async fn servfail_without_upstreams() {
        let responder = DnsResponder::new(Vec::new());
        let raw = query("example.com", 16 /* TXT */);
        let resp = responder.respond(&raw, &SocketBinding::Default).await.unwrap();
        assert_eq!(resp[3] & 0x0f, RCODE_SERVFAIL);
    }

    #[test]
    fn parses_server_lists() {
        let s =
            parse_servers(&["1.1.1.1".into(), "9.9.9.9:5353".into(), "bogus".into(), "127.0.0.1".into(), "::".into()]);
        assert_eq!(s, vec!["1.1.1.1:53".parse().unwrap(), "9.9.9.9:5353".parse().unwrap()]);
    }

    #[test]
    fn parses_resolv_conf() {
        let text = "# generated\nnameserver 127.0.0.53\noptions edns0\nnameserver fe80::1%eth0\nnameserver 2001:db8::53\nsearch lan\n";
        let s = parse_resolv_conf(text);
        assert_eq!(s, vec!["127.0.0.53:53".parse().unwrap(), "[2001:db8::53]:53".parse().unwrap()]);
    }

    #[test]
    fn record_responses_respect_the_client_udp_limit() {
        let raw = query("example.com", 16);
        let q = parse_query(&raw).unwrap();
        let small = RawRecord { rrtype: 16, rrclass: CLASS_IN, ttl: 60, rdata: b"\x05hello".to_vec() };
        let resp = build_record_response(&raw, &q, std::slice::from_ref(&small));
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
        assert_eq!(resp[2] & 0x02, 0, "no TC");
        assert!(resp.ends_with(b"\x05hello"));

        let big = RawRecord { rrtype: 16, rrclass: CLASS_IN, ttl: 60, rdata: vec![b'x'; 600] };
        let resp = build_record_response(&raw, &q, &[big]);
        assert_eq!(resp[2] & 0x02, 0x02, "TC set without EDNS");
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0);

        let mut edns = raw.clone();
        edns[11] = 1; // ARCOUNT
        edns.extend_from_slice(&[0, 0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0]); // OPT, 4096 bytes
        let q = parse_query(&edns).unwrap();
        let big = RawRecord { rrtype: 16, rrclass: CLASS_IN, ttl: 60, rdata: vec![b'x'; 600] };
        let resp = build_record_response(&edns, &q, std::slice::from_ref(&big));
        assert_eq!(resp[2] & 0x02, 0, "fits the EDNS limit");
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);

        let oversized = RawRecord { rrtype: 16, rrclass: CLASS_IN, ttl: 60, rdata: vec![b'y'; 5000] };
        let tcp_resp =
            build_record_response_with_limit(&raw, &parse_query(&raw).unwrap(), &[oversized], u16::MAX as usize, false);
        assert_eq!(tcp_resp[2] & 0x02, 0, "TCP record responses must not set TC");
        assert_eq!(u16::from_be_bytes([tcp_resp[6], tcp_resp[7]]), 1);
    }

    #[tokio::test]
    async fn serves_dns_over_tcp_framing() {
        let responder = Arc::new(DnsResponder::new(Vec::new()));
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(responder.serve_tcp(server, SocketBinding::Default));
        let q = query("localhost", TYPE_A);
        let mut frame = (q.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&q);
        client.write_all(&frame).await.unwrap();
        client.shutdown().await.unwrap();

        let mut len_buf = [0u8; 2];
        client.read_exact(&mut len_buf).await.unwrap();
        let n = u16::from_be_bytes(len_buf) as usize;
        let mut resp = vec![0u8; n];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp[3] & 0x0f, 0);
        assert!(resp.windows(4).any(|w| w == [127, 0, 0, 1]));
        task.await.unwrap();
    }
}

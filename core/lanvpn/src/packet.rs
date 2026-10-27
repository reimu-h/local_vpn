//! Minimal IPv4/IPv6/TCP/UDP/ICMP parsing and packet construction for the gateway's UDP NAT,
//! DNS responder and ICMP echo forwarding. TCP segments are handled by smoltcp.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;

const IPV4_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const UDP_HEADER_LEN: usize = 8;
const IPV6_FRAGMENT_HEADER_LEN: usize = 8;

/// The parts of an IP header the gateway cares about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpHeader {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// Upper-layer protocol (after skipping IPv6 extension headers).
    pub protocol: u8,
    /// Offset of the upper-layer header.
    pub payload_offset: usize,
    /// Total length of the packet according to the header (may be less than the buffer).
    pub total_len: usize,
    pub is_fragment: bool,
}

impl IpHeader {
    pub fn payload<'a>(&self, packet: &'a [u8]) -> &'a [u8] {
        &packet[self.payload_offset..self.total_len]
    }
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

/// Parses the IP header of `p`. Returns `None` for malformed packets.
pub fn parse_ip(p: &[u8]) -> Option<IpHeader> {
    match p.first()? >> 4 {
        4 => {
            if p.len() < IPV4_HEADER_LEN {
                return None;
            }
            let ihl = ((p[0] & 0x0f) as usize) * 4;
            let total_len = be16(&p[2..4]) as usize;
            if ihl < IPV4_HEADER_LEN || total_len < ihl || total_len > p.len() {
                return None;
            }
            let flags_frag = be16(&p[6..8]);
            let is_fragment = flags_frag & 0x2000 != 0 || flags_frag & 0x1fff != 0;
            let src = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
            let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
            Some(IpHeader {
                src: src.into(),
                dst: dst.into(),
                protocol: p[9],
                payload_offset: ihl,
                total_len,
                is_fragment,
            })
        }
        6 => {
            if p.len() < IPV6_HEADER_LEN {
                return None;
            }
            let total_len = IPV6_HEADER_LEN + be16(&p[4..6]) as usize;
            if total_len > p.len() {
                return None;
            }
            let src = Ipv6Addr::from(<[u8; 16]>::try_from(&p[8..24]).ok()?);
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&p[24..40]).ok()?);
            let mut next = p[6];
            let mut offset = IPV6_HEADER_LEN;
            let mut is_fragment = false;
            // Skip hop-by-hop (0), routing (43), destination options (60) and fragment (44) headers.
            for _ in 0..8 {
                match next {
                    0 | 43 | 60 => {
                        if offset + 8 > total_len {
                            return None;
                        }
                        let len = (p[offset + 1] as usize + 1) * 8;
                        next = p[offset];
                        offset += len;
                    }
                    44 => {
                        if offset + IPV6_FRAGMENT_HEADER_LEN > total_len {
                            return None;
                        }
                        let frag = be16(&p[offset + 2..offset + 4]);
                        if frag & 0xfff8 != 0 || frag & 1 != 0 {
                            is_fragment = true;
                        }
                        next = p[offset];
                        offset += IPV6_FRAGMENT_HEADER_LEN;
                    }
                    _ => break,
                }
            }
            if offset > total_len {
                return None;
            }
            Some(IpHeader {
                src: src.into(),
                dst: dst.into(),
                protocol: next,
                payload_offset: offset,
                total_len,
                is_fragment,
            })
        }
        _ => None,
    }
}

/// TCP header summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpInfo {
    pub src_port: u16,
    pub dst_port: u16,
    pub syn: bool,
    pub ack: bool,
    pub rst: bool,
    pub fin: bool,
}

pub fn parse_tcp(packet: &[u8], ip: &IpHeader) -> Option<TcpInfo> {
    let t = ip.payload(packet);
    if t.len() < 20 {
        return None;
    }
    let flags = t[13];
    Some(TcpInfo {
        src_port: be16(&t[0..2]),
        dst_port: be16(&t[2..4]),
        fin: flags & 0x01 != 0,
        syn: flags & 0x02 != 0,
        rst: flags & 0x04 != 0,
        ack: flags & 0x10 != 0,
    })
}

/// UDP header summary; `payload` is a range into the original packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpInfo {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: std::ops::Range<usize>,
}

pub fn parse_udp(packet: &[u8], ip: &IpHeader) -> Option<UdpInfo> {
    let u = ip.payload(packet);
    if u.len() < UDP_HEADER_LEN {
        return None;
    }
    let len = be16(&u[4..6]) as usize;
    if len < UDP_HEADER_LEN || len > u.len() {
        return None;
    }
    let start = ip.payload_offset + UDP_HEADER_LEN;
    Some(UdpInfo { src_port: be16(&u[0..2]), dst_port: be16(&u[2..4]), payload: start..ip.payload_offset + len })
}

// ---------------------------------------------------------------------------------------------
// Checksums

fn sum_bytes(mut sum: u32, data: &[u8]) -> u32 {
    let (words, rest) = data.as_chunks::<2>();
    for w in words {
        sum += u16::from_be_bytes(*w) as u32;
    }
    if let [last] = rest {
        sum += (*last as u32) << 8;
    }
    sum
}

fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The Internet checksum of `data`.
pub fn checksum(data: &[u8]) -> u16 {
    fold(sum_bytes(0, data))
}

fn pseudo_header_sum(src: IpAddr, dst: IpAddr, protocol: u8, len: usize) -> u32 {
    let mut sum = 0u32;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            sum = sum_bytes(sum, &s.octets());
            sum = sum_bytes(sum, &d.octets());
            sum += protocol as u32;
            sum += len as u32;
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            sum = sum_bytes(sum, &s.octets());
            sum = sum_bytes(sum, &d.octets());
            sum += (len as u32) >> 16;
            sum += (len as u32) & 0xffff;
            sum += protocol as u32;
        }
        _ => {}
    }
    sum
}

/// Checksum of an upper-layer segment including the pseudo header.
pub fn transport_checksum(src: IpAddr, dst: IpAddr, protocol: u8, segment: &[u8]) -> u16 {
    fold(sum_bytes(pseudo_header_sum(src, dst, protocol, segment.len()), segment))
}

// ---------------------------------------------------------------------------------------------
// Construction

static IPV4_IDENT: AtomicU32 = AtomicU32::new(1);

fn next_ident() -> u32 {
    IPV4_IDENT.fetch_add(1, Ordering::Relaxed)
}

fn write_ipv4_header(
    buf: &mut [u8],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    total_len: usize,
    ident: u16,
    flags_frag: u16,
) {
    buf[0] = 0x45;
    buf[1] = 0;
    buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    buf[4..6].copy_from_slice(&ident.to_be_bytes());
    buf[6..8].copy_from_slice(&flags_frag.to_be_bytes());
    buf[8] = 64;
    buf[9] = protocol;
    buf[10..12].copy_from_slice(&[0, 0]);
    buf[12..16].copy_from_slice(&src.octets());
    buf[16..20].copy_from_slice(&dst.octets());
    let c = checksum(&buf[..IPV4_HEADER_LEN]);
    buf[10..12].copy_from_slice(&c.to_be_bytes());
}

fn write_ipv6_header(buf: &mut [u8], src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, payload_len: usize) {
    buf[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
    buf[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    buf[6] = next_header;
    buf[7] = 64;
    buf[8..24].copy_from_slice(&src.octets());
    buf[24..40].copy_from_slice(&dst.octets());
}

/// Wraps an upper-layer segment (whose checksum is already set) in an IP header, fragmenting it
/// when it does not fit in `mtu`.
pub fn wrap_ip(src: IpAddr, dst: IpAddr, protocol: u8, segment: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total = IPV4_HEADER_LEN + segment.len();
            if total <= mtu {
                let mut buf = vec![0u8; total];
                write_ipv4_header(&mut buf, s, d, protocol, total, next_ident() as u16, 0x4000);
                buf[IPV4_HEADER_LEN..].copy_from_slice(segment);
                return vec![buf];
            }
            let chunk = ((mtu.saturating_sub(IPV4_HEADER_LEN)) / 8) * 8;
            if chunk == 0 {
                return Vec::new();
            }
            let ident = next_ident() as u16;
            let mut out = Vec::new();
            for (i, part) in segment.chunks(chunk).enumerate() {
                let offset = i * chunk;
                let more = offset + part.len() < segment.len();
                let flags = ((offset / 8) as u16) | if more { 0x2000 } else { 0 };
                let len = IPV4_HEADER_LEN + part.len();
                let mut buf = vec![0u8; len];
                write_ipv4_header(&mut buf, s, d, protocol, len, ident, flags);
                buf[IPV4_HEADER_LEN..].copy_from_slice(part);
                out.push(buf);
            }
            out
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let total = IPV6_HEADER_LEN + segment.len();
            if total <= mtu {
                let mut buf = vec![0u8; total];
                write_ipv6_header(&mut buf, s, d, protocol, segment.len());
                buf[IPV6_HEADER_LEN..].copy_from_slice(segment);
                return vec![buf];
            }
            let chunk = ((mtu.saturating_sub(IPV6_HEADER_LEN + IPV6_FRAGMENT_HEADER_LEN)) / 8) * 8;
            if chunk == 0 {
                return Vec::new();
            }
            let ident = next_ident();
            let mut out = Vec::new();
            for (i, part) in segment.chunks(chunk).enumerate() {
                let offset = i * chunk;
                let more = offset + part.len() < segment.len();
                let mut buf = vec![0u8; IPV6_HEADER_LEN + IPV6_FRAGMENT_HEADER_LEN + part.len()];
                write_ipv6_header(&mut buf, s, d, 44, IPV6_FRAGMENT_HEADER_LEN + part.len());
                let fh = &mut buf[IPV6_HEADER_LEN..IPV6_HEADER_LEN + IPV6_FRAGMENT_HEADER_LEN];
                fh[0] = protocol;
                fh[1] = 0;
                let off_field = (offset as u16) | if more { 1 } else { 0 };
                fh[2..4].copy_from_slice(&off_field.to_be_bytes());
                fh[4..8].copy_from_slice(&ident.to_be_bytes());
                buf[IPV6_HEADER_LEN + IPV6_FRAGMENT_HEADER_LEN..].copy_from_slice(part);
                out.push(buf);
            }
            out
        }
        _ => Vec::new(),
    }
}

/// Builds the IP packet(s) carrying a UDP datagram from `src` to `dst`.
pub fn build_udp(src: SocketAddr, dst: SocketAddr, payload: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    let len = UDP_HEADER_LEN + payload.len();
    if len > u16::MAX as usize {
        return Vec::new();
    }
    let mut seg = vec![0u8; len];
    seg[0..2].copy_from_slice(&src.port().to_be_bytes());
    seg[2..4].copy_from_slice(&dst.port().to_be_bytes());
    seg[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    seg[UDP_HEADER_LEN..].copy_from_slice(payload);
    let mut c = transport_checksum(src.ip(), dst.ip(), PROTO_UDP, &seg);
    if c == 0 {
        c = 0xffff;
    }
    seg[6..8].copy_from_slice(&c.to_be_bytes());
    wrap_ip(src.ip(), dst.ip(), PROTO_UDP, &seg, mtu)
}

/// Builds an ICMPv4 or ICMPv6 packet; `message` is the ICMP message whose checksum is computed here.
pub fn build_icmp(src: IpAddr, dst: IpAddr, message: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    let mut msg = message.to_vec();
    if msg.len() < 4 {
        return Vec::new();
    }
    msg[2] = 0;
    msg[3] = 0;
    let (protocol, c) = match (src, dst) {
        (IpAddr::V4(_), IpAddr::V4(_)) => (PROTO_ICMP, checksum(&msg)),
        (IpAddr::V6(_), IpAddr::V6(_)) => (PROTO_ICMPV6, transport_checksum(src, dst, PROTO_ICMPV6, &msg)),
        _ => return Vec::new(),
    };
    msg[2..4].copy_from_slice(&c.to_be_bytes());
    wrap_ip(src, dst, protocol, &msg, mtu)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_round_trip_v4() {
        let src: SocketAddr = "10.70.1.1:53".parse().unwrap();
        let dst: SocketAddr = "10.70.1.2:40000".parse().unwrap();
        let pkts = build_udp(src, dst, b"hello", 1420);
        assert_eq!(pkts.len(), 1);
        let p = &pkts[0];
        let ip = parse_ip(p).unwrap();
        assert_eq!(ip.src, src.ip());
        assert_eq!(ip.dst, dst.ip());
        assert_eq!(ip.protocol, PROTO_UDP);
        assert!(!ip.is_fragment);
        assert_eq!(checksum(&p[..20]), 0, "IPv4 header checksum must verify");
        let udp = parse_udp(p, &ip).unwrap();
        assert_eq!((udp.src_port, udp.dst_port), (53, 40000));
        assert_eq!(&p[udp.payload.clone()], b"hello");
        assert_eq!(transport_checksum(ip.src, ip.dst, PROTO_UDP, ip.payload(p)), 0);
    }

    #[test]
    fn udp_round_trip_v6() {
        let src: SocketAddr = "[fd00::1]:53".parse().unwrap();
        let dst: SocketAddr = "[fd00::2]:5353".parse().unwrap();
        let p = &build_udp(src, dst, b"abc", 1420)[0];
        let ip = parse_ip(p).unwrap();
        assert_eq!(ip.protocol, PROTO_UDP);
        assert_eq!(transport_checksum(ip.src, ip.dst, PROTO_UDP, ip.payload(p)), 0);
        assert_eq!(&p[parse_udp(p, &ip).unwrap().payload], b"abc");
    }

    #[test]
    fn fragments_large_datagrams() {
        let src: SocketAddr = "1.2.3.4:443".parse().unwrap();
        let dst: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        let payload = vec![0xab; 3000];
        let frags = build_udp(src, dst, &payload, 1420);
        assert_eq!(frags.len(), 3);
        let mut reassembled = Vec::new();
        for f in &frags {
            assert!(f.len() <= 1420);
            let ip = parse_ip(f).unwrap();
            assert!(ip.is_fragment);
            reassembled.extend_from_slice(ip.payload(f));
        }
        assert_eq!(reassembled.len(), 8 + 3000);
        assert_eq!(&reassembled[8..], &payload[..]);

        let src6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let dst6: SocketAddr = "[fd00::2]:5000".parse().unwrap();
        let frags6 = build_udp(src6, dst6, &payload, 1420);
        assert_eq!(frags6.len(), 3);
        assert!(frags6.iter().all(|f| f.len() <= 1420 && parse_ip(f).unwrap().is_fragment));
    }

    #[test]
    fn icmp_checksums() {
        let echo = [8u8, 0, 0, 0, 0x12, 0x34, 0, 1, b'p', b'i', b'n', b'g'];
        let p = &build_icmp("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap(), &echo, 1500)[0];
        let ip = parse_ip(p).unwrap();
        assert_eq!(ip.protocol, PROTO_ICMP);
        assert_eq!(checksum(ip.payload(p)), 0);

        let echo6 = [128u8, 0, 0, 0, 0x12, 0x34, 0, 1];
        let p6 = &build_icmp("fd00::1".parse().unwrap(), "fd00::2".parse().unwrap(), &echo6, 1500)[0];
        let ip6 = parse_ip(p6).unwrap();
        assert_eq!(ip6.protocol, PROTO_ICMPV6);
        assert_eq!(transport_checksum(ip6.src, ip6.dst, PROTO_ICMPV6, ip6.payload(p6)), 0);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_ip(&[]).is_none());
        assert!(parse_ip(&[0x45; 10]).is_none());
        let mut p = build_udp("1.1.1.1:1".parse().unwrap(), "2.2.2.2:2".parse().unwrap(), b"x", 1500).remove(0);
        p[2] = 0xff; // total length larger than the buffer
        assert!(parse_ip(&p).is_none());
    }
}

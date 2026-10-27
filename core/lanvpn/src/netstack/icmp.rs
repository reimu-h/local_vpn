//! ICMP echo ("ping"): answered locally for the gateway's own tunnel address, forwarded through
//! unprivileged ICMP datagram sockets otherwise (Android, iOS, macOS and Linux with
//! `net.ipv4.ping_group_range` set allow them without root).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use super::{StackCtx, StackEvent};
use crate::addr;
use crate::packet::{self, IpHeader, PROTO_ICMP, PROTO_ICMPV6};
use crate::sockopt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct IcmpKey {
    pub client: IpAddr,
    pub remote: IpAddr,
    pub ident: u16,
}

struct IcmpSession {
    socket: Arc<UdpSocket>,
    binding: sockopt::SocketBinding,
    wire_remote: IpAddr,
    /// Identifier used on the wire; unique per session so that, on Darwin (where every ICMP
    /// socket sees every echo reply), sessions never receive each other's replies.
    wire_ident: u16,
    last_used: Arc<AtomicU64>,
    generation: u64,
    task: JoinHandle<()>,
}

pub(crate) struct IcmpForwarder {
    sessions: HashMap<IcmpKey, IcmpSession>,
    next_generation: u64,
    disabled_v4: bool,
    disabled_v6: bool,
}

const MAX_SESSIONS: usize = 64;
const MAX_SESSIONS_PER_CLIENT: usize = 16;
const IDLE_TIMEOUT_SECS: u64 = 30;

/// Errors meaning the OS does not offer unprivileged ping sockets at all (as opposed to a
/// transient failure such as running out of descriptors or an interface going away).
fn ping_sockets_unsupported(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported)
        || matches!(e.raw_os_error(), Some(libc::EPROTONOSUPPORT | libc::EAFNOSUPPORT | libc::EACCES | libc::EPERM))
}

impl IcmpForwarder {
    pub fn new() -> Self {
        Self { sessions: HashMap::new(), next_generation: 1, disabled_v4: false, disabled_v6: false }
    }

    fn unused_wire_ident(&self) -> u16 {
        loop {
            let candidate = crate::keys::random_u32() as u16;
            if !self.sessions.values().any(|s| s.wire_ident == candidate) {
                return candidate;
            }
        }
    }

    pub fn handle(&mut self, ctx: &Arc<StackCtx>, pkt: &[u8], ip: &IpHeader) {
        let msg = ip.payload(pkt);
        if msg.len() < 8 {
            return;
        }
        let v6 = ip.protocol == PROTO_ICMPV6;
        if v6 != ip.src.is_ipv6() || (!v6 && ip.protocol != PROTO_ICMP) {
            return;
        }
        let (request_type, reply_type) = if v6 { (128u8, 129u8) } else { (8u8, 0u8) };
        if msg[0] != request_type {
            return;
        }
        if ctx.is_gateway_ip(ip.dst) {
            let mut reply = msg.to_vec();
            reply[0] = reply_type;
            reply[1] = 0;
            for p in packet::build_icmp(ip.dst, ip.src, &reply, ctx.mtu) {
                ctx.sink.send(&p);
            }
            return;
        }
        if addr::is_forbidden_destination(ip.dst, ctx.allow_loopback) {
            return;
        }
        let ident = u16::from_be_bytes([msg[4], msg[5]]);
        let key = IcmpKey { client: ip.src, remote: ip.dst, ident };
        let uplink = ctx.uplink();
        let nat64 = match ip.dst {
            IpAddr::V4(_) => sockopt::sync_nat64_prefix(&uplink).or_else(|| {
                matches!(uplink, sockopt::SocketBinding::Default).then(sockopt::sync_default_nat64_prefix).flatten()
            }),
            IpAddr::V6(_) => None,
        };
        let wire_remote = match (ip.dst, nat64) {
            (IpAddr::V4(v4), Some(prefix)) => IpAddr::V6(sockopt::synthesize_nat64(prefix, v4)),
            _ => ip.dst,
        };
        let wire_v6 = wire_remote.is_ipv6();
        if self.sessions.get(&key).is_some_and(|s| s.wire_remote != wire_remote || s.binding != uplink)
            && let Some(old) = self.sessions.remove(&key)
        {
            old.task.abort();
        }
        let mut fresh = false;
        if !self.sessions.contains_key(&key) {
            let per_client = self.sessions.keys().filter(|k| k.client == ip.src).count();
            if (wire_v6 && self.disabled_v6)
                || (!wire_v6 && self.disabled_v4)
                || self.sessions.len() >= MAX_SESSIONS
                || per_client >= MAX_SESSIONS_PER_CLIENT
            {
                return;
            }
            let socket = match open_ping_socket(wire_v6, &uplink) {
                Ok(s) => Arc::new(s),
                Err(e) if ping_sockets_unsupported(&e) => {
                    log::info!("icmp: ping sockets unavailable ({e}); ICMP echo forwarding disabled");
                    if wire_v6 {
                        self.disabled_v6 = true;
                    } else {
                        self.disabled_v4 = true;
                    }
                    return;
                }
                Err(e) => {
                    log::debug!("icmp: cannot open a ping socket right now: {e}");
                    return;
                }
            };
            fresh = true;
            let wire_ident = self.unused_wire_ident();
            let last_used = Arc::new(AtomicU64::new(ctx.now_secs()));
            let generation = self.next_generation;
            self.next_generation += 1;
            let task = tokio::spawn(reply_loop(
                ctx.clone(),
                socket.clone(),
                key,
                wire_remote,
                wire_ident,
                generation,
                last_used.clone(),
            ));
            self.sessions.insert(
                key,
                IcmpSession { socket, binding: uplink.clone(), wire_remote, wire_ident, last_used, generation, task },
            );
        }
        let session = &self.sessions[&key];
        session.last_used.store(ctx.now_secs(), Ordering::Relaxed);
        let mut request = msg.to_vec();
        request[0] = if wire_v6 { 128 } else { 8 };
        request[1] = 0;
        request[2] = 0;
        request[3] = 0;
        request[4..6].copy_from_slice(&session.wire_ident.to_be_bytes());
        if !wire_v6 {
            // The kernel recomputes it on Linux; Apple expects a valid checksum.
            let c = packet::checksum(&request);
            request[2..4].copy_from_slice(&c.to_be_bytes());
        }
        let dst = SocketAddr::new(wire_remote, 0);
        match session.socket.try_send_to(&request, dst) {
            // A new tokio socket is not known to be writable until the reactor polled it.
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && fresh => {
                let socket = session.socket.clone();
                tokio::spawn(async move {
                    let _ = socket.send_to(&request, dst).await;
                });
            }
            Err(e) => {
                if matches!(uplink, sockopt::SocketBinding::Default)
                    && ip.dst.is_ipv4()
                    && !ip.dst.is_loopback()
                    && matches!(e.raw_os_error(), Some(libc::ENETUNREACH | libc::EADDRNOTAVAIL | libc::EHOSTUNREACH))
                {
                    sockopt::warm_default_nat64_prefix();
                }
                log::trace!("icmp: send to {} failed: {e}", wire_remote);
            }
            Ok(_) => {}
        }
    }

    pub fn on_closed(&mut self, key: IcmpKey, generation: u64) {
        if self.sessions.get(&key).map(|s| s.generation) == Some(generation) {
            self.sessions.remove(&key);
        }
    }

    /// Drops every session of these client addresses.
    pub fn forget(&mut self, clients: &HashSet<IpAddr>) {
        self.sessions.retain(|key, s| {
            let keep = !clients.contains(&key.client);
            if !keep {
                s.task.abort();
            }
            keep
        });
    }
}

impl Drop for IcmpForwarder {
    fn drop(&mut self) {
        for (_, s) in self.sessions.drain() {
            s.task.abort();
        }
    }
}

fn open_ping_socket(v6: bool, binding: &sockopt::SocketBinding) -> std::io::Result<UdpSocket> {
    let (domain, protocol) = if v6 { (Domain::IPV6, Protocol::ICMPV6) } else { (Domain::IPV4, Protocol::ICMPV4) };
    let socket = Socket::new(domain, Type::DGRAM, Some(protocol))?;
    sockopt::apply_binding(socket.as_raw_fd(), binding, v6)?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(std::net::UdpSocket::from(socket))
}

async fn reply_loop(
    ctx: Arc<StackCtx>,
    socket: Arc<UdpSocket>,
    key: IcmpKey,
    wire_remote: IpAddr,
    wire_ident: u16,
    generation: u64,
    last_used: Arc<AtomicU64>,
) {
    let _ = wire_ident; // only checked on Darwin
    let wire_v6 = wire_remote.is_ipv6();
    let wire_reply_type = if wire_v6 { 129u8 } else { 0u8 };
    let client_reply_type = if key.remote.is_ipv6() { 129u8 } else { 0u8 };
    let mut buf = vec![0u8; 65536];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                let mut data = &buf[..n];
                // Apple platforms include the IPv4 header in ICMPv4 datagram replies.
                if !wire_v6 && n >= 20 && data[0] >> 4 == 4 {
                    let ihl = ((data[0] & 0x0f) as usize) * 4;
                    if n > ihl {
                        data = &data[ihl..];
                    }
                }
                if data.len() < 8 || data[0] != wire_reply_type || from.ip() != wire_remote {
                    continue;
                }
                #[cfg(any(target_os = "ios", target_os = "macos", target_os = "tvos"))]
                if data[4..6] != wire_ident.to_be_bytes() {
                    // Darwin delivers every echo reply to every ICMP socket.
                    continue;
                }
                last_used.store(ctx.now_secs(), Ordering::Relaxed);
                let mut reply = data.to_vec();
                reply[0] = client_reply_type;
                reply[1] = 0;
                // Restore the client's identifier (Linux uses the socket's id on the wire).
                reply[4..6].copy_from_slice(&key.ident.to_be_bytes());
                for p in packet::build_icmp(key.remote, key.client, &reply, ctx.mtu) {
                    ctx.sink.send(&p);
                }
            }
            Ok(Err(_)) => tokio::time::sleep(Duration::from_millis(50)).await,
            Err(_) => {
                if ctx.now_secs().saturating_sub(last_used.load(Ordering::Relaxed)) >= IDLE_TIMEOUT_SECS {
                    break;
                }
            }
        }
    }
    let _ = ctx.events.send(StackEvent::IcmpClosed { key, generation });
}

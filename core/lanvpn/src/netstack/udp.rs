//! UDP NAT: one OS socket per client source address (endpoint-independent mapping), so STUN,
//! WebRTC, QUIC migration and games keep working. Filtering is address-dependent: a mapping
//! only accepts datagrams from addresses the client has sent to (RFC 4787 REQ-8), and only
//! client traffic keeps a mapping alive.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use super::{StackCtx, StackEvent};
use crate::packet;
use crate::sockopt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct UdpKey {
    pub client: SocketAddr,
    pub v6: bool,
}

/// Remote addresses (as seen on the wire) a mapping accepts replies from.
type Allowed = Arc<Mutex<HashSet<IpAddr>>>;

struct UdpMapping {
    socket: Arc<UdpSocket>,
    binding: sockopt::SocketBinding,
    nat64: Option<[u8; 12]>,
    last_used: Arc<AtomicU64>,
    allowed: Allowed,
    generation: u64,
    task: JoinHandle<()>,
}

pub(crate) struct UdpNat {
    mappings: HashMap<UdpKey, UdpMapping>,
    next_generation: u64,
    max_mappings: usize,
    max_per_client: usize,
}

const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(20);
/// Bound on remembered destinations per mapping; the set restarts when full.
const MAX_ALLOWED_REMOTES: usize = 1024;

impl UdpNat {
    pub fn new(max_mappings: usize, max_per_client: usize) -> Self {
        Self { mappings: HashMap::new(), next_generation: 1, max_mappings, max_per_client }
    }

    pub fn len(&self) -> usize {
        self.mappings.len()
    }

    /// Forwards a datagram from `client` to `dst`.
    pub fn send(&mut self, ctx: &Arc<StackCtx>, client: SocketAddr, dst: SocketAddr, payload: &[u8]) {
        let key = UdpKey { client, v6: dst.is_ipv6() };
        let uplink = ctx.uplink();
        let nat64 = if key.v6 {
            None
        } else {
            sockopt::sync_nat64_prefix(&uplink).or_else(|| {
                matches!(uplink, sockopt::SocketBinding::Default).then(sockopt::sync_default_nat64_prefix).flatten()
            })
        };

        if self.mappings.get(&key).is_some_and(|m| m.nat64 != nat64 || m.binding != uplink)
            && let Some(old) = self.mappings.remove(&key)
        {
            old.task.abort();
        }

        let mut fresh = false;
        if !self.mappings.contains_key(&key) {
            fresh = true;
            let per_client = self.mappings.keys().filter(|k| k.client.ip() == client.ip()).count();
            if self.mappings.len() >= self.max_mappings || per_client >= self.max_per_client {
                ctx.stats.dropped.fetch_add(1, Ordering::Relaxed);
                log::debug!("udp: mapping limit reached, dropping datagram from {client}");
                return;
            }
            let bind: SocketAddr =
                if key.v6 || nat64.is_some() { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
            let socket = match sockopt::bind_udp(bind, &uplink, Some(256 * 1024)) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    log::debug!("udp: cannot open socket for {client}: {e}");
                    return;
                }
            };
            let last_used = Arc::new(AtomicU64::new(ctx.now_secs()));
            let allowed: Allowed = Arc::new(Mutex::new(HashSet::new()));
            let generation = self.next_generation;
            self.next_generation += 1;
            let idle = if dst.port() == 53 { DNS_IDLE_TIMEOUT } else { IDLE_TIMEOUT };
            let task = tokio::spawn(reply_loop(
                ctx.clone(),
                socket.clone(),
                key,
                nat64,
                generation,
                last_used.clone(),
                allowed.clone(),
                idle,
            ));
            self.mappings.insert(
                key,
                UdpMapping { socket, binding: uplink.clone(), nat64, last_used, allowed, generation, task },
            );
        }
        let wire_dst = match (nat64, dst) {
            (Some(prefix), SocketAddr::V4(v4)) => {
                SocketAddr::new(IpAddr::V6(sockopt::synthesize_nat64(prefix, *v4.ip())), v4.port())
            }
            _ => dst,
        };
        let mapping = &self.mappings[&key];
        mapping.last_used.store(ctx.now_secs(), Ordering::Relaxed);
        {
            let mut allowed = mapping.allowed.lock().unwrap_or_else(|p| p.into_inner());
            if allowed.len() >= MAX_ALLOWED_REMOTES && !allowed.contains(&wire_dst.ip()) {
                allowed.clear();
            }
            allowed.insert(wire_dst.ip());
        }
        match mapping.socket.try_send_to(payload, wire_dst) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && fresh => {
                // A new tokio socket is not known to be writable until the reactor polled it.
                let socket = mapping.socket.clone();
                let data = payload.to_vec();
                tokio::spawn(async move {
                    let _ = socket.send_to(&data, wire_dst).await;
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                ctx.stats.dropped.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                if matches!(uplink, sockopt::SocketBinding::Default)
                    && dst.is_ipv4()
                    && !dst.ip().is_loopback()
                    && matches!(e.raw_os_error(), Some(libc::ENETUNREACH | libc::EADDRNOTAVAIL | libc::EHOSTUNREACH))
                {
                    sockopt::warm_default_nat64_prefix();
                }
                log::debug!("udp: send {client} -> {wire_dst} failed: {e}");
            }
        }
    }

    /// Called when a mapping's reply task exits after being idle.
    pub fn on_closed(&mut self, key: UdpKey, generation: u64) {
        if self.mappings.get(&key).map(|m| m.generation) == Some(generation) {
            self.mappings.remove(&key);
        }
    }

    /// Drops every mapping of these client addresses.
    pub fn forget(&mut self, clients: &HashSet<IpAddr>) {
        self.mappings.retain(|key, m| {
            let keep = !clients.contains(&key.client.ip());
            if !keep {
                m.task.abort();
            }
            keep
        });
    }

    pub fn clear(&mut self) {
        for (_, m) in self.mappings.drain() {
            m.task.abort();
        }
    }
}

impl Drop for UdpNat {
    fn drop(&mut self) {
        self.clear();
    }
}

#[allow(clippy::too_many_arguments)]
async fn reply_loop(
    ctx: Arc<StackCtx>,
    socket: Arc<UdpSocket>,
    key: UdpKey,
    nat64: Option<[u8; 12]>,
    generation: u64,
    last_used: Arc<AtomicU64>,
    allowed: Allowed,
    idle: Duration,
) {
    let mut buf = vec![0u8; 65536];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                if !allowed.lock().unwrap_or_else(|p| p.into_inner()).contains(&from.ip()) {
                    continue; // never contacted by the client
                }
                let src = match (nat64, from) {
                    (Some(prefix), SocketAddr::V6(s6)) => match sockopt::extract_nat64_v4(prefix, *s6.ip()) {
                        Some(v4) => SocketAddr::new(IpAddr::V4(v4), s6.port()),
                        None => continue,
                    },
                    _ => from,
                };
                for pkt in packet::build_udp(src, key.client, &buf[..n], ctx.mtu) {
                    ctx.sink.send(&pkt);
                }
            }
            Ok(Err(e)) => match e.kind() {
                // ICMP errors surfaced by some kernels; the mapping stays usable.
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset => continue,
                _ => {
                    log::debug!("udp: mapping for {} failed: {e}", key.client);
                    break;
                }
            },
            Err(_) => {
                let idle_for = ctx.now_secs().saturating_sub(last_used.load(Ordering::Relaxed));
                if idle_for >= idle.as_secs() {
                    break;
                }
            }
        }
    }
    let _ = ctx.events.send(StackEvent::UdpClosed { key, generation });
}

//! Multi-peer WireGuard responder for the gateway role.
//!
//! One UDP socket serves all peers. Incoming datagrams are routed to a peer by the receiver
//! index (data, responses, cookies) or by decrypting the initiator's static key (handshake
//! initiations), then decapsulated with that peer's `Tunn`. Decrypted packets are checked
//! against the peer's tunnel addresses (anti-spoofing) and handed to the [`NetStack`].

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::PublicKey;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use super::{BUF_SIZE, SESSION_FRESH, TIMER_TICK, send_control};
use crate::keys::{KeyPair, random_u32};
use crate::netstack::{NetStack, NetStackConfig, PacketSink};
use crate::sockopt::{self, SocketBinding};

/// Handshakes per second before cookies are required.
const HANDSHAKE_RATE_LIMIT: u64 = 100;

/// A client allowed to use the gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConfig {
    pub name: String,
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub address_v4: Ipv4Addr,
    pub address_v6: Option<Ipv6Addr>,
}

/// Gateway engine configuration.
#[derive(Clone)]
pub struct GatewayConfig {
    pub keypair: KeyPair,
    pub listen: SocketAddr,
    pub lan_binding: SocketBinding,
    pub uplink_binding: SocketBinding,
    pub peers: Vec<PeerConfig>,
    pub stack: NetStackConfig,
}

/// Runtime information about a peer.
#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub config: PeerConfig,
    pub endpoint: Option<SocketAddr>,
    pub last_handshake: Option<Duration>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

impl PeerInfo {
    pub fn connected(&self) -> bool {
        self.last_handshake.is_some_and(|d| d < SESSION_FRESH)
    }
}

struct Peer {
    config: PeerConfig,
    /// Local index the `Tunn` was created with; session receiver indexes are `index << 8 | n`.
    index: u32,
    tunn: Mutex<Tunn>,
    endpoint: RwLock<Option<SocketAddr>>,
}

impl Peer {
    fn allows(&self, src: IpAddr) -> bool {
        match src {
            IpAddr::V4(v4) => v4 == self.config.address_v4,
            IpAddr::V6(v6) => Some(v6) == self.config.address_v6,
        }
    }

    fn set_endpoint(&self, addr: SocketAddr) {
        let current = *self.endpoint.read().unwrap();
        if current != Some(addr) {
            log::info!("peer {} is at {addr}", self.config.name);
            *self.endpoint.write().unwrap() = Some(addr);
        }
    }
}

#[derive(Default)]
struct PeerTable {
    by_key: HashMap<[u8; 32], Arc<Peer>>,
    by_index: HashMap<u32, Arc<Peer>>,
    by_ip: HashMap<IpAddr, Arc<Peer>>,
}

#[derive(Clone, Default)]
struct DualSockets {
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
}

struct Shared {
    keypair: KeyPair,
    rate_limiter: Arc<RateLimiter>,
    peers: RwLock<PeerTable>,
    sockets: RwLock<DualSockets>,
    lan_binding: RwLock<SocketBinding>,
    /// Resolved listen address (with non-zero port); unspecified IP means bind both v4 and v6.
    listen: SocketAddr,
    next_index: AtomicU32,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
}

impl Shared {
    fn socket_for(&self, dst: SocketAddr) -> Option<Arc<UdpSocket>> {
        let sockets = self.sockets.read().unwrap();
        if dst.is_ipv4() { sockets.v4.clone() } else { sockets.v6.clone() }
    }

    fn set_socket(&self, is_v6: bool, socket: Arc<UdpSocket>) {
        let mut sockets = self.sockets.write().unwrap();
        if is_v6 {
            sockets.v6 = Some(socket);
        } else {
            sockets.v4 = Some(socket);
        }
    }

    fn make_peer(&self, config: PeerConfig) -> Arc<Peer> {
        let index = self.next_index.fetch_add(1, Ordering::Relaxed) & 0x00ff_ffff;
        // All peers share the gateway's rate limiter (reset by `timer_loop`); without it every
        // `Tunn` would get a private limiter that answers handshake floods with cookie replies.
        let tunn = Tunn::new(
            self.keypair.secret.clone(),
            PublicKey::from(config.public_key),
            config.preshared_key,
            None,
            index,
            Some(self.rate_limiter.clone()),
        );
        Arc::new(Peer { config, index, tunn: Mutex::new(tunn), endpoint: RwLock::new(None) })
    }

    /// Installs a new peer set and returns the tunnel addresses whose owner went away or changed,
    /// so their NAT state can be dropped before another client reuses the address.
    fn set_peers(&self, configs: Vec<PeerConfig>) -> Vec<IpAddr> {
        let old = self.peers.read().unwrap();
        let mut table = PeerTable::default();
        for config in configs {
            // Keep live sessions of unchanged peers.
            let peer = match old.by_key.get(&config.public_key) {
                Some(existing) if existing.config == config => existing.clone(),
                _ => self.make_peer(config),
            };
            table.by_index.insert(peer.index, peer.clone());
            table.by_ip.insert(IpAddr::V4(peer.config.address_v4), peer.clone());
            if let Some(v6) = peer.config.address_v6 {
                table.by_ip.insert(IpAddr::V6(v6), peer.clone());
            }
            table.by_key.insert(peer.config.public_key, peer);
        }
        let stale: Vec<IpAddr> = old
            .by_ip
            .iter()
            .filter(|(ip, p)| table.by_ip.get(*ip).is_none_or(|n| !Arc::ptr_eq(n, p)))
            .map(|(ip, _)| *ip)
            .collect();
        drop(old);
        *self.peers.write().unwrap() = table;
        stale
    }

    fn peer_by_index(&self, receiver_idx: u32) -> Option<Arc<Peer>> {
        self.peers.read().unwrap().by_index.get(&(receiver_idx >> 8)).cloned()
    }
}

/// Sends packets from the network stack to the right peer.
struct WgSink {
    shared: Arc<Shared>,
}

thread_local! {
    static ENCAP_BUF: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0u8; BUF_SIZE]);
}

impl PacketSink for WgSink {
    fn send(&self, packet: &[u8]) {
        let Some(dst) = Tunn::dst_address(packet) else {
            return;
        };
        let peer = self.shared.peers.read().unwrap().by_ip.get(&dst).cloned();
        let Some(peer) = peer else {
            return;
        };
        let Some(endpoint) = *peer.endpoint.read().unwrap() else {
            return;
        };
        let Some(socket) = self.shared.socket_for(endpoint) else {
            return;
        };
        ENCAP_BUF.with(|buf| {
            let mut buf = buf.borrow_mut();
            let mut tunn = peer.tunn.lock().unwrap();
            match tunn.encapsulate(packet, &mut buf) {
                TunnResult::WriteToNetwork(data) => {
                    self.shared.tx_bytes.fetch_add(packet.len() as u64, Ordering::Relaxed);
                    let _ = socket.try_send_to(data, endpoint);
                }
                TunnResult::Err(e) => log::trace!("encapsulate for {}: {e:?}", peer.config.name),
                _ => {}
            }
        });
    }
}

fn bind_gateway_sockets(listen: SocketAddr, lan_binding: &SocketBinding) -> io::Result<(DualSockets, SocketAddr)> {
    if !listen.ip().is_unspecified() {
        let sock = Arc::new(sockopt::bind_udp(listen, lan_binding, Some(4 << 20))?);
        let bound = sock.local_addr()?;
        let sockets = if bound.is_ipv4() {
            DualSockets { v4: Some(sock), v6: None }
        } else {
            DualSockets { v4: None, v6: Some(sock) }
        };
        return Ok((sockets, bound));
    }

    let port = listen.port();
    let v4_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    let attempts = if port == 0 { 4 } else { 1 };
    let mut last_err = None;
    for _ in 0..attempts {
        let (first_addr, second_addr) = if listen.is_ipv6() { (v6_addr, v4_addr) } else { (v4_addr, v6_addr) };
        match sockopt::bind_udp(first_addr, lan_binding, Some(4 << 20)) {
            Ok(first) => {
                let first = Arc::new(first);
                let bound = first.local_addr()?;
                let companion_target = SocketAddr::new(second_addr.ip(), bound.port());
                match sockopt::bind_udp(companion_target, lan_binding, Some(4 << 20)) {
                    Ok(second) => {
                        let second = Arc::new(second);
                        let sockets = if bound.is_ipv4() {
                            DualSockets { v4: Some(first), v6: Some(second) }
                        } else {
                            DualSockets { v4: Some(second), v6: Some(first) }
                        };
                        return Ok((sockets, bound));
                    }
                    Err(e) if port == 0 && e.kind() == io::ErrorKind::AddrInUse => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => {
                        log::warn!("gateway companion socket {companion_target} unavailable: {e}");
                        let sockets = if bound.is_ipv4() {
                            DualSockets { v4: Some(first), v6: None }
                        } else {
                            DualSockets { v4: None, v6: Some(first) }
                        };
                        return Ok((sockets, bound));
                    }
                }
            }
            Err(first_err) => {
                if let Ok(second) = sockopt::bind_udp(second_addr, lan_binding, Some(4 << 20)) {
                    let second = Arc::new(second);
                    let bound = second.local_addr()?;
                    let sockets = if bound.is_ipv4() {
                        DualSockets { v4: Some(second), v6: None }
                    } else {
                        DualSockets { v4: None, v6: Some(second) }
                    };
                    return Ok((sockets, bound));
                }
                return Err(first_err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("bind failed")))
}

fn spawn_recv_tasks(shared: &Arc<Shared>, sockets: &DualSockets, stack: &Arc<NetStack>) -> Vec<JoinHandle<()>> {
    let specific = (!shared.listen.ip().is_unspecified()).then_some(shared.listen.ip());
    let port = shared.listen.port();
    let mut tasks = Vec::new();
    if let Some(v4) = &sockets.v4 {
        let addr = SocketAddr::new(specific.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), port);
        tasks.push(tokio::spawn(recv_loop(shared.clone(), v4.clone(), stack.clone(), addr)));
    }
    if let Some(v6) = &sockets.v6 {
        let addr = SocketAddr::new(specific.unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED)), port);
        tasks.push(tokio::spawn(recv_loop(shared.clone(), v6.clone(), stack.clone(), addr)));
    }
    tasks
}

/// A running gateway.
pub struct GatewayEngine {
    shared: Arc<Shared>,
    stack: Arc<NetStack>,
    recv_tasks: Mutex<Vec<JoinHandle<()>>>,
    timer_task: JoinHandle<()>,
    listen: SocketAddr,
}

impl GatewayEngine {
    /// Binds the UDP socket(s) and starts all tasks on the current runtime.
    pub async fn start(config: GatewayConfig) -> std::io::Result<Self> {
        let (sockets, listen) = bind_gateway_sockets(config.listen, &config.lan_binding)?;
        let listen_template = if config.listen.ip().is_unspecified() {
            SocketAddr::new(config.listen.ip(), listen.port())
        } else {
            listen
        };
        let shared = Arc::new(Shared {
            rate_limiter: Arc::new(RateLimiter::new(&config.keypair.public, HANDSHAKE_RATE_LIMIT)),
            keypair: config.keypair.clone(),
            peers: RwLock::new(PeerTable::default()),
            sockets: RwLock::new(sockets.clone()),
            lan_binding: RwLock::new(config.lan_binding.clone()),
            listen: listen_template,
            next_index: AtomicU32::new(random_u32() & 0x00ff_ffff),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
        });
        shared.set_peers(config.peers.clone());
        let sink = Arc::new(WgSink { shared: shared.clone() });
        let stack = Arc::new(NetStack::spawn(config.stack.clone(), config.uplink_binding.clone(), sink));
        let recv_tasks = spawn_recv_tasks(&shared, &sockets, &stack);
        let timer_task = tokio::spawn(timer_loop(shared.clone()));
        let families = match (&sockets.v4, &sockets.v6) {
            (Some(_), Some(_)) => "v4+v6",
            (Some(_), None) => "v4",
            (None, Some(_)) => "v6",
            (None, None) => "none",
        };
        log::info!("gateway listening on udp {listen} ({families}) with {} peer(s)", config.peers.len());
        Ok(Self { shared, stack, recv_tasks: Mutex::new(recv_tasks), timer_task, listen })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.listen
    }

    /// Replaces the set of allowed peers; sessions of unchanged peers survive. Flows of removed
    /// peers are closed.
    pub fn set_peers(&self, peers: Vec<PeerConfig>) {
        let stale = self.shared.set_peers(peers);
        if !stale.is_empty() {
            self.stack.forget_clients(stale);
        }
    }

    /// Updates uplink and/or LAN bindings; only re-creates the LAN socket if `lan` changed.
    ///
    /// If the new LAN socket cannot be bound, the gateway keeps serving on the previous one and
    /// the error is returned.
    pub fn set_bindings(&self, lan: SocketBinding, uplink: SocketBinding) -> std::io::Result<()> {
        self.stack.set_uplink(uplink);
        if *self.shared.lan_binding.read().unwrap() == lan {
            return Ok(());
        }
        let mut tasks = self.recv_tasks.lock().unwrap();
        for task in tasks.iter() {
            task.abort();
        }
        let mut held_old = Some(self.shared.sockets.read().unwrap().clone());
        let mut last_err = None;
        for _ in 0..20 {
            match bind_gateway_sockets(self.shared.listen, &lan) {
                Ok((sockets, _)) => {
                    *self.shared.lan_binding.write().unwrap() = lan;
                    *self.shared.sockets.write().unwrap() = sockets.clone();
                    drop(held_old);
                    *tasks = spawn_recv_tasks(&self.shared, &sockets, &self.stack);
                    return Ok(());
                }
                Err(e) => {
                    if e.kind() == io::ErrorKind::AddrInUse && held_old.is_some() {
                        // Drop `shared`'s socket handles too so the port is freed before retrying.
                        *self.shared.sockets.write().unwrap() = DualSockets::default();
                        held_old.take();
                    }
                    last_err = Some(e);
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
        let existing = match held_old {
            Some(prev) => prev,
            None => {
                // Rebind the previous LAN binding if the old handles were dropped to retry `AddrInUse`.
                let prev_lan = self.shared.lan_binding.read().unwrap().clone();
                if let Ok((sockets, _)) = bind_gateway_sockets(self.shared.listen, &prev_lan) {
                    *self.shared.sockets.write().unwrap() = sockets.clone();
                    sockets
                } else {
                    DualSockets::default()
                }
            }
        };
        *tasks = spawn_recv_tasks(&self.shared, &existing, &self.stack);
        Err(last_err.unwrap_or_else(|| std::io::Error::other("rebind failed")))
    }

    pub fn peers(&self) -> Vec<PeerInfo> {
        let table = self.shared.peers.read().unwrap();
        table
            .by_key
            .values()
            .map(|p| {
                let (last_handshake, tx, rx, _, _) = p.tunn.lock().unwrap().stats();
                PeerInfo {
                    config: p.config.clone(),
                    endpoint: *p.endpoint.read().unwrap(),
                    last_handshake,
                    tx_bytes: tx as u64,
                    rx_bytes: rx as u64,
                }
            })
            .collect()
    }

    pub fn stack(&self) -> &NetStack {
        &self.stack
    }

    /// False once any of the engine's tasks ended unexpectedly (e.g. after a panic); the
    /// gateway then no longer serves clients and should be restarted.
    pub fn is_alive(&self) -> bool {
        let tasks = self.recv_tasks.lock().unwrap();
        !tasks.is_empty()
            && tasks.iter().all(|t| !t.is_finished())
            && !self.timer_task.is_finished()
            && self.stack.is_alive()
    }

    /// Replaces the DNS servers used for relayed queries.
    pub fn set_dns_upstreams(&self, upstreams: Vec<SocketAddr>) {
        self.stack.set_dns_upstreams(upstreams);
    }

    pub fn total_bytes(&self) -> (u64, u64) {
        (self.shared.rx_bytes.load(Ordering::Relaxed), self.shared.tx_bytes.load(Ordering::Relaxed))
    }
}

impl Drop for GatewayEngine {
    fn drop(&mut self) {
        for task in self.recv_tasks.lock().unwrap().iter() {
            task.abort();
        }
        self.timer_task.abort();
    }
}

async fn recv_loop(shared: Arc<Shared>, mut socket: Arc<UdpSocket>, stack: Arc<NetStack>, bind_addr: SocketAddr) {
    let mut buf = vec![0u8; BUF_SIZE];
    let mut out = vec![0u8; BUF_SIZE];
    loop {
        let (n, from) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOTCONN | libc::ECONNABORTED | libc::EBADF | libc::ENETDOWN | libc::EADDRNOTAVAIL)
                ) {
                    let lan = shared.lan_binding.read().unwrap().clone();
                    let dummy_addr: SocketAddr =
                        if bind_addr.is_ipv4() { "127.0.0.1:0".parse().unwrap() } else { "[::1]:0".parse().unwrap() };
                    if let Ok(placeholder) = sockopt::bind_udp(dummy_addr, &SocketBinding::Default, None) {
                        shared.set_socket(bind_addr.is_ipv6(), Arc::new(placeholder));
                    }
                    drop(socket);
                    let mut reopened = None;
                    for _ in 0..10 {
                        if let Ok(fresh) = sockopt::bind_udp(bind_addr, &lan, Some(4 << 20)) {
                            reopened = Some(Arc::new(fresh));
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    if let Some(fresh) = reopened {
                        log::info!("gateway UDP socket became defunct ({e}); reopened {bind_addr}");
                        shared.set_socket(bind_addr.is_ipv6(), fresh.clone());
                        socket = fresh;
                        continue;
                    }
                    log::error!("gateway UDP socket became defunct ({e}) and could not be reopened");
                    return;
                }
                log::debug!("gateway recv: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let datagram = &buf[..n];
        let mut cookie = [0u8; 64];
        let parsed = match shared.rate_limiter.verify_packet(Some(from.ip()), datagram, &mut cookie) {
            Ok(p) => p,
            Err(TunnResult::WriteToNetwork(reply)) => {
                send_control(&socket, reply, from);
                continue;
            }
            Err(_) => continue,
        };
        let peer = match &parsed {
            Packet::HandshakeInit(init) => {
                let Ok(half) = parse_handshake_anon(&shared.keypair.secret, &shared.keypair.public, init) else {
                    continue;
                };
                shared.peers.read().unwrap().by_key.get(&half.peer_static_public).cloned()
            }
            Packet::HandshakeResponse(p) => shared.peer_by_index(p.receiver_idx),
            Packet::PacketCookieReply(p) => shared.peer_by_index(p.receiver_idx),
            Packet::PacketData(p) => shared.peer_by_index(p.receiver_idx),
        };
        let Some(peer) = peer else {
            log::trace!("datagram from unknown peer at {from}");
            continue;
        };

        let msg_type = datagram.first().copied().unwrap_or(0);
        let mut tunn = peer.tunn.lock().unwrap();
        match tunn.decapsulate(Some(from.ip()), datagram, &mut out) {
            TunnResult::WriteToNetwork(data) => {
                let proven = super::proves_peer(msg_type, data.first().copied(), false);
                send_control(&socket, data, from);
                while let TunnResult::WriteToNetwork(data) = tunn.decapsulate(None, &[], &mut out) {
                    send_control(&socket, data, from);
                }
                drop(tunn);
                if proven {
                    peer.set_endpoint(from);
                }
            }
            TunnResult::WriteToTunnelV4(data, src) => {
                let ok = peer.allows(IpAddr::V4(src));
                let packet = data.to_vec();
                drop(tunn);
                peer.set_endpoint(from);
                if ok {
                    shared.rx_bytes.fetch_add(packet.len() as u64, Ordering::Relaxed);
                    stack.input(packet);
                } else {
                    log::debug!("dropping spoofed packet from {} (src {src})", peer.config.name);
                }
            }
            TunnResult::WriteToTunnelV6(data, src) => {
                let ok = peer.allows(IpAddr::V6(src));
                let packet = data.to_vec();
                drop(tunn);
                peer.set_endpoint(from);
                if ok {
                    shared.rx_bytes.fetch_add(packet.len() as u64, Ordering::Relaxed);
                    stack.input(packet);
                } else {
                    log::debug!("dropping spoofed packet from {} (src {src})", peer.config.name);
                }
            }
            TunnResult::Done => {
                drop(tunn);
                if super::proves_peer(msg_type, None, false) {
                    peer.set_endpoint(from);
                }
            }
            TunnResult::Err(e) => log::trace!("decapsulate from {from}: {e:?}"),
        }
    }
}

async fn timer_loop(shared: Arc<Shared>) {
    let mut out = vec![0u8; BUF_SIZE];
    let mut ticks: u64 = 0;
    let mut interval = tokio::time::interval(TIMER_TICK);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        ticks += 1;
        if ticks.is_multiple_of(4) {
            shared.rate_limiter.reset_count();
        }
        let peers: Vec<Arc<Peer>> = shared.peers.read().unwrap().by_key.values().cloned().collect();
        for peer in peers {
            let endpoint = *peer.endpoint.read().unwrap();
            let mut tunn = peer.tunn.lock().unwrap();
            match tunn.update_timers(&mut out) {
                TunnResult::WriteToNetwork(data) => {
                    if let Some(ep) = endpoint
                        && let Some(socket) = shared.socket_for(ep)
                    {
                        send_control(&socket, data, ep);
                    }
                }
                TunnResult::Err(WireGuardError::ConnectionExpired) => {}
                TunnResult::Err(e) => log::trace!("timers for {}: {e:?}", peer.config.name),
                _ => {}
            }
        }
    }
}

//! Single-peer WireGuard initiator for the client role: TUN fd <-> UDP to the gateway.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::PublicKey;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use super::{BUF_SIZE, SESSION_FRESH, TIMER_TICK, send_control};
use crate::keys::{KeyPair, random_u32};
use crate::sockopt::{self, SocketBinding};
use crate::tun::TunIo;

/// Client engine configuration.
#[derive(Clone)]
pub struct ClientConfig {
    pub keypair: KeyPair,
    pub gateway_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: SocketAddr,
    pub lan_binding: SocketBinding,
    pub keepalive: u16,
}

/// Runtime information about the tunnel.
#[derive(Debug, Clone)]
pub struct ClientInfo {
    pub endpoint: SocketAddr,
    pub last_handshake: Option<Duration>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub connected: bool,
}

struct Transport {
    socket: Arc<UdpSocket>,
    endpoint: SocketAddr,
}

struct Shared {
    tunn: Mutex<Tunn>,
    transport: RwLock<Transport>,
    binding: RwLock<SocketBinding>,
    started: Instant,
    /// Milliseconds since `started` of the last authenticated packet from the gateway.
    last_rx_ms: AtomicU64,
}

impl Shared {
    fn transport(&self) -> (Arc<UdpSocket>, SocketAddr) {
        let t = self.transport.read().unwrap();
        (t.socket.clone(), t.endpoint)
    }

    fn endpoint(&self) -> SocketAddr {
        self.transport.read().unwrap().endpoint
    }

    /// Starts a handshake (if none is in progress, or always when `force`).
    fn initiate_handshake(&self, force: bool) {
        let mut out = vec![0u8; 256];
        let (socket, endpoint) = self.transport();
        let mut tunn = self.tunn.lock().unwrap();
        if let TunnResult::WriteToNetwork(data) = tunn.format_handshake_initiation(&mut out, force) {
            send_control(&socket, data, endpoint);
        }
    }
}

fn bind_for(endpoint: SocketAddr, binding: &SocketBinding) -> io::Result<UdpSocket> {
    let local: SocketAddr =
        if endpoint.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    sockopt::bind_udp(local, binding, Some(2 << 20))
}

/// A running client tunnel.
pub struct ClientEngine<T: TunIo> {
    shared: Arc<Shared>,
    tun: Arc<T>,
    tun_task: JoinHandle<()>,
    udp_task: Mutex<JoinHandle<()>>,
    timer_task: JoinHandle<()>,
}

impl<T: TunIo> ClientEngine<T> {
    /// Starts the tunnel on the current runtime and initiates the handshake.
    pub async fn start(config: ClientConfig, tun: Arc<T>) -> io::Result<Self> {
        let socket = Arc::new(bind_for(config.endpoint, &config.lan_binding)?);
        let tunn = Tunn::new(
            config.keypair.secret.clone(),
            PublicKey::from(config.gateway_public_key),
            config.preshared_key,
            Some(config.keepalive),
            random_u32() & 0x00ff_ffff,
            None,
        );
        let shared = Arc::new(Shared {
            tunn: Mutex::new(tunn),
            transport: RwLock::new(Transport { socket: socket.clone(), endpoint: config.endpoint }),
            binding: RwLock::new(config.lan_binding.clone()),
            started: Instant::now(),
            last_rx_ms: AtomicU64::new(0),
        });
        shared.initiate_handshake(false);
        let tun_task = tokio::spawn(tun_loop(shared.clone(), tun.clone()));
        let udp_task = tokio::spawn(udp_loop(shared.clone(), socket, tun.clone()));
        let timer_task = tokio::spawn(timer_loop(shared.clone()));
        log::info!("client tunnel to {} started", config.endpoint);
        Ok(Self { shared, tun, tun_task, udp_task: Mutex::new(udp_task), timer_task })
    }

    /// Re-creates the UDP socket with a new network binding (network change).
    pub fn rebind(&self, binding: SocketBinding) -> io::Result<()> {
        let endpoint = self.shared.endpoint();
        let socket = Arc::new(bind_for(endpoint, &binding)?);
        *self.shared.binding.write().unwrap() = binding;
        self.shared.transport.write().unwrap().socket = socket.clone();
        let mut task = self.udp_task.lock().unwrap();
        task.abort();
        *task = tokio::spawn(udp_loop(self.shared.clone(), socket, self.tun.clone()));
        drop(task);
        self.shared.initiate_handshake(true);
        Ok(())
    }

    /// Points the tunnel at a new gateway address.
    pub fn set_endpoint(&self, endpoint: SocketAddr) -> io::Result<()> {
        let old = self.shared.endpoint();
        if old.is_ipv4() != endpoint.is_ipv4() {
            // Bind the new-family socket before updating `transport` so a bind failure never
            // leaves a mismatched `(socket, endpoint)` pair.
            let binding = self.shared.binding.read().unwrap().clone();
            let socket = Arc::new(bind_for(endpoint, &binding)?);
            *self.shared.transport.write().unwrap() = Transport { socket: socket.clone(), endpoint };
            let mut task = self.udp_task.lock().unwrap();
            task.abort();
            *task = tokio::spawn(udp_loop(self.shared.clone(), socket, self.tun.clone()));
            drop(task);
            self.shared.initiate_handshake(true);
            return Ok(());
        }
        self.shared.transport.write().unwrap().endpoint = endpoint;
        self.shared.initiate_handshake(true);
        Ok(())
    }

    /// False once any of the client tunnel tasks stopped (e.g. TUN closed or panicked).
    pub fn is_alive(&self) -> bool {
        !self.tun_task.is_finished() && !self.udp_task.lock().unwrap().is_finished() && !self.timer_task.is_finished()
    }

    pub fn info(&self) -> ClientInfo {
        let (last_handshake, tx, rx, _, _) = self.shared.tunn.lock().unwrap().stats();
        ClientInfo {
            endpoint: self.shared.endpoint(),
            last_handshake,
            tx_bytes: tx as u64,
            rx_bytes: rx as u64,
            connected: last_handshake.is_some_and(|d| d < SESSION_FRESH),
        }
    }

    /// Time since the last authenticated packet from the gateway.
    pub fn since_last_rx(&self) -> Option<Duration> {
        let ms = self.shared.last_rx_ms.load(Ordering::Relaxed);
        if ms == 0 {
            return None;
        }
        Some(self.shared.started.elapsed().saturating_sub(Duration::from_millis(ms)))
    }
}

impl<T: TunIo> Drop for ClientEngine<T> {
    fn drop(&mut self) {
        self.tun_task.abort();
        self.udp_task.lock().unwrap().abort();
        self.timer_task.abort();
    }
}

/// Offset of a sub-slice returned by boringtun within its output buffer.
fn offset_in(base: usize, part: &[u8]) -> usize {
    part.as_ptr() as usize - base
}

async fn tun_loop<T: TunIo>(shared: Arc<Shared>, tun: Arc<T>) {
    let mut buf = vec![0u8; 65536];
    let mut out = vec![0u8; BUF_SIZE];
    loop {
        let n = match tun.read_packet(&mut buf).await {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                log::info!("tunnel interface closed");
                return;
            }
            Err(e) => {
                log::warn!("tunnel read failed: {e}");
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
        };
        let (socket, endpoint) = shared.transport();
        let base = out.as_ptr() as usize;
        let range = {
            let mut tunn = shared.tunn.lock().unwrap();
            match tunn.encapsulate(&buf[..n], &mut out) {
                TunnResult::WriteToNetwork(data) => {
                    let len = data.len();
                    let start = offset_in(base, data);
                    Some(start..start + len)
                }
                TunnResult::Err(e) => {
                    log::trace!("encapsulate: {e:?}");
                    None
                }
                _ => None,
            }
        };
        if let Some(range) = range
            && let Err(e) = socket.send_to(&out[range], endpoint).await
        {
            log::trace!("send to gateway: {e}");
        }
    }
}

async fn udp_loop<T: TunIo>(shared: Arc<Shared>, socket: Arc<UdpSocket>, tun: Arc<T>) {
    let mut buf = vec![0u8; BUF_SIZE];
    let mut out = vec![0u8; BUF_SIZE];
    loop {
        let (n, from) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                log::debug!("client recv: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let base = out.as_ptr() as usize;
        let msg_type = buf[..n].first().copied().unwrap_or(0);
        let mut to_tun: Option<std::ops::Range<usize>> = None;
        let mut authenticated = false;
        {
            let mut tunn = shared.tunn.lock().unwrap();
            match tunn.decapsulate(Some(from.ip()), &buf[..n], &mut out) {
                TunnResult::WriteToNetwork(data) => {
                    authenticated = super::proves_peer(msg_type, data.first().copied(), false);
                    send_control(&socket, data, from);
                    while let TunnResult::WriteToNetwork(data) = tunn.decapsulate(None, &[], &mut out) {
                        send_control(&socket, data, from);
                    }
                }
                TunnResult::WriteToTunnelV4(data, _) | TunnResult::WriteToTunnelV6(data, _) => {
                    authenticated = true;
                    let len = data.len();
                    let start = offset_in(base, data);
                    to_tun = Some(start..start + len);
                }
                // A processed cookie reply also yields `Done`, but proves nothing.
                TunnResult::Done => authenticated = super::proves_peer(msg_type, None, false),
                TunnResult::Err(e) => log::trace!("decapsulate: {e:?}"),
            }
        }
        if authenticated {
            let ms = shared.started.elapsed().as_millis().max(1) as u64;
            shared.last_rx_ms.store(ms, Ordering::Relaxed);
            let mut t = shared.transport.write().unwrap();
            if Arc::ptr_eq(&t.socket, &socket) && t.endpoint != from {
                log::info!("gateway roamed to {from}");
                t.endpoint = from;
            }
        }
        if let Some(range) = to_tun
            && let Err(e) = tun.write_packet(&out[range]).await
        {
            log::debug!("tunnel write failed: {e}");
        }
    }
}

async fn timer_loop(shared: Arc<Shared>) {
    let mut out = vec![0u8; BUF_SIZE];
    let mut interval = tokio::time::interval(TIMER_TICK);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut ticks: u64 = 0;
    loop {
        interval.tick().await;
        ticks += 1;
        let (socket, endpoint) = shared.transport();
        let mut tunn = shared.tunn.lock().unwrap();
        match tunn.update_timers(&mut out) {
            TunnResult::WriteToNetwork(data) => send_control(&socket, data, endpoint),
            TunnResult::Err(WireGuardError::ConnectionExpired) => {
                // Keep trying to reach the gateway every 5 s even without traffic.
                if ticks.is_multiple_of(20)
                    && let TunnResult::WriteToNetwork(data) = tunn.format_handshake_initiation(&mut out, false)
                {
                    send_control(&socket, data, endpoint);
                }
            }
            _ => {}
        }
        // Refresh idle sessions so the status stays accurate and a vanished gateway is noticed.
        if ticks.is_multiple_of(20)
            && let (Some(age), ..) = tunn.stats()
            && age > Duration::from_secs(125)
            && let TunnResult::WriteToNetwork(data) = tunn.format_handshake_initiation(&mut out, false)
        {
            send_control(&socket, data, endpoint);
        }
    }
}

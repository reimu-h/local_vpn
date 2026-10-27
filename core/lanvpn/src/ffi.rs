//! Objects and functions exported to Kotlin and Swift.
//!
//! All long-running work happens on the shared runtime ([`crate::runtime`]); methods return
//! quickly and are safe to call from any platform thread (but not from a tokio worker).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::task::JoinHandle;

use crate::addr;
use crate::dns;
use crate::error::{LanVpnError, Result};
use crate::keys;
use crate::netstack::NetStackConfig;
use crate::pairing::client::{PairingConfirmation, PairingProgress};
use crate::pairing::server::{PairingListener, PairingServerCore};
use crate::pairing::{self, PairingTarget};
use crate::runtime::runtime;
use crate::sockopt::SocketBinding;
use crate::store::{GatewayProfile, Store};
use crate::tun::FdTun;
use crate::wg::client::{ClientConfig, ClientEngine};
use crate::wg::gateway::{GatewayConfig, GatewayEngine, PeerConfig};

// ---------------------------------------------------------------------------------------------
// Gateway

/// Options for [`Gateway::start`].
#[derive(Debug, Clone, uniffi::Record)]
pub struct GatewayOptions {
    /// Binding for the LAN-facing WireGuard socket (Android: the Wi-Fi network if it is not the
    /// default network).
    pub lan_binding: SocketBinding,
    /// Binding for outbound connections made on behalf of clients (usually `Default`).
    pub uplink_binding: SocketBinding,
    /// The uplink network's DNS servers, used for queries other than A/AAAA. Empty = the OS
    /// resolver configuration (Apple: the system resolver; Linux: `/etc/resolv.conf`), and only
    /// if that is unavailable too, public resolvers.
    pub dns_servers: Vec<String>,
    /// Per-direction TCP buffer per flow in KiB (0 = default 128, or 32 with `low_memory`).
    pub tcp_buffer_kib: u32,
    /// Maximum concurrent TCP flows (0 = default 1024, or 192 with `low_memory`).
    pub max_tcp_flows: u32,
    /// Size limits for memory-constrained processes such as the iOS packet tunnel extension.
    pub low_memory: bool,
}

/// One client as seen by the gateway.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct PeerStatus {
    pub name: String,
    pub public_key: String,
    pub address_v4: String,
    pub endpoint: Option<String>,
    pub last_handshake_secs: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub connected: bool,
}

/// Snapshot of a gateway.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct GatewayStatus {
    pub running: bool,
    pub port: u16,
    pub lan_addresses: Vec<String>,
    pub peers: Vec<PeerStatus>,
    pub active_tcp_flows: u64,
    pub active_udp_flows: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// The gateway role: lets paired clients use this device's connection.
#[derive(uniffi::Object)]
pub struct Gateway {
    store: Arc<Store>,
    engine: Mutex<Option<GatewayEngine>>,
}

fn peers_from_store(store: &Store) -> Vec<PeerConfig> {
    store
        .clients()
        .into_iter()
        .filter_map(|c| {
            Some(PeerConfig {
                public_key: keys::decode_key(&c.public_key).ok()?,
                preshared_key: keys::decode_key(&c.preshared_key).ok(),
                address_v4: c.address_v4.parse().ok()?,
                address_v6: c.address_v6.parse().ok(),
                name: c.name,
            })
        })
        .collect()
}

impl Gateway {
    fn build_config(&self, options: &GatewayOptions) -> Result<GatewayConfig> {
        let (v4net, v6net) = self.store.gateway_subnets()?;
        let mut stack = NetStackConfig::new(addr::nth_host_v4(&v4net, 1), Some(addr::nth_host_v6(&v6net, 1)));
        if options.low_memory {
            stack = stack.constrained();
        }
        stack.dns_upstreams = dns::choose_upstreams(&options.dns_servers);
        if options.tcp_buffer_kib > 0 {
            stack.tcp_buffer_size = (options.tcp_buffer_kib as usize).clamp(16, 4096) * 1024;
        }
        if options.max_tcp_flows > 0 {
            stack.max_tcp_flows = options.max_tcp_flows as usize;
        }
        Ok(GatewayConfig {
            keypair: self.store.keypair(),
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), self.store.gateway_port()),
            lan_binding: options.lan_binding.clone(),
            uplink_binding: options.uplink_binding.clone(),
            peers: peers_from_store(&self.store),
            stack,
        })
    }
}

#[uniffi::export]
impl Gateway {
    #[uniffi::constructor]
    pub fn new(store: Arc<Store>) -> Arc<Self> {
        Arc::new(Self { store, engine: Mutex::new(None) })
    }

    /// Starts serving paired clients. No-op if already running; restarts an engine that stopped
    /// working on its own.
    pub fn start(&self, options: GatewayOptions) -> Result<()> {
        let mut engine = self.engine.lock().unwrap();
        if engine.as_ref().is_some_and(GatewayEngine::is_alive) {
            return Ok(());
        }
        if let Some(dead) = engine.take() {
            let _guard = runtime().enter();
            drop(dead);
        }
        let config = self.build_config(&options)?;
        *engine = Some(runtime().block_on(GatewayEngine::start(config))?);
        Ok(())
    }

    pub fn stop(&self) {
        let engine = self.engine.lock().unwrap().take();
        if let Some(engine) = engine {
            let _guard = runtime().enter();
            drop(engine);
            log::info!("gateway stopped");
        }
    }

    /// Whether the gateway is serving clients. Turns false if it stopped working on its own;
    /// call `stop` and `start` to recover.
    pub fn is_running(&self) -> bool {
        self.engine.lock().unwrap().as_ref().is_some_and(GatewayEngine::is_alive)
    }

    /// Re-reads the approved clients from the store (after pairing or removing one). Flows of
    /// removed clients are closed.
    pub fn reload_peers(&self) -> Result<()> {
        self.store.reload()?;
        if let Some(engine) = self.engine.lock().unwrap().as_ref() {
            let _guard = runtime().enter();
            engine.set_peers(peers_from_store(&self.store));
        }
        Ok(())
    }

    /// Applies new socket bindings after a network change.
    pub fn set_bindings(&self, lan_binding: SocketBinding, uplink_binding: SocketBinding) -> Result<()> {
        if let Some(engine) = self.engine.lock().unwrap().as_ref() {
            let _guard = runtime().enter();
            engine.set_bindings(lan_binding, uplink_binding)?;
        }
        Ok(())
    }

    /// Updates the uplink's DNS servers (see [`GatewayOptions::dns_servers`]).
    pub fn set_dns_servers(&self, dns_servers: Vec<String>) {
        if let Some(engine) = self.engine.lock().unwrap().as_ref() {
            engine.set_dns_upstreams(dns::choose_upstreams(&dns_servers));
        }
    }

    pub fn status(&self) -> GatewayStatus {
        let engine = self.engine.lock().unwrap();
        let Some(engine) = engine.as_ref() else {
            return GatewayStatus { port: self.store.gateway_port(), ..Default::default() };
        };
        if !engine.is_alive() {
            log::error!("the gateway engine stopped unexpectedly");
            return GatewayStatus { port: self.store.gateway_port(), ..Default::default() };
        }
        let mut peers: Vec<PeerStatus> = engine
            .peers()
            .into_iter()
            .map(|p| PeerStatus {
                connected: p.connected(),
                name: p.config.name.clone(),
                public_key: keys::encode_key(&p.config.public_key),
                address_v4: p.config.address_v4.to_string(),
                endpoint: p.endpoint.map(|e| e.to_string()),
                last_handshake_secs: p.last_handshake.map(|d| d.as_secs()),
                rx_bytes: p.rx_bytes,
                tx_bytes: p.tx_bytes,
            })
            .collect();
        peers.sort_by(|a, b| a.name.cmp(&b.name));
        let stats = engine.stack().stats();
        let (rx, tx) = engine.total_bytes();
        GatewayStatus {
            running: true,
            port: engine.local_addr().port(),
            lan_addresses: addr::lan_ip_addresses().iter().map(|a| a.to_string()).collect(),
            peers,
            active_tcp_flows: stats.tcp_flows.load(std::sync::atomic::Ordering::Relaxed),
            active_udp_flows: stats.udp_mappings.load(std::sync::atomic::Ordering::Relaxed),
            rx_bytes: rx,
            tx_bytes: tx,
        }
    }

    /// [`Gateway::status`] as JSON (for the iOS extension → app IPC).
    pub fn status_json(&self) -> String {
        serde_json::to_string(&self.status()).unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------------------------
// Client

/// Options for [`ClientTunnel::start`].
#[derive(Debug, Clone, uniffi::Record)]
pub struct ClientTunnelOptions {
    /// Binding for the socket to the gateway (Android: the Wi-Fi network).
    pub lan_binding: SocketBinding,
    /// The fd carries 4-byte utun headers (iOS/macOS).
    pub tun_packet_info: bool,
    /// The core owns `tun_fd` and closes it on stop (Android). Otherwise it works on a dup.
    pub owns_tun_fd: bool,
}

/// Snapshot of a client tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct ClientStatus {
    pub running: bool,
    pub connected: bool,
    pub gateway_name: String,
    pub endpoint: String,
    pub last_handshake_secs: Option<u64>,
    pub last_receive_secs: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// The client role: tunnels the device's traffic to a gateway.
#[derive(uniffi::Object)]
pub struct ClientTunnel {
    engine: Mutex<Option<ClientEngine<FdTun>>>,
    gateway_name: String,
}

#[uniffi::export]
impl ClientTunnel {
    /// Starts tunnelling packets from `tun_fd` to the paired gateway `gateway_public_key`.
    ///
    /// With `owns_tun_fd`, the descriptor is closed on every error path as well as on stop.
    #[uniffi::constructor]
    pub fn start(
        store: Arc<Store>,
        gateway_public_key: String,
        tun_fd: i32,
        options: ClientTunnelOptions,
    ) -> Result<Arc<Self>> {
        // Take ownership first, so that an early return below cannot leak the TUN descriptor
        // (which would keep the VPN interface up with nobody reading it).
        let owned: OwnedFd = if options.owns_tun_fd {
            if tun_fd < 0 {
                return Err(LanVpnError::invalid("invalid tunnel file descriptor"));
            }
            // SAFETY: the caller transfers ownership of this descriptor to us.
            unsafe { OwnedFd::from_raw_fd(tun_fd) }
        } else {
            // SAFETY: duplicating a descriptor we were lent.
            let dup = unsafe { libc::dup(tun_fd) };
            if dup < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            // SAFETY: `dup` is a fresh descriptor that nothing else owns.
            unsafe { OwnedFd::from_raw_fd(dup) }
        };
        let profile = store
            .find_gateway(&gateway_public_key)
            .ok_or_else(|| LanVpnError::not_found("this gateway is not paired"))?;
        let host: IpAddr = profile.host.parse().map_err(|_| LanVpnError::state("gateway address is not an IP"))?;
        let config = ClientConfig {
            keypair: store.keypair(),
            gateway_public_key: keys::decode_key(&profile.public_key)?,
            preshared_key: keys::decode_key(&profile.preshared_key).ok(),
            endpoint: SocketAddr::new(host, profile.port),
            lan_binding: options.lan_binding.clone(),
            keepalive: crate::PERSISTENT_KEEPALIVE_SECS,
        };
        let engine = runtime().block_on(async {
            let tun = Arc::new(FdTun::new(owned.into_raw_fd(), options.tun_packet_info)?);
            ClientEngine::start(config, tun).await
        })?;
        Ok(Arc::new(Self { engine: Mutex::new(Some(engine)), gateway_name: profile.name }))
    }

    pub fn stop(&self) {
        let engine = self.engine.lock().unwrap().take();
        if let Some(engine) = engine {
            let _guard = runtime().enter();
            drop(engine);
            log::info!("client tunnel stopped");
        }
    }

    pub fn status(&self) -> ClientStatus {
        let engine = self.engine.lock().unwrap();
        let Some(engine) = engine.as_ref() else {
            return ClientStatus { gateway_name: self.gateway_name.clone(), ..Default::default() };
        };
        if !engine.is_alive() {
            log::error!("the client tunnel stopped unexpectedly");
            return ClientStatus { gateway_name: self.gateway_name.clone(), ..Default::default() };
        }
        let info = engine.info();
        ClientStatus {
            running: true,
            connected: info.connected,
            gateway_name: self.gateway_name.clone(),
            endpoint: info.endpoint.to_string(),
            last_handshake_secs: info.last_handshake.map(|d| d.as_secs()),
            last_receive_secs: engine.since_last_rx().map(|d| d.as_secs()),
            rx_bytes: info.rx_bytes,
            tx_bytes: info.tx_bytes,
        }
    }

    pub fn status_json(&self) -> String {
        serde_json::to_string(&self.status()).unwrap_or_default()
    }

    /// Points the tunnel at a new gateway address (e.g. rediscovered via Bonjour/NSD).
    pub fn set_endpoint(&self, host: String, port: u16) -> Result<()> {
        let ip: IpAddr = host.parse().map_err(|_| LanVpnError::invalid("host must be an IP address"))?;
        if let Some(engine) = self.engine.lock().unwrap().as_ref() {
            let _guard = runtime().enter();
            engine.set_endpoint(SocketAddr::new(ip, port))?;
        }
        Ok(())
    }

    /// Re-creates the socket to the gateway after a network change.
    pub fn rebind(&self, lan_binding: SocketBinding) -> Result<()> {
        if let Some(engine) = self.engine.lock().unwrap().as_ref() {
            let _guard = runtime().enter();
            engine.rebind(lan_binding)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Pairing

/// Accepts pairing requests while the gateway's "add device" screen is open.
#[derive(uniffi::Object)]
pub struct PairingServer {
    core: Arc<PairingServerCore>,
    task: Mutex<Option<JoinHandle<()>>>,
    port: u16,
}

fn bind_tcp_listener(addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    let domain = if addr.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    let _ = socket.set_reuse_address(true);
    socket.bind(&addr.into())?;
    socket.listen(128)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

fn bind_dual_stack_tcp(port: u16) -> std::io::Result<Vec<std::net::TcpListener>> {
    let v4_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    match bind_tcp_listener(v4_addr) {
        Ok(v4) => {
            let actual_port = v4.local_addr()?.port();
            let mut out = vec![v4];
            match bind_tcp_listener(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), actual_port)) {
                Ok(v6) => out.push(v6),
                Err(e) => log::warn!("IPv6 pairing listener on port {actual_port} unavailable: {e}"),
            }
            Ok(out)
        }
        Err(v4_err) => match bind_tcp_listener(v6_addr) {
            Ok(v6) => Ok(vec![v6]),
            Err(_) => Err(v4_err),
        },
    }
}

#[uniffi::export]
impl PairingServer {
    /// Listens on the gateway port (TCP, IPv4 and IPv6) of `store`.
    #[uniffi::constructor]
    pub fn start(store: Arc<Store>, listener: Arc<dyn PairingListener>) -> Result<Arc<Self>> {
        let port = store.gateway_port();
        let std_listeners = bind_dual_stack_tcp(port)?;
        let families = match std_listeners.len() {
            2 => "v4+v6",
            1 if std_listeners[0].local_addr().is_ok_and(|a| a.is_ipv6()) => "v6",
            _ => "v4",
        };
        let core = PairingServerCore::new(store, listener, port);
        let task = {
            let _guard = runtime().enter();
            let listeners = std_listeners
                .into_iter()
                .map(tokio::net::TcpListener::from_std)
                .collect::<std::io::Result<Vec<_>>>()?;
            runtime().spawn(core.clone().serve_all(listeners))
        };
        log::info!("pairing server listening on tcp {port} ({families})");
        Ok(Arc::new(Self { core, task: Mutex::new(Some(task)), port }))
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The `lanvpn://pair?...` URI to render as a QR code.
    pub fn pairing_uri(&self) -> String {
        self.core.pairing_uri()
    }

    /// Approves (`true`) or rejects a request received through `PairingListener.on_request`.
    pub fn respond(&self, request_id: u64, approve: bool) {
        self.core.respond(request_id, approve);
    }

    pub fn stop(&self) {
        if let Some(task) = self.task.lock().unwrap().take() {
            task.abort();
            log::info!("pairing server stopped");
        }
    }
}

impl Drop for PairingServer {
    fn drop(&mut self) {
        if let Some(task) = self.task.lock().unwrap().take() {
            task.abort();
        }
    }
}

/// Pairs with a gateway. `progress.on_code` receives the code to compare with the gateway; the
/// user's answer goes to `confirmation` (nothing is stored unless it is confirmed, and
/// `confirmation.cancel()` aborts the attempt at any time).
#[uniffi::export]
pub async fn pair_with_gateway(
    store: Arc<Store>,
    target: PairingTarget,
    lan_binding: SocketBinding,
    progress: Arc<dyn PairingProgress>,
    confirmation: Arc<PairingConfirmation>,
) -> Result<GatewayProfile> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    runtime().spawn(async move {
        let mut tx = tx;
        tokio::select! {
            r = pairing::client::pair(store, target, lan_binding, progress, confirmation) => { let _ = tx.send(r); }
            _ = tx.closed() => log::info!("pairing cancelled"),
        }
    });
    rx.await.unwrap_or_else(|_| Err(LanVpnError::state("pairing task ended unexpectedly")))
}

/// Parses the content of a gateway QR code.
#[uniffi::export]
pub fn parse_pairing_uri(uri: String) -> Result<PairingTarget> {
    pairing::uri::parse(&uri)
}

/// A pairing target for a manually entered address.
#[uniffi::export]
pub fn manual_pairing_target(host: String, port: u16) -> Result<PairingTarget> {
    pairing_target_for_hosts(vec![host], port)
}

/// A pairing target for one or more candidate gateway IP addresses (tried in parallel).
#[uniffi::export]
pub fn pairing_target_for_hosts(hosts: Vec<String>, port: u16) -> Result<PairingTarget> {
    let mut parsed = Vec::new();
    for raw in hosts {
        let h = raw.trim().to_string();
        if !h.is_empty() {
            h.parse::<IpAddr>().map_err(|_| LanVpnError::invalid("enter an IP address, e.g. 192.168.1.20"))?;
            if !parsed.contains(&h) {
                parsed.push(h);
            }
        }
    }
    if parsed.is_empty() {
        return Err(LanVpnError::invalid("enter an IP address, e.g. 192.168.1.20"));
    }
    Ok(PairingTarget {
        hosts: parsed,
        port: if port == 0 { crate::DEFAULT_PORT } else { port },
        gateway_public_key: None,
        token: None,
        gateway_name: None,
    })
}

// ---------------------------------------------------------------------------------------------
// Utilities

/// The utun descriptor of the running iOS packet tunnel provider, or -1.
#[uniffi::export]
pub fn find_tunnel_fd() -> i32 {
    crate::tun::find_utun_fd().unwrap_or(-1)
}

/// This device's IPv4 and IPv6 addresses on local networks.
#[uniffi::export]
pub fn lan_addresses() -> Vec<String> {
    addr::lan_ip_addresses().iter().map(|a| a.to_string()).collect()
}

/// Short fingerprint of a base64 public key, e.g. `3f2a-91bc-07de`.
#[uniffi::export]
pub fn key_fingerprint(public_key: String) -> String {
    keys::fingerprint_b64(&public_key)
}

/// Bonjour/NSD service type for gateways, e.g. `_lanvpn._tcp`.
#[uniffi::export]
pub fn bonjour_service_type() -> String {
    crate::SERVICE_TYPE.to_string()
}

/// TXT record a gateway advertises with its Bonjour/NSD service.
#[uniffi::export]
pub fn gateway_txt_record(store: Arc<Store>) -> HashMap<String, String> {
    let mut txt = HashMap::new();
    txt.insert("v".to_string(), "1".to_string());
    txt.insert("k".to_string(), keys::encode_url(&store.keypair().public_bytes()));
    txt
}

/// Whether a TXT record `k` value (from discovery) belongs to the gateway with `public_key`.
#[uniffi::export]
pub fn txt_key_matches(txt_key: String, public_key: String) -> bool {
    match (keys::decode_key(&txt_key), keys::decode_key(&public_key)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Converts a TXT `k` value to the standard base64 key, if valid.
#[uniffi::export]
pub fn txt_key_to_public_key(txt_key: String) -> Option<String> {
    keys::decode_key(&txt_key).ok().map(|k| keys::encode_key(&k))
}

#[uniffi::export]
pub fn decode_gateway_status(json: String) -> Result<GatewayStatus> {
    Ok(serde_json::from_str(&json)?)
}

#[uniffi::export]
pub fn decode_client_status(json: String) -> Result<ClientStatus> {
    Ok(serde_json::from_str(&json)?)
}

#[uniffi::export]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_target_for_hosts_dedups_and_validates() {
        let t = pairing_target_for_hosts(
            vec![" 192.168.1.5 ".into(), "2001:db8::1".into(), "192.168.1.5".into(), "".into()],
            0,
        )
        .unwrap();
        assert_eq!(t.hosts, vec!["192.168.1.5", "2001:db8::1"]);
        assert_eq!(t.port, crate::DEFAULT_PORT);
        assert!(pairing_target_for_hosts(vec!["not-an-ip".into()], 51820).is_err());
        assert!(pairing_target_for_hosts(vec![], 51820).is_err());
    }
}

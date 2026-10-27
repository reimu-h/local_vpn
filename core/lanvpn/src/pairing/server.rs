//! Gateway side of pairing.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use super::{
    ClientHello, ClientMessage, FrameReader, GatewayHello, NONCE_LEN, PROTOCOL_VERSION, PairingRequest, ServerMessage,
    WireProfile, new_nonce, noise_builder, open_json, read_frame, sas_code, sas_commitment, send_json, write_frame,
};
use crate::addr;
use crate::error::{LanVpnError, Result};
use crate::keys;
use crate::store::{ClientRecord, Store};

/// Implemented by the platform to show pairing requests to the gateway user.
///
/// Callbacks arrive on a background thread; implementations must not block.
#[uniffi::export(foreign)]
pub trait PairingListener: Send + Sync {
    /// A client wants to pair. Show `request.code` and call `PairingServer.respond`.
    fn on_request(&self, request: PairingRequest);
    /// A request finished: `client` is set when it was approved by both users and stored.
    /// `error` is set when it failed for a reason other than this user's own rejection.
    fn on_finished(&self, request_id: u64, client: Option<ClientRecord>, error: Option<String>);
}

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_CONCURRENT: usize = 16;
const MAX_CONCURRENT_PER_IP: usize = 2;

/// Accepts pairing connections and tracks pending approvals.
pub struct PairingServerCore {
    store: Arc<Store>,
    listener: Arc<dyn PairingListener>,
    pending: Mutex<HashMap<u64, oneshot::Sender<bool>>>,
    active_by_ip: Mutex<HashMap<IpAddr, usize>>,
    token: Mutex<[u8; 16]>,
    next_id: AtomicU64,
    port: u16,
}

/// Decrements the per-IP active pairing counter when a handler finishes or is aborted.
struct PeerSlotGuard {
    core: Arc<PairingServerCore>,
    ip: IpAddr,
}

impl Drop for PeerSlotGuard {
    fn drop(&mut self) {
        let mut counts = self.core.active_by_ip.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = counts.get_mut(&self.ip) {
            if *count <= 1 {
                counts.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Removes a request from the pending table however the handler ends (including abort).
struct PendingGuard<'a> {
    core: &'a PairingServerCore,
    id: u64,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.core.pending.lock().unwrap_or_else(|p| p.into_inner()).remove(&self.id);
    }
}

fn new_token() -> [u8; 16] {
    let mut t = [0u8; 16];
    keys::random_bytes(&mut t);
    t
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Canonicalizes IPv4-mapped IPv6 addresses to IPv4 so per-IP limits cannot be bypassed.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Pairing is only offered to devices on a directly connected local network (or loopback).
fn is_allowed_peer(peer: SocketAddr) -> bool {
    let ip = canonical_ip(peer.ip());
    if ip.is_loopback() {
        return true;
    }
    if let (SocketAddr::V6(s6), IpAddr::V6(v6)) = (peer, ip)
        && v6.is_unicast_link_local()
        && let Some(ifname) = addr::interface_name_from_index(s6.scope_id())
    {
        return !addr::is_non_lan_interface(&ifname);
    }
    addr::subnet_containing(ip).is_some()
}

/// How a pending request ended.
enum Outcome {
    Approved,
    RejectedHere,
    ClientCancelled,
    TimedOut,
}

impl PairingServerCore {
    pub fn new(store: Arc<Store>, listener: Arc<dyn PairingListener>, port: u16) -> Arc<Self> {
        Arc::new(Self {
            store,
            listener,
            pending: Mutex::new(HashMap::new()),
            active_by_ip: Mutex::new(HashMap::new()),
            token: Mutex::new(new_token()),
            next_id: AtomicU64::new(1),
            port,
        })
    }

    fn try_acquire_peer_slot(self: &Arc<Self>, peer: SocketAddr) -> Option<PeerSlotGuard> {
        let ip = canonical_ip(peer.ip());
        let mut counts = self.active_by_ip.lock().unwrap_or_else(|p| p.into_inner());
        let entry = counts.entry(ip).or_insert(0);
        if *entry >= MAX_CONCURRENT_PER_IP {
            return None;
        }
        *entry += 1;
        Some(PeerSlotGuard { core: self.clone(), ip })
    }

    /// The URI to show as a QR code, listing this device's current LAN addresses.
    pub fn pairing_uri(&self) -> String {
        let hosts: Vec<String> = addr::lan_ip_addresses().iter().map(|a| a.to_string()).collect();
        self.pairing_uri_for(&hosts)
    }

    pub fn pairing_uri_for(&self, hosts: &[String]) -> String {
        let token = *self.token.lock().unwrap();
        let kp = self.store.keypair();
        super::uri::encode(&self.store.device_name(), &kp.public_bytes(), hosts, self.port, &token)
    }

    /// Approves or rejects a pending request.
    pub fn respond(&self, id: u64, approve: bool) {
        if let Some(tx) = self.pending.lock().unwrap().remove(&id) {
            let _ = tx.send(approve);
        }
    }

    /// Accept loop across all listeners; runs until the task is aborted.
    pub async fn serve_all(self: Arc<Self>, listeners: Vec<TcpListener>) {
        let mut loops = JoinSet::new();
        for listener in listeners {
            loops.spawn(self.clone().serve(listener));
        }
        while loops.join_next().await.is_some() {}
    }

    /// Accept loop; runs until the task is aborted. Aborting it also aborts every request in
    /// flight (they live in the loop's `JoinSet`), so no callback fires after a stop.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        let mut handlers = JoinSet::new();
        loop {
            while handlers.try_join_next().is_some() {}
            let (stream, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    log::warn!("pairing accept failed: {e}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            if !is_allowed_peer(peer) {
                log::info!("ignoring pairing connection from non-local address {}", peer.ip());
                continue;
            }
            if handlers.len() >= MAX_CONCURRENT {
                log::debug!("ignoring pairing connection from {peer}: too many concurrent requests");
                continue;
            }
            let Some(slot_guard) = self.try_acquire_peer_slot(peer) else {
                log::debug!("ignoring pairing connection from {peer}: per-IP pairing limit reached");
                continue;
            };
            let this = self.clone();
            handlers.spawn(async move {
                let _slot_guard = slot_guard;
                if let Err(e) = this.handle(stream, peer).await {
                    log::info!("pairing with {peer} failed: {e}");
                }
            });
        }
    }

    async fn handle(self: Arc<Self>, mut stream: TcpStream, peer: SocketAddr) -> Result<()> {
        let _ = stream.set_nodelay(true);
        let secret = self.store.keypair().secret_bytes();
        let mut hs = noise_builder(&secret)?.build_responder()?;
        let gateway_nonce = new_nonce();
        let gateway_hello = serde_json::to_vec(&GatewayHello {
            v: PROTOCOL_VERSION,
            commit: keys::encode_url(&sas_commitment(&gateway_nonce)),
        })?;
        let mut buf = vec![0u8; 1024];
        let mut payload = vec![0u8; 65535];

        let handshake = async {
            let m1 = read_frame(&mut stream).await?;
            hs.read_message(&m1, &mut payload)?;
            let n = hs.write_message(&gateway_hello, &mut buf)?;
            write_frame(&mut stream, &buf[..n]).await?;
            let m3 = read_frame(&mut stream).await?;
            let n = hs.read_message(&m3, &mut payload)?;
            let hello: ClientHello = serde_json::from_slice(&payload[..n])
                .map_err(|_| LanVpnError::pairing("unsupported or malformed client hello"))?;
            Ok::<_, LanVpnError>(hello)
        };
        let hello = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await??;
        let client_key: [u8; 32] = hs
            .get_remote_static()
            .and_then(|k| k.try_into().ok())
            .ok_or_else(|| LanVpnError::pairing("client did not send its key"))?;
        let code = sas_code(hs.get_handshake_hash(), &gateway_nonce);
        let mut transport = hs.into_transport_mode()?;

        if hello.v != PROTOCOL_VERSION {
            let reason = format!("unsupported protocol version {}", hello.v);
            send_json(&mut stream, &mut transport, &ServerMessage::Rejected { reason: reason.clone() }).await?;
            return Err(LanVpnError::pairing(reason));
        }
        if !keys::decode_url(&hello.nonce).is_ok_and(|n| n.len() == NONCE_LEN) {
            return Err(LanVpnError::pairing("client nonce missing"));
        }
        send_json(&mut stream, &mut transport, &ServerMessage::Reveal { nonce: keys::encode_url(&gateway_nonce) })
            .await?;

        let via_qr = hello
            .token
            .as_deref()
            .and_then(|t| keys::decode_url(t).ok())
            .is_some_and(|t| constant_time_eq(&t, &*self.token.lock().unwrap()));
        send_json(&mut stream, &mut transport, &ServerMessage::Pending).await?;

        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        let _pending = PendingGuard { core: &self, id };
        let cleaned_name: String = hello.name.trim().chars().filter(|c| !c.is_control()).take(64).collect();
        let request = PairingRequest {
            id,
            client_name: if cleaned_name.is_empty() { "Device".to_string() } else { cleaned_name },
            client_public_key: keys::encode_key(&client_key),
            client_fingerprint: keys::fingerprint(&client_key),
            code,
            via_qr,
            remote_address: peer.ip().to_string(),
        };
        log::info!("pairing request {id} from {} ({}) at {peer}", request.client_name, hello.platform);
        self.listener.on_request(request.clone());

        let (rd, mut wr) = stream.into_split();
        let mut frames = FrameReader::spawn(rd);
        let outcome = Self::await_confirmations(rx, &mut frames, &mut transport).await;

        let reason = match outcome {
            Outcome::Approved => None,
            Outcome::RejectedHere => Some(("rejected on the gateway", None)),
            Outcome::ClientCancelled => Some(("cancelled on the other device", Some("cancelled on the other device"))),
            Outcome::TimedOut => Some(("timed out", Some("timed out waiting for approval"))),
        };
        if let Some((wire_reason, ui_error)) = reason {
            let _ = send_json(&mut wr, &mut transport, &ServerMessage::Rejected { reason: wire_reason.into() }).await;
            self.listener.on_finished(id, None, ui_error.map(str::to_string));
            return Ok(());
        }

        let result: Result<ClientRecord> = async {
            let (record, previous) = self.store.add_client_with_previous(&request.client_name, &client_key)?;
            let (v4net, v6net) = match self.store.gateway_subnets() {
                Ok(nets) => nets,
                Err(e) => {
                    let _ = self.store.restore_client(&client_key, previous);
                    return Err(e);
                }
            };
            let profile = WireProfile {
                name: self.store.device_name(),
                client_address_v4: record.address_v4.clone(),
                client_address_v6: record.address_v6.clone(),
                gateway_address_v4: addr::nth_host_v4(&v4net, 1).to_string(),
                gateway_address_v6: addr::nth_host_v6(&v6net, 1).to_string(),
                subnet_v4: v4net.to_string(),
                subnet_v6: v6net.to_string(),
                mtu: crate::DEFAULT_MTU,
                port: self.store.gateway_port(),
                preshared_key: record.preshared_key.clone(),
            };
            if let Err(e) = send_json(&mut wr, &mut transport, &ServerMessage::Approved { profile }).await {
                // The client did not receive the credentials, so revert any store mutation to keep
                // disk state and UI consistent.
                let _ = self.store.restore_client(&client_key, previous);
                return Err(e);
            }
            Ok(record)
        }
        .await;
        match result {
            Ok(record) => {
                if via_qr {
                    *self.token.lock().unwrap() = new_token();
                }
                log::info!("paired with {} ({})", record.name, keys::fingerprint_b64(&record.public_key));
                self.listener.on_finished(id, Some(record), None);
                Ok(())
            }
            Err(e) => {
                self.listener.on_finished(id, None, Some(e.to_string()));
                Err(e)
            }
        }
    }

    /// Waits until the gateway user approved *and* the client user confirmed the code, or until
    /// either side declines, the client disconnects, or the request times out.
    async fn await_confirmations(
        rx: oneshot::Receiver<bool>,
        frames: &mut FrameReader,
        transport: &mut snow::TransportState,
    ) -> Outcome {
        let deadline = tokio::time::Instant::now() + APPROVAL_TIMEOUT;
        let mut decision: Option<oneshot::Receiver<bool>> = Some(rx);
        let mut approved_here = false;
        let mut confirmed_there = false;
        loop {
            if approved_here && confirmed_there {
                return Outcome::Approved;
            }
            tokio::select! {
                // Client messages first: a cancellation (hang-up) that already arrived must win
                // over an approval given at the same moment.
                biased;
                frame = frames.recv() => match frame.map(|f| open_json::<ClientMessage>(transport, &f)) {
                    Some(Ok(ClientMessage::Confirmed)) => confirmed_there = true,
                    // Hung up, cancelled, or sent garbage.
                    _ => return Outcome::ClientCancelled,
                },
                d = async { decision.as_mut().expect("guarded by the select condition").await }, if decision.is_some() => {
                    decision = None;
                    if d.unwrap_or(false) {
                        approved_here = true;
                    } else {
                        return Outcome::RejectedHere;
                    }
                }
                _ = tokio::time::sleep_until(deadline) => return Outcome::TimedOut,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoopListener;

    impl PairingListener for NoopListener {
        fn on_request(&self, _request: PairingRequest) {}
        fn on_finished(&self, _request_id: u64, _client: Option<ClientRecord>, _error: Option<String>) {}
    }

    #[test]
    fn per_ip_slot_limit_prevents_starvation() {
        let dir = std::env::temp_dir().join(format!("lanvpn-slots-{}", keys::random_u64()));
        let store = Store::open_dir(&dir, "gw").unwrap();
        let core = PairingServerCore::new(store, Arc::new(NoopListener), 51820);
        let peer_a: SocketAddr = "192.168.1.10:12345".parse().unwrap();
        let peer_a_mapped: SocketAddr = "[::ffff:192.168.1.10]:12346".parse().unwrap();
        let peer_b: SocketAddr = "192.168.1.11:12347".parse().unwrap();

        let g1 = core.try_acquire_peer_slot(peer_a).expect("first slot");
        let g2 = core.try_acquire_peer_slot(peer_a_mapped).expect("second slot");
        assert!(core.try_acquire_peer_slot(peer_a).is_none(), "third slot for same IP must be rejected");
        let _gb = core.try_acquire_peer_slot(peer_b).expect("different IP must still succeed");

        drop(g1);
        let _g3 = core.try_acquire_peer_slot(peer_a).expect("slot freed after drop");
        drop(g2);
        let _ = std::fs::remove_dir_all(dir);
    }
}

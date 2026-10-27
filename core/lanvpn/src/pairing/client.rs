//! Client side of pairing.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinSet;

use super::{
    ClientHello, ClientMessage, FrameReader, GatewayHello, NONCE_LEN, PROTOCOL_VERSION, PairingTarget, ServerMessage,
    new_nonce, noise_builder, open_json, platform_name, read_frame, recv_json, sas_code, sas_commitment, send_json,
    write_frame,
};
use crate::error::{LanVpnError, Result};
use crate::keys;
use crate::sockopt::{self, SocketBinding};
use crate::store::{GatewayProfile, Store};

/// Implemented by the platform to display the verification code while waiting for approval.
#[uniffi::export(foreign)]
pub trait PairingProgress: Send + Sync {
    /// Show `code` and ask the user whether the gateway shows the same one; report the answer
    /// through the [`PairingConfirmation`] passed to the pairing call.
    fn on_code(&self, code: String);
}

/// The client user's answer to "does the gateway show the same code?".
///
/// Create one per pairing attempt. Nothing is stored unless [`PairingConfirmation::confirm`] is
/// called; [`PairingConfirmation::cancel`] ends the attempt at any time.
#[derive(uniffi::Object)]
pub struct PairingConfirmation {
    answer: watch::Sender<Option<bool>>,
}

impl Default for PairingConfirmation {
    fn default() -> Self {
        Self { answer: watch::Sender::new(None) }
    }
}

#[uniffi::export]
impl PairingConfirmation {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Both screens show the same code.
    pub fn confirm(&self) {
        self.answer.send_if_modified(|a| {
            if a.is_none() {
                *a = Some(true);
                return true;
            }
            false
        });
    }

    /// The codes differ, or the user gave up. Also aborts after `confirm`, as long as the
    /// gateway's approval has not arrived yet.
    pub fn cancel(&self) {
        self.answer.send_if_modified(|a| {
            if *a != Some(false) {
                *a = Some(false);
                return true;
            }
            false
        });
    }
}

impl PairingConfirmation {
    /// Waits for the user's first answer.
    pub async fn wait(&self) -> bool {
        let mut rx = self.answer.subscribe();
        match rx.wait_for(Option::is_some).await {
            Ok(answer) => answer.unwrap_or(false),
            Err(_) => false,
        }
    }

    /// Resolves once the user cancels (before or after confirming).
    async fn cancelled(&self) {
        let mut rx = self.answer.subscribe();
        let _ = rx.wait_for(|a| *a == Some(false)).await;
    }
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(150);

/// Connects to all candidate addresses at once and keeps the first that answers.
async fn connect_first(addrs: &[SocketAddr], binding: &SocketBinding) -> Result<TcpStream> {
    let mut set = JoinSet::new();
    for addr in addrs.iter().copied() {
        let binding = binding.clone();
        set.spawn(async move { sockopt::tcp_connect(addr, &binding, CONNECT_TIMEOUT).await });
    }
    let mut last_err: Option<std::io::Error> = None;
    while let Some(res) = set.join_next().await {
        match res {
            Ok(Ok(stream)) => {
                set.abort_all();
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {}
        }
    }
    Err(match last_err {
        Some(e) => LanVpnError::pairing(format!("cannot reach the gateway: {e}")),
        None => LanVpnError::pairing("cannot reach the gateway"),
    })
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Pairs with a gateway and stores the resulting profile once both users confirmed.
pub async fn pair(
    store: Arc<Store>,
    target: PairingTarget,
    binding: SocketBinding,
    progress: Arc<dyn PairingProgress>,
    confirmation: Arc<PairingConfirmation>,
) -> Result<GatewayProfile> {
    tokio::select! {
        r = pair_inner(store, target, binding, progress, confirmation.clone()) => r,
        _ = confirmation.cancelled() => Err(LanVpnError::Cancelled),
    }
}

async fn pair_inner(
    store: Arc<Store>,
    target: PairingTarget,
    binding: SocketBinding,
    progress: Arc<dyn PairingProgress>,
    confirmation: Arc<PairingConfirmation>,
) -> Result<GatewayProfile> {
    let addrs: Vec<SocketAddr> = target
        .hosts
        .iter()
        .filter_map(|h| h.trim().parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, target.port))
        .collect();
    if addrs.is_empty() {
        return Err(LanVpnError::invalid("no valid gateway address"));
    }
    let expected_key = target.gateway_public_key.as_deref().map(keys::decode_key).transpose()?;

    let mut stream = connect_first(&addrs, &binding).await?;
    let host = canonical(stream.peer_addr()?.ip());
    let _ = stream.set_nodelay(true);

    let secret = store.keypair().secret_bytes();
    let mut hs = noise_builder(&secret)?.build_initiator()?;
    let mut buf = vec![0u8; 65535];
    let mut payload = vec![0u8; 65535];
    let hello = ClientHello {
        v: PROTOCOL_VERSION,
        name: store.device_name(),
        token: target.token.clone(),
        platform: platform_name().to_string(),
        nonce: keys::encode_url(&new_nonce()),
    };

    let (gateway_key, commitment) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let n = hs.write_message(&[], &mut buf)?;
        write_frame(&mut stream, &buf[..n]).await?;
        let m2 = read_frame(&mut stream).await?;
        let n = hs
            .read_message(&m2, &mut payload)
            .map_err(|_| LanVpnError::pairing("the gateway runs an incompatible version"))?;
        let key: [u8; 32] = hs
            .get_remote_static()
            .and_then(|k| k.try_into().ok())
            .ok_or_else(|| LanVpnError::pairing("gateway did not send its key"))?;
        if let Some(expected) = expected_key
            && expected != key
        {
            return Err(LanVpnError::pairing("the gateway's identity does not match the QR code"));
        }
        let gateway_hello: GatewayHello = serde_json::from_slice(&payload[..n])
            .map_err(|_| LanVpnError::pairing("the gateway runs an incompatible version"))?;
        if gateway_hello.v != PROTOCOL_VERSION {
            return Err(LanVpnError::pairing("the gateway runs an incompatible version"));
        }
        let commitment: [u8; 32] = keys::decode_url(&gateway_hello.commit)
            .ok()
            .and_then(|c| c.try_into().ok())
            .ok_or_else(|| LanVpnError::pairing("malformed gateway hello"))?;
        let n = hs.write_message(&serde_json::to_vec(&hello)?, &mut buf)?;
        write_frame(&mut stream, &buf[..n]).await?;
        Ok::<_, LanVpnError>((key, commitment))
    })
    .await??;

    let handshake_hash = hs.get_handshake_hash().to_vec();
    let mut transport = hs.into_transport_mode()?;

    // The gateway opens its commitment first; only then is the code known to anyone.
    let first: ServerMessage =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, recv_json(&mut stream, &mut transport)).await??;
    let gateway_nonce = match first {
        ServerMessage::Reveal { nonce } => keys::decode_url(&nonce)
            .ok()
            .filter(|n| n.len() == NONCE_LEN && sas_commitment(n) == commitment)
            .ok_or_else(|| LanVpnError::pairing("the gateway failed verification"))?,
        ServerMessage::Rejected { reason } => {
            log::info!("pairing rejected: {reason}");
            return Err(LanVpnError::Rejected);
        }
        _ => return Err(LanVpnError::pairing("unexpected message from the gateway")),
    };
    progress.on_code(sas_code(&handshake_hash, &gateway_nonce));

    let (rd, mut wr) = stream.into_split();
    let mut frames = FrameReader::spawn(rd);
    let deadline = tokio::time::Instant::now() + APPROVAL_TIMEOUT;
    let mut confirmed = false;
    loop {
        tokio::select! {
            ok = confirmation.wait(), if !confirmed => {
                if !ok {
                    return Err(LanVpnError::Cancelled);
                }
                send_json(&mut wr, &mut transport, &ClientMessage::Confirmed).await?;
                confirmed = true;
            }
            frame = frames.recv() => {
                let Some(frame) = frame else {
                    return Err(LanVpnError::pairing("the gateway closed the connection"));
                };
                match open_json::<ServerMessage>(&mut transport, &frame)? {
                    ServerMessage::Pending => {}
                    ServerMessage::Rejected { reason } => {
                        log::info!("pairing rejected: {reason}");
                        return Err(LanVpnError::Rejected);
                    }
                    ServerMessage::Approved { profile } if confirmed => {
                        let gp = GatewayProfile {
                            name: profile.name,
                            public_key: keys::encode_key(&gateway_key),
                            host: host.to_string(),
                            port: profile.port,
                            client_address_v4: profile.client_address_v4,
                            client_address_v6: profile.client_address_v6,
                            gateway_address_v4: profile.gateway_address_v4,
                            gateway_address_v6: profile.gateway_address_v6,
                            subnet_v4: profile.subnet_v4,
                            subnet_v6: profile.subnet_v6,
                            mtu: profile.mtu,
                            preshared_key: profile.preshared_key,
                            paired_at_unix: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
                        };
                        store.upsert_gateway(gp.clone())?;
                        log::info!("paired with gateway {} at {}", gp.name, gp.host);
                        return Ok(gp);
                    }
                    _ => return Err(LanVpnError::pairing("unexpected message from the gateway")),
                }
            }
            _ = tokio::time::sleep_until(deadline) => return Err(LanVpnError::Timeout),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    struct RecordingProgress(AtomicBool);

    impl PairingProgress for RecordingProgress {
        fn on_code(&self, _code: String) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// A gateway whose reveal does not open the commitment it sent in message 2.
    async fn inconsistent_gateway(listener: tokio::net::TcpListener) {
        let (mut s, _) = listener.accept().await.unwrap();
        let secret = crate::keys::KeyPair::generate().secret_bytes();
        let mut hs = noise_builder(&secret).unwrap().build_responder().unwrap();
        let (mut buf, mut payload) = (vec![0u8; 65535], vec![0u8; 65535]);
        let m1 = read_frame(&mut s).await.unwrap();
        hs.read_message(&m1, &mut payload).unwrap();
        let hello = GatewayHello { v: PROTOCOL_VERSION, commit: keys::encode_url(&sas_commitment(&[1; NONCE_LEN])) };
        let n = hs.write_message(&serde_json::to_vec(&hello).unwrap(), &mut buf).unwrap();
        write_frame(&mut s, &buf[..n]).await.unwrap();
        let m3 = read_frame(&mut s).await.unwrap();
        hs.read_message(&m3, &mut payload).unwrap();
        let mut transport = hs.into_transport_mode().unwrap();
        let reveal = ServerMessage::Reveal { nonce: keys::encode_url(&[2; NONCE_LEN]) };
        send_json(&mut s, &mut transport, &reveal).await.unwrap();
        let _ = read_frame(&mut s).await;
    }

    #[tokio::test]
    async fn refuses_a_reveal_that_does_not_open_the_commitment() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(inconsistent_gateway(listener));
        let dir = std::env::temp_dir().join(format!("lanvpn-reveal-{}", keys::random_u64()));
        let store = Store::open_dir(&dir, "client").unwrap();
        let target = PairingTarget {
            hosts: vec!["127.0.0.1".into()],
            port,
            gateway_public_key: None,
            token: None,
            gateway_name: None,
        };
        let progress = Arc::new(RecordingProgress(AtomicBool::new(false)));
        let confirmation = PairingConfirmation::new();
        confirmation.confirm();
        let err =
            pair(store.clone(), target, SocketBinding::Default, progress.clone(), confirmation).await.unwrap_err();
        assert!(err.to_string().contains("verification"), "{err}");
        assert!(!progress.0.load(Ordering::SeqCst), "no code may be shown");
        assert!(store.gateways().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}

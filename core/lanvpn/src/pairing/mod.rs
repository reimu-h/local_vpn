//! LAN pairing between a client and a gateway.
//!
//! Transport: TCP on the gateway's port (same number as its WireGuard UDP port), frames of
//! `u16 length || noise message`. Security: `Noise_XX_25519_ChaChaPoly_BLAKE2s` using each
//! device's WireGuard static key, so after the handshake both sides know the peer's WireGuard
//! public key.
//!
//! A 6-digit short authentication string (SAS) is shown on both screens. It is derived from the
//! handshake hash *and* a gateway nonce that the gateway commits to in handshake message 2 and
//! only reveals after the client's last handshake message (which carries a fresh client nonce).
//! Neither side can therefore choose its handshake contributions with knowledge of the final code
//! (commit-then-reveal, as in Bluetooth LE numeric comparison).
//!
//! Both users confirm: the gateway user approves the request and the client user confirms that
//! the codes match; the gateway only stores the client, and the client only stores the gateway,
//! when both confirmations happened. A QR code additionally pins the gateway's key and carries a
//! one-time token, so a scanned pairing is marked as verified.

pub mod client;
pub mod server;
pub mod uri;

use std::io;

use blake2::{Blake2s256, Digest};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use snow::TransportState;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{LanVpnError, Result};

pub(crate) const NOISE_PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
pub(crate) const PROLOGUE: &[u8] = b"lanvpn-pairing-v2";
pub(crate) const PROTOCOL_VERSION: u32 = 2;
pub(crate) const NONCE_LEN: usize = 32;
const MAX_FRAME: usize = 65535;

/// A pairing request waiting for the gateway user's decision.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PairingRequest {
    pub id: u64,
    pub client_name: String,
    pub client_public_key: String,
    pub client_fingerprint: String,
    /// The code both screens must show, e.g. "042 917".
    pub code: String,
    /// The client scanned this gateway's current QR code.
    pub via_qr: bool,
    pub remote_address: String,
}

/// Where and how to reach a gateway for pairing.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PairingTarget {
    /// Candidate IP addresses, tried in parallel.
    pub hosts: Vec<String>,
    pub port: u16,
    /// Expected gateway key (from a QR code); pairing fails if the gateway presents another.
    pub gateway_public_key: Option<String>,
    /// One-time token from the QR code.
    pub token: Option<String>,
    pub gateway_name: Option<String>,
}

/// Payload of handshake message 2 (gateway → client).
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct GatewayHello {
    pub v: u32,
    /// `sas_commitment(gateway_nonce)`, base64url.
    pub commit: String,
}

/// Payload of handshake message 3 (client → gateway).
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ClientHello {
    pub v: u32,
    pub name: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub platform: String,
    /// Fresh random client nonce, base64url. Mixed into the handshake hash.
    pub nonce: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct WireProfile {
    pub name: String,
    pub client_address_v4: String,
    pub client_address_v6: String,
    pub gateway_address_v4: String,
    pub gateway_address_v6: String,
    pub subnet_v4: String,
    pub subnet_v6: String,
    pub mtu: u16,
    pub port: u16,
    pub preshared_key: String,
}

/// Messages from the gateway after the handshake.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum ServerMessage {
    /// Opens the commitment from handshake message 2; always the first message.
    Reveal {
        nonce: String,
    },
    Pending,
    Approved {
        profile: WireProfile,
    },
    Rejected {
        reason: String,
    },
}

/// Messages from the client after the handshake.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum ClientMessage {
    /// The client user confirmed that both screens show the same code.
    Confirmed,
}

/// Commitment to the gateway nonce sent in handshake message 2.
pub(crate) fn sas_commitment(gateway_nonce: &[u8]) -> [u8; 32] {
    Blake2s256::new_with_prefix(b"lanvpn-sas-commit-v2").chain_update(gateway_nonce).finalize().into()
}

/// The short authentication string for a finished handshake and the revealed gateway nonce.
pub fn sas_code(handshake_hash: &[u8], gateway_nonce: &[u8]) -> String {
    let digest = Blake2s256::new_with_prefix(b"lanvpn-sas-v2")
        .chain_update(handshake_hash)
        .chain_update(gateway_nonce)
        .finalize();
    let n = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{:03} {:03}", n / 1000, n % 1000)
}

pub(crate) fn new_nonce() -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    crate::keys::random_bytes(&mut n);
    n
}

pub(crate) fn noise_builder<'a>(secret: &'a [u8; 32]) -> Result<snow::Builder<'a>> {
    let params: snow::params::NoiseParams =
        NOISE_PARAMS.parse().map_err(|_| LanVpnError::pairing("bad noise params"))?;
    Ok(snow::Builder::new(params).local_private_key(secret)?.prologue(PROLOGUE)?)
}

pub(crate) fn platform_name() -> &'static str {
    if cfg!(target_os = "android") {
        "android"
    } else if cfg!(target_os = "ios") {
        "ios"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        "other"
    }
}

pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> io::Result<()> {
    if data.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame too large"));
    }
    let mut frame = Vec::with_capacity(2 + data.len());
    frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
    frame.extend_from_slice(data);
    w.write_all(&frame).await?;
    w.flush().await
}

pub(crate) async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    r.read_exact(&mut len).await?;
    let len = u16::from_be_bytes(len) as usize;
    let mut data = vec![0u8; len];
    r.read_exact(&mut data).await?;
    Ok(data)
}

pub(crate) fn seal_json<T: Serialize>(transport: &mut TransportState, msg: &T) -> Result<Vec<u8>> {
    let plain = serde_json::to_vec(msg)?;
    let mut buf = vec![0u8; plain.len() + 64];
    let n = transport.write_message(&plain, &mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

pub(crate) fn open_json<T: DeserializeOwned>(transport: &mut TransportState, frame: &[u8]) -> Result<T> {
    let mut buf = vec![0u8; frame.len()];
    let n = transport.read_message(frame, &mut buf)?;
    Ok(serde_json::from_slice(&buf[..n])?)
}

pub(crate) async fn send_json<W: AsyncWrite + Unpin, T: Serialize>(
    w: &mut W,
    transport: &mut TransportState,
    msg: &T,
) -> Result<()> {
    let frame = seal_json(transport, msg)?;
    write_frame(w, &frame).await?;
    Ok(())
}

pub(crate) async fn recv_json<R: AsyncRead + Unpin, T: DeserializeOwned>(
    r: &mut R,
    transport: &mut TransportState,
) -> Result<T> {
    let frame = read_frame(r).await?;
    open_json(transport, &frame)
}

/// Frames read by a background task, so callers can `select!` on incoming frames without losing
/// partially read data (`read_exact` is not cancellation safe). The task stops when this is
/// dropped.
pub(crate) struct FrameReader {
    rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    task: tokio::task::JoinHandle<()>,
}

impl FrameReader {
    pub fn spawn<R: AsyncRead + Unpin + Send + 'static>(mut r: R) -> Self {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let task = tokio::spawn(async move {
            while let Ok(frame) = read_frame(&mut r).await {
                if tx.send(frame).await.is_err() {
                    break;
                }
            }
        });
        Self { rx, task }
    }

    /// The next frame, or `None` once the peer closed the connection (or it failed).
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }
}

impl Drop for FrameReader {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sas_format() {
        let code = sas_code(&[1, 2, 3], &[9; NONCE_LEN]);
        assert_eq!(code.len(), 7);
        assert_eq!(&code[3..4], " ");
        assert!(code.chars().filter(|c| *c != ' ').all(|c| c.is_ascii_digit()));
        assert_eq!(code, sas_code(&[1, 2, 3], &[9; NONCE_LEN]));
        assert_ne!(code, sas_code(&[1, 2, 4], &[9; NONCE_LEN]));
    }

    #[test]
    fn sas_depends_on_the_revealed_nonce() {
        let h = [7u8; 32];
        let codes: std::collections::HashSet<String> = (0..64u8).map(|i| sas_code(&h, &[i; NONCE_LEN])).collect();
        assert!(codes.len() > 60, "the gateway nonce must influence the code");
        assert_ne!(sas_commitment(&[1; NONCE_LEN]), sas_commitment(&[2; NONCE_LEN]));
    }
}

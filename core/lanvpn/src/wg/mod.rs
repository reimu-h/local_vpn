//! WireGuard engines built on boringtun's `noise::Tunn` state machine.

pub mod client;
pub mod gateway;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;

/// Size of scratch buffers: the largest UDP datagram plus WireGuard overhead.
pub(crate) const BUF_SIZE: usize = 65536 + 256;

/// boringtun expects `update_timers` to be called about every 250 ms.
pub(crate) const TIMER_TICK: Duration = Duration::from_millis(250);

/// A session is considered up if the last handshake is younger than this (REJECT_AFTER_TIME).
pub(crate) const SESSION_FRESH: Duration = Duration::from_secs(180);

/// WireGuard message types (first byte of every datagram).
pub(crate) const MSG_HANDSHAKE_INIT: u8 = 1;
pub(crate) const MSG_HANDSHAKE_RESPONSE: u8 = 2;
pub(crate) const MSG_COOKIE_REPLY: u8 = 3;
pub(crate) const MSG_DATA: u8 = 4;

/// Whether a `decapsulate` result proves that the datagram came from the authenticated peer, so
/// its source address may become the peer's endpoint (roaming).
///
/// Cookie replies are never proof: boringtun emits them for any handshake message with a valid
/// mac1 while under load, and accepts incoming ones that are only bound to the last mac1 sent.
pub(crate) fn proves_peer(input_type: u8, output_type: Option<u8>, decrypted: bool) -> bool {
    match input_type {
        // Data (including keepalives) is authenticated by the session AEAD.
        MSG_DATA => decrypted || output_type != Some(MSG_COOKIE_REPLY),
        // A valid initiation (gateway) or response (client) yields a handshake response or a
        // keepalive; a cookie reply means it was only mac1-checked.
        MSG_HANDSHAKE_INIT => output_type == Some(MSG_HANDSHAKE_RESPONSE),
        MSG_HANDSHAKE_RESPONSE => matches!(output_type, Some(MSG_DATA) | None),
        _ => false,
    }
}

/// Control datagrams waiting for a writable socket; beyond this they are dropped (WireGuard
/// retransmits handshakes and keepalives on its own).
const MAX_DEFERRED_SENDS: usize = 64;
static DEFERRED_SENDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Sends a control datagram (handshake, cookie, keepalive). A freshly created tokio socket
/// reports `WouldBlock` until the reactor has seen its first writability event, so fall back to
/// an asynchronous send instead of dropping the datagram (up to [`MAX_DEFERRED_SENDS`] at once).
pub(crate) fn send_control(socket: &Arc<UdpSocket>, data: &[u8], dst: SocketAddr) {
    use std::sync::atomic::Ordering;
    match socket.try_send_to(data, dst) {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            if DEFERRED_SENDS.fetch_add(1, Ordering::Relaxed) >= MAX_DEFERRED_SENDS {
                DEFERRED_SENDS.fetch_sub(1, Ordering::Relaxed);
                return;
            }
            let socket = socket.clone();
            let data = data.to_vec();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(1), socket.send_to(&data, dst)).await;
                DEFERRED_SENDS.fetch_sub(1, Ordering::Relaxed);
            });
        }
        _ => {}
    }
}

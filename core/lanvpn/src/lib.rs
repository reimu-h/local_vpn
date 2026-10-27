//! LAN VPN core library.
//!
//! The same Rust code runs on Android (as a `cdylib` loaded through JNA) and on iOS (as a
//! `staticlib` linked into the app and its packet-tunnel extension). Bindings for Kotlin and
//! Swift are generated with UniFFI from the `#[uniffi::export]` items in [`ffi`], [`store`],
//! [`logging`] and [`pairing`].
//!
//! Roles:
//! * **Gateway** ([`wg::gateway`] + [`netstack`]): accepts WireGuard peers on the LAN, terminates
//!   their TCP/UDP/ICMP flows in a userspace TCP/IP stack (smoltcp) and re-originates them from
//!   ordinary OS sockets, i.e. a userspace NAT. No root/VPN permission is needed for this role.
//! * **Client** ([`wg::client`]): takes the platform VPN TUN file descriptor and tunnels every
//!   packet to the gateway with WireGuard (boringtun).
//! * **Pairing** ([`pairing`]): a Noise_XX handshake over TCP on the LAN that exchanges WireGuard
//!   public keys, with a short authentication string that the user compares on both screens and
//!   an explicit approval on the gateway.

uniffi::setup_scaffolding!();

pub mod addr;
pub mod dns;
pub mod dnssd;
pub mod error;
pub mod ffi;
pub mod keys;
pub mod logging;
pub mod netstack;
pub mod packet;
pub mod pairing;
pub mod routes;
pub mod runtime;
pub mod sockopt;
pub mod store;
pub mod tun;
pub mod wg;

pub use error::{LanVpnError, Result};

/// Default UDP port for WireGuard and TCP port for pairing on the gateway.
pub const DEFAULT_PORT: u16 = 51820;
/// MTU of the tunnel interface on clients and of the gateway's stack. WireGuard adds up to 80
/// bytes (over IPv6) and LANs can be narrower than 1500 bytes (an iPhone hotspot advertises
/// 1440), so this is the IPv6 minimum: tunnel packets then cross any LAN with an MTU of 1360 or
/// more without being fragmented.
pub const DEFAULT_MTU: u16 = 1280;
/// Bonjour / NSD service type advertised by gateways.
pub const SERVICE_TYPE: &str = "_lanvpn._tcp";
/// Persistent keepalive used by clients, in seconds.
pub const PERSISTENT_KEEPALIVE_SECS: u16 = 25;

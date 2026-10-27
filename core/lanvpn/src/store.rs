//! Persistent state: this device's identity, the clients a gateway has approved, the gateways a
//! client has paired with, and client routing preferences.
//!
//! Stored as one JSON file. On iOS the directory is the App Group container shared by the app
//! and the packet tunnel extension; the app writes (atomically, via rename) and the extension
//! re-reads it with [`Store::reload`].

use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::addr;
use crate::error::{LanVpnError, Result};
use crate::keys::{self, KeyPair};
use crate::routes;
use crate::{DEFAULT_MTU, DEFAULT_PORT};

const STATE_FILE: &str = "lanvpn-state.json";
const STATE_VERSION: u32 = 1;
const MAX_NAME_LEN: usize = 64;

/// A client device approved by this gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct ClientRecord {
    pub name: String,
    pub public_key: String,
    pub address_v4: String,
    pub address_v6: String,
    pub preshared_key: String,
    pub paired_at_unix: u64,
}

/// A gateway this device has paired with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct GatewayProfile {
    pub name: String,
    pub public_key: String,
    /// Last known LAN address of the gateway.
    pub host: String,
    pub port: u16,
    pub client_address_v4: String,
    pub client_address_v6: String,
    pub gateway_address_v4: String,
    pub gateway_address_v6: String,
    pub subnet_v4: String,
    pub subnet_v6: String,
    pub mtu: u16,
    pub preshared_key: String,
    pub paired_at_unix: u64,
}

/// What a client sends through the gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
#[serde(default)]
pub struct ClientSettings {
    /// Send all traffic (default route) through the gateway.
    pub route_all_traffic: bool,
    /// CIDRs to send through the gateway when `route_all_traffic` is false.
    pub custom_routes: Vec<String>,
    /// Keep traffic to the local network (and link-local/multicast) off the tunnel.
    pub bypass_lan: bool,
    /// Also tunnel IPv6.
    pub route_ipv6: bool,
}

impl Default for ClientSettings {
    fn default() -> Self {
        Self { route_all_traffic: true, custom_routes: Vec::new(), bypass_lan: true, route_ipv6: true }
    }
}

/// This device's public identity.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Identity {
    pub public_key: String,
    pub fingerprint: String,
    pub device_name: String,
}

/// Everything a platform VPN API needs to configure the tunnel interface on a client.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ClientNetworkSettings {
    pub address_v4: String,
    pub address_v6: Option<String>,
    pub dns_servers: Vec<String>,
    pub mtu: u16,
    /// Routes into the tunnel (use together with `excluded_routes` on iOS / Android 13+).
    pub included_routes: Vec<String>,
    /// Routes that must stay outside the tunnel.
    pub excluded_routes: Vec<String>,
    /// `included_routes` minus `excluded_routes`, for platforms without route exclusion.
    pub effective_routes: Vec<String>,
    pub gateway_host: String,
    pub gateway_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct GatewayState {
    port: u16,
    subnet_v4: String,
    subnet_v6: String,
    clients: Vec<ClientRecord>,
}

impl Default for GatewayState {
    fn default() -> Self {
        Self {
            port: DEFAULT_PORT,
            subnet_v4: addr::random_tunnel_subnet_v4().to_string(),
            subnet_v6: addr::random_tunnel_subnet_v6().to_string(),
            clients: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct ClientState {
    settings: ClientSettings,
    gateways: Vec<GatewayProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StateFile {
    version: u32,
    private_key: String,
    device_name: String,
    #[serde(default)]
    gateway: GatewayState,
    #[serde(default)]
    client: ClientState,
}

impl StateFile {
    fn new(device_name: &str) -> Self {
        Self {
            version: STATE_VERSION,
            private_key: keys::encode_key(&KeyPair::generate().secret_bytes()),
            device_name: sanitize_name(device_name),
            gateway: GatewayState::default(),
            client: ClientState::default(),
        }
    }
}

fn sanitize_name(name: &str) -> String {
    let cleaned: String = name.trim().chars().filter(|c| !c.is_control()).take(MAX_NAME_LEN).collect();
    if cleaned.is_empty() { "Device".to_string() } else { cleaned }
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn same_key(a: &str, b: &str) -> bool {
    match (keys::decode_key(a), keys::decode_key(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// Handle to the persistent state.
#[derive(uniffi::Object)]
pub struct Store {
    path: PathBuf,
    state: Mutex<StateFile>,
}

impl Store {
    /// Opens (or creates) the state in `dir`.
    ///
    /// A damaged state file is recovered from the backup copy written alongside it. If both are
    /// unusable this fails with [`LanVpnError::InvalidState`] instead of silently creating a new
    /// identity; the platform can then offer [`reset_store`].
    pub fn open_dir(dir: &Path, default_device_name: &str) -> Result<Arc<Self>> {
        create_private_dir(dir)?;
        let path = dir.join(STATE_FILE);
        let backup = backup_path(&path);
        let state = match read_state(&path) {
            Ok(st) => st,
            Err(primary) => match (primary, read_state(&backup)) {
                (ReadError::Io(e), _) => return Err(e.into()),
                (primary, Ok(st)) => {
                    log::warn!("state file {}: {primary}; restored the backup copy", path.display());
                    write_atomic(&path, &st)?;
                    st
                }
                (ReadError::Missing, Err(ReadError::Missing)) => {
                    let st = StateFile::new(default_device_name);
                    write_atomic(&path, &st)?;
                    st
                }
                (primary, Err(_)) => {
                    return Err(LanVpnError::state(format!(
                        "the saved LAN VPN state is damaged ({primary}); reset it to continue"
                    )));
                }
            },
        };
        Ok(Arc::new(Self { path, state: Mutex::new(state) }))
    }

    fn lock(&self) -> MutexGuard<'_, StateFile> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn mutate<T>(&self, f: impl FnOnce(&mut StateFile) -> Result<T>) -> Result<T> {
        let mut st = self.lock();
        let mut copy = st.clone();
        let out = f(&mut copy)?;
        write_atomic(&self.path, &copy)?;
        *st = copy;
        Ok(out)
    }

    pub fn keypair(&self) -> KeyPair {
        let st = self.lock();
        KeyPair::from_secret_bytes(keys::decode_key(&st.private_key).expect("validated on load"))
    }

    pub fn device_name(&self) -> String {
        self.lock().device_name.clone()
    }

    /// The gateway's tunnel networks.
    pub fn gateway_subnets(&self) -> Result<(Ipv4Net, Ipv6Net)> {
        let st = self.lock();
        let v4: Ipv4Net = st.gateway.subnet_v4.parse().map_err(|_| LanVpnError::state("bad IPv4 subnet in state"))?;
        let v6: Ipv6Net = st.gateway.subnet_v6.parse().map_err(|_| LanVpnError::state("bad IPv6 subnet in state"))?;
        Ok((v4.trunc(), v6.trunc()))
    }

    /// Adds (or refreshes) an approved client and assigns it tunnel addresses.
    pub fn add_client(&self, name: &str, public_key: &[u8; 32]) -> Result<ClientRecord> {
        self.add_client_with_previous(name, public_key).map(|(record, _)| record)
    }

    /// Adds (or refreshes) an approved client and also returns any prior record for rollback.
    pub(crate) fn add_client_with_previous(
        &self,
        name: &str,
        public_key: &[u8; 32],
    ) -> Result<(ClientRecord, Option<ClientRecord>)> {
        let (v4net, v6net) = self.gateway_subnets()?;
        let key_b64 = keys::encode_key(public_key);
        self.mutate(|st| {
            let mut psk = [0u8; 32];
            keys::random_bytes(&mut psk);
            if let Some(existing) = st.gateway.clients.iter_mut().find(|c| same_key(&c.public_key, &key_b64)) {
                let prev = existing.clone();
                existing.name = sanitize_name(name);
                existing.preshared_key = keys::encode_key(&psk);
                existing.paired_at_unix = now_unix();
                return Ok((existing.clone(), Some(prev)));
            }
            let used: Vec<Ipv4Addr> = st.gateway.clients.iter().filter_map(|c| c.address_v4.parse().ok()).collect();
            let host = (2..=254u32)
                .find(|n| !used.contains(&addr::nth_host_v4(&v4net, *n)))
                .ok_or_else(|| LanVpnError::state("no free tunnel addresses (253 clients max)"))?;
            let record = ClientRecord {
                name: sanitize_name(name),
                public_key: key_b64.clone(),
                address_v4: addr::nth_host_v4(&v4net, host).to_string(),
                address_v6: addr::nth_host_v6(&v6net, host as u128).to_string(),
                preshared_key: keys::encode_key(&psk),
                paired_at_unix: now_unix(),
            };
            st.gateway.clients.push(record.clone());
            Ok((record, None))
        })
    }

    /// Reverts a client entry back to `previous` (or removes it if `None`).
    pub(crate) fn restore_client(&self, public_key: &[u8; 32], previous: Option<ClientRecord>) -> Result<()> {
        let key_b64 = keys::encode_key(public_key);
        self.mutate(|st| {
            if let Some(prev) = previous {
                if let Some(existing) = st.gateway.clients.iter_mut().find(|c| same_key(&c.public_key, &key_b64)) {
                    *existing = prev;
                } else {
                    st.gateway.clients.push(prev);
                }
            } else {
                st.gateway.clients.retain(|c| !same_key(&c.public_key, &key_b64));
            }
            Ok(())
        })
    }

    /// Adds or replaces a paired gateway.
    pub fn upsert_gateway(&self, profile: GatewayProfile) -> Result<()> {
        self.mutate(|st| {
            st.client.gateways.retain(|g| !same_key(&g.public_key, &profile.public_key));
            st.client.gateways.insert(0, profile);
            Ok(())
        })
    }

    pub fn find_gateway(&self, public_key: &str) -> Option<GatewayProfile> {
        self.lock().client.gateways.iter().find(|g| same_key(&g.public_key, public_key)).cloned()
    }

    fn compute_network_settings(profile: &GatewayProfile, settings: &ClientSettings) -> Result<ClientNetworkSettings> {
        let bad = |what: &str| LanVpnError::state(format!("invalid {what} in gateway profile"));
        let subnet_v4: Ipv4Net = profile.subnet_v4.parse().map_err(|_| bad("IPv4 subnet"))?;
        let subnet_v6: Option<Ipv6Net> = if settings.route_ipv6 { profile.subnet_v6.parse().ok() } else { None };
        let tunnel_nets: Vec<IpNet> =
            std::iter::once(IpNet::V4(subnet_v4.trunc())).chain(subnet_v6.map(|n| IpNet::V6(n.trunc()))).collect();

        let mut included: Vec<IpNet> = Vec::new();
        if settings.route_all_traffic {
            included.push("0.0.0.0/0".parse().unwrap());
            if subnet_v6.is_some() {
                included.push("::/0".parse().unwrap());
            }
        } else {
            for r in &settings.custom_routes {
                let net: IpNet = r.trim().parse().map_err(|_| LanVpnError::invalid(format!("bad route {r}")))?;
                if net.addr().is_ipv6() && subnet_v6.is_none() {
                    continue;
                }
                included.push(net.trunc());
            }
        }

        let mut excluded: Vec<IpNet> = Vec::new();
        let host_ip: Option<IpAddr> = profile.host.parse().ok();
        let route_host_ip = host_ip.filter(|ip| ip.is_ipv4() || subnet_v6.is_some());
        if let Some(ip) = route_host_ip {
            excluded.push(IpNet::from(ip));
        }
        if settings.bypass_lan {
            // Exclude all active LAN interface subnets (both IPv4 and IPv6) so dual-stack
            // local traffic never routes into the tunnel when `profile.host` is of the other family.
            excluded.extend(addr::lan_subnets(subnet_v6.is_some()));
            if let Some(ip) = route_host_ip {
                match addr::subnet_containing(ip) {
                    Some(lan) => excluded.push(lan),
                    None => {
                        if let IpAddr::V4(v4) = ip {
                            excluded.push(IpNet::V4(Ipv4Net::new(v4, 24).unwrap().trunc()));
                        }
                    }
                }
            }
            for s in ["169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"] {
                excluded.push(s.parse().unwrap());
            }
            if subnet_v6.is_some() {
                for s in ["fe80::/10", "ff00::/8"] {
                    excluded.push(s.parse().unwrap());
                }
            }
        }
        // The tunnel subnets (gateway DNS lives there) must never be excluded; carve them out
        // rather than dropping an entire overlapping LAN exclusion (e.g. a broad 10.0.0.0/8 LAN).
        excluded = routes::subtract(&excluded, &tunnel_nets);

        let mut effective = routes::subtract(&included, &excluded);
        for t in &tunnel_nets {
            if !included.iter().any(|i| i.contains(t)) {
                included.push(*t);
            }
            if !effective.iter().any(|e| e.contains(t)) {
                effective.push(*t);
            }
        }

        let to_strings = |v: &[IpNet]| v.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        Ok(ClientNetworkSettings {
            address_v4: profile.client_address_v4.clone(),
            address_v6: subnet_v6.map(|_| profile.client_address_v6.clone()).filter(|a| a.parse::<Ipv6Addr>().is_ok()),
            dns_servers: vec![profile.gateway_address_v4.clone()],
            // Gateways paired before the default was lowered advertised a larger MTU.
            mtu: if profile.mtu == 0 { DEFAULT_MTU } else { profile.mtu.min(DEFAULT_MTU) },
            included_routes: to_strings(&included),
            excluded_routes: to_strings(&excluded),
            effective_routes: to_strings(&effective),
            gateway_host: profile.host.clone(),
            gateway_port: profile.port,
        })
    }
}

fn backup_path(path: &Path) -> PathBuf {
    path.with_extension("json.bak")
}

enum ReadError {
    Missing,
    Damaged(String),
    Io(std::io::Error),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::Missing => f.write_str("missing"),
            ReadError::Damaged(why) => write!(f, "damaged: {why}"),
            ReadError::Io(e) => write!(f, "unreadable: {e}"),
        }
    }
}

fn read_state(path: &Path) -> std::result::Result<StateFile, ReadError> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(ReadError::Missing),
        Err(e) => return Err(ReadError::Io(e)),
    };
    let st: StateFile = serde_json::from_slice(&bytes).map_err(|e| ReadError::Damaged(e.to_string()))?;
    keys::decode_key(&st.private_key).map_err(|e| ReadError::Damaged(e.to_string()))?;
    Ok(st)
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Writes `bytes` to `path` so that a crash leaves either the old or the new content: a fresh
/// owner-only temp file is fsynced, renamed over `path`, and the directory is fsynced.
fn write_file_durably(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.{}-{:08x}.tmp", std::process::id(), keys::random_u32()));
    let result = (|| {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        if let Some(dir) = path.parent()
            && let Ok(d) = fs::File::open(dir)
        {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn write_atomic(path: &Path, state: &StateFile) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(state)?;
    write_file_durably(path, &bytes)?;
    // A second copy lets `open_dir` recover if the main file is ever damaged.
    if let Err(e) = write_file_durably(&backup_path(path), &bytes) {
        log::warn!("could not write the state backup: {e}");
    }
    Ok(())
}

/// Moves a damaged state (and its backup) aside, so the next `Store.open` starts fresh with a
/// new identity. Paired devices have to pair again afterwards. The old files are kept next to
/// the new one with a `.damaged-<unix time>` suffix.
#[uniffi::export]
pub fn reset_store(dir: String) -> Result<()> {
    let dir = Path::new(&dir);
    let path = dir.join(STATE_FILE);
    let suffix = format!("damaged-{}", now_unix());
    for p in [backup_path(&path), path.clone()] {
        let target = PathBuf::from(format!("{}.{suffix}", p.display()));
        match fs::rename(&p, &target) {
            Ok(()) => log::warn!("moved {} aside to {}", p.display(), target.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[uniffi::export]
impl Store {
    /// Opens (or creates) the state stored in directory `dir`.
    #[uniffi::constructor]
    pub fn open(dir: String, default_device_name: String) -> Result<Arc<Self>> {
        Self::open_dir(Path::new(&dir), &default_device_name)
    }

    /// Re-reads the state from disk (used by the iOS extension after the app changed it).
    ///
    /// Holds the state lock while reading, so it cannot interleave with a concurrent write from
    /// this process and resurrect older data.
    pub fn reload(&self) -> Result<()> {
        let mut st = self.lock();
        match read_state(&self.path).or_else(|e| match e {
            ReadError::Io(_) => Err(e),
            _ => read_state(&backup_path(&self.path)).map_err(|_| e),
        }) {
            Ok(fresh) => {
                *st = fresh;
                Ok(())
            }
            Err(ReadError::Io(e)) => Err(e.into()),
            Err(e) => Err(LanVpnError::state(format!("cannot reload the saved state ({e})"))),
        }
    }

    pub fn identity(&self) -> Identity {
        let kp = self.keypair();
        Identity {
            public_key: kp.public_b64(),
            fingerprint: keys::fingerprint(&kp.public_bytes()),
            device_name: self.device_name(),
        }
    }

    pub fn set_device_name(&self, name: String) -> Result<()> {
        self.mutate(|st| {
            st.device_name = sanitize_name(&name);
            Ok(())
        })
    }

    /// UDP (WireGuard) and TCP (pairing) port used when acting as a gateway.
    pub fn gateway_port(&self) -> u16 {
        self.lock().gateway.port
    }

    pub fn set_gateway_port(&self, port: u16) -> Result<()> {
        if port < 1024 {
            return Err(LanVpnError::invalid("port must be 1024 or higher"));
        }
        self.mutate(|st| {
            st.gateway.port = port;
            Ok(())
        })
    }

    /// Clients approved by this device as a gateway.
    pub fn clients(&self) -> Vec<ClientRecord> {
        self.lock().gateway.clients.clone()
    }

    pub fn remove_client(&self, public_key: String) -> Result<()> {
        self.mutate(|st| {
            let before = st.gateway.clients.len();
            st.gateway.clients.retain(|c| !same_key(&c.public_key, &public_key));
            if st.gateway.clients.len() == before {
                return Err(LanVpnError::not_found("no such client"));
            }
            Ok(())
        })
    }

    pub fn rename_client(&self, public_key: String, name: String) -> Result<()> {
        self.mutate(|st| {
            let c = st
                .gateway
                .clients
                .iter_mut()
                .find(|c| same_key(&c.public_key, &public_key))
                .ok_or_else(|| LanVpnError::not_found("no such client"))?;
            c.name = sanitize_name(&name);
            Ok(())
        })
    }

    /// Gateways this device has paired with, most recent first.
    pub fn gateways(&self) -> Vec<GatewayProfile> {
        self.lock().client.gateways.clone()
    }

    pub fn gateway(&self, public_key: String) -> Option<GatewayProfile> {
        self.find_gateway(&public_key)
    }

    pub fn remove_gateway(&self, public_key: String) -> Result<()> {
        self.mutate(|st| {
            let before = st.client.gateways.len();
            st.client.gateways.retain(|g| !same_key(&g.public_key, &public_key));
            if st.client.gateways.len() == before {
                return Err(LanVpnError::not_found("no such gateway"));
            }
            Ok(())
        })
    }

    /// Records a new LAN address for a gateway (e.g. found again through Bonjour/NSD).
    pub fn update_gateway_host(&self, public_key: String, host: String, port: u16) -> Result<()> {
        if port == 0 {
            return Err(LanVpnError::invalid("port must be 1 or higher"));
        }
        host.parse::<IpAddr>().map_err(|_| LanVpnError::invalid("host must be an IP address"))?;
        self.mutate(|st| {
            let g = st
                .client
                .gateways
                .iter_mut()
                .find(|g| same_key(&g.public_key, &public_key))
                .ok_or_else(|| LanVpnError::not_found("no such gateway"))?;
            g.host = host;
            g.port = port;
            Ok(())
        })
    }

    pub fn client_settings(&self) -> ClientSettings {
        self.lock().client.settings.clone()
    }

    pub fn set_client_settings(&self, settings: ClientSettings) -> Result<()> {
        if !settings.route_all_traffic {
            for r in &settings.custom_routes {
                r.trim().parse::<IpNet>().map_err(|_| LanVpnError::invalid(format!("bad route {r}")))?;
            }
        }
        self.mutate(|st| {
            st.client.settings = settings;
            Ok(())
        })
    }

    /// Interface addresses, routes and DNS for a tunnel to the given gateway.
    pub fn client_network_settings(&self, gateway_public_key: String) -> Result<ClientNetworkSettings> {
        let profile =
            self.find_gateway(&gateway_public_key).ok_or_else(|| LanVpnError::not_found("no such gateway"))?;
        let settings = self.client_settings();
        Self::compute_network_settings(&profile, &settings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lanvpn-store-{tag}-{}", keys::random_u64()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn profile(host: &str) -> GatewayProfile {
        GatewayProfile {
            name: "Pixel".into(),
            public_key: KeyPair::generate().public_b64(),
            host: host.into(),
            port: DEFAULT_PORT,
            client_address_v4: "10.70.1.2".into(),
            client_address_v6: "fd11:2233:4455::2".into(),
            gateway_address_v4: "10.70.1.1".into(),
            gateway_address_v6: "fd11:2233:4455::1".into(),
            subnet_v4: "10.70.1.0/24".into(),
            subnet_v6: "fd11:2233:4455::/64".into(),
            mtu: 1420,
            preshared_key: keys::encode_key(&[1u8; 32]),
            paired_at_unix: 0,
        }
    }

    #[test]
    fn creates_and_reloads_identity() {
        let dir = temp_dir("identity");
        let a = Store::open_dir(&dir, "  My Phone \n").unwrap();
        let id = a.identity();
        assert_eq!(id.device_name, "My Phone");
        let b = Store::open_dir(&dir, "ignored").unwrap();
        assert_eq!(b.identity(), id);
        a.set_device_name("Renamed".into()).unwrap();
        b.reload().unwrap();
        assert_eq!(b.identity().device_name, "Renamed");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn allocates_client_addresses() {
        let dir = temp_dir("clients");
        let s = Store::open_dir(&dir, "gw").unwrap();
        let (v4, v6) = s.gateway_subnets().unwrap();
        let k1 = KeyPair::generate().public_bytes();
        let k2 = KeyPair::generate().public_bytes();
        let c1 = s.add_client("one", &k1).unwrap();
        let c2 = s.add_client("two", &k2).unwrap();
        assert_eq!(c1.address_v4, addr::nth_host_v4(&v4, 2).to_string());
        assert_eq!(c2.address_v4, addr::nth_host_v4(&v4, 3).to_string());
        assert_eq!(c2.address_v6, addr::nth_host_v6(&v6, 3).to_string());
        // Re-pairing keeps the address but rotates the PSK.
        let again = s.add_client("one again", &k1).unwrap();
        assert_eq!(again.address_v4, c1.address_v4);
        assert_ne!(again.preshared_key, c1.preshared_key);
        assert_eq!(s.clients().len(), 2);
        s.remove_client(keys::encode_key(&k1)).unwrap();
        let c3 = s.add_client("three", &KeyPair::generate().public_bytes()).unwrap();
        assert_eq!(c3.address_v4, c1.address_v4, "freed address is reused");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn network_settings_route_all_with_lan_bypass() {
        let p = profile("192.168.77.20");
        let settings = ClientSettings::default();
        let ns = Store::compute_network_settings(&p, &settings).unwrap();
        assert_eq!(ns.dns_servers, vec!["10.70.1.1".to_string()]);
        assert!(ns.included_routes.contains(&"0.0.0.0/0".to_string()));
        assert!(ns.included_routes.contains(&"::/0".to_string()));
        assert!(ns.excluded_routes.contains(&"192.168.77.0/24".to_string()));
        let eff: Vec<IpNet> = ns.effective_routes.iter().map(|r| r.parse().unwrap()).collect();
        let covers = |ip: &str| eff.iter().any(|n| n.contains(&ip.parse::<IpAddr>().unwrap()));
        assert!(covers("8.8.8.8"));
        assert!(covers("10.70.1.1"), "gateway DNS must be routed");
        assert!(!covers("192.168.77.1"));
        assert!(!covers("224.0.0.251"));
        assert!(covers("2001:4860:4860::8888"));
        assert!(!covers("fe80::1"));
    }

    #[test]
    fn network_settings_custom_routes_without_ipv6() {
        let p = profile("192.168.77.20");
        let settings = ClientSettings {
            route_all_traffic: false,
            custom_routes: vec!["172.16.0.0/12".into(), "2001:db8::/32".into()],
            bypass_lan: false,
            route_ipv6: false,
        };
        let ns = Store::compute_network_settings(&p, &settings).unwrap();
        assert_eq!(ns.address_v6, None);
        assert!(ns.effective_routes.contains(&"172.16.0.0/12".to_string()));
        assert!(ns.effective_routes.contains(&"10.70.1.0/24".to_string()));
        assert!(!ns.effective_routes.iter().any(|r| r.contains(':')));
    }

    #[test]
    fn network_settings_never_exceed_the_default_mtu() {
        // `profile` is a pairing from before the default MTU was lowered: its gateway sent 1420.
        let mut p = profile("192.168.77.20");
        let settings = ClientSettings::default();
        assert!(p.mtu > DEFAULT_MTU);
        assert_eq!(Store::compute_network_settings(&p, &settings).unwrap().mtu, DEFAULT_MTU);
        p.mtu = 0;
        assert_eq!(Store::compute_network_settings(&p, &settings).unwrap().mtu, DEFAULT_MTU);
    }

    #[test]
    fn gateways_round_trip() {
        let dir = temp_dir("gateways");
        let s = Store::open_dir(&dir, "client").unwrap();
        let p = profile("192.168.1.5");
        s.upsert_gateway(p.clone()).unwrap();
        s.update_gateway_host(p.public_key.clone(), "192.168.1.9".into(), 51821).unwrap();
        let g = s.gateway(p.public_key.clone()).unwrap();
        assert_eq!((g.host.as_str(), g.port), ("192.168.1.9", 51821));
        assert!(s.update_gateway_host(p.public_key.clone(), "not-an-ip".into(), 1).is_err());
        assert!(s.update_gateway_host(p.public_key.clone(), "192.168.1.9".into(), 0).is_err());
        s.remove_gateway(p.public_key.clone()).unwrap();
        assert!(s.gateways().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn damaged_state_is_recovered_from_the_backup() {
        let dir = temp_dir("recover");
        let id = Store::open_dir(&dir, "phone").unwrap().identity();
        let path = dir.join(STATE_FILE);
        fs::write(&path, b"{\"version\": 1, \"private_k").unwrap();
        let reopened = Store::open_dir(&dir, "ignored").unwrap();
        assert_eq!(reopened.identity(), id, "identity must survive a damaged main file");
        assert!(read_state(&path).is_ok(), "the main file is rewritten from the backup");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unrecoverable_state_needs_an_explicit_reset() {
        let dir = temp_dir("reset");
        let first = Store::open_dir(&dir, "phone").unwrap().identity();
        let path = dir.join(STATE_FILE);
        fs::write(&path, b"garbage").unwrap();
        fs::write(backup_path(&path), b"garbage").unwrap();
        let err = Store::open_dir(&dir, "phone").err().expect("must not silently create a new identity");
        assert!(matches!(err, LanVpnError::InvalidState { .. }), "{err:?}");
        reset_store(dir.to_string_lossy().into_owned()).unwrap();
        let fresh = Store::open_dir(&dir, "phone").unwrap().identity();
        assert_ne!(fresh.public_key, first.public_key);
        let kept = fs::read_dir(&dir)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().contains(".damaged-"))
            .count();
        assert_eq!(kept, 2, "damaged files are kept for inspection");
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn state_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("perms");
        Store::open_dir(&dir, "phone").unwrap();
        for p in [dir.join(STATE_FILE), backup_path(&dir.join(STATE_FILE))] {
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", p.display());
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn restore_client_rolls_back_new_and_existing() {
        let dir = temp_dir("rollback");
        let s = Store::open_dir(&dir, "gw").unwrap();
        let k1 = KeyPair::generate().public_bytes();
        let (first, prev) = s.add_client_with_previous("one", &k1).unwrap();
        assert!(prev.is_none());

        // Restore with `None` removes the newly created client.
        s.restore_client(&k1, None).unwrap();
        assert!(s.clients().is_empty());

        // Re-adding and rolling back restores the previous record (address & PSK).
        let (readded, prev) = s.add_client_with_previous("one", &k1).unwrap();
        assert!(prev.is_none());
        let (updated, prev) = s.add_client_with_previous("renamed", &k1).unwrap();
        assert_eq!(prev.as_ref(), Some(&readded));
        assert_ne!(updated.preshared_key, readded.preshared_key);
        s.restore_client(&k1, prev).unwrap();
        assert_eq!(s.clients(), vec![readded]);
        let _ = first;
        fs::remove_dir_all(dir).unwrap();
    }
}

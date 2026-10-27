//! `lanvpn` — desktop CLI for development and testing.
//!
//! * `lanvpn gateway` turns this computer into a gateway that phones can pair with and use
//!   (no root needed: the gateway is a userspace NAT).
//! * `lanvpn pair` pairs this computer with a gateway (e.g. a phone).
//! * `lanvpn client` (Linux, root) tunnels this computer's traffic to a paired gateway.

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, Weak, mpsc};
use std::time::Duration;

use lanvpn::ffi::{ClientTunnel, ClientTunnelOptions, Gateway, GatewayOptions, PairingServer};
use lanvpn::logging::{LogLevel, init_stderr_logging};
use lanvpn::pairing::client::{PairingConfirmation, PairingProgress};
use lanvpn::pairing::server::PairingListener;
use lanvpn::pairing::{PairingRequest, PairingTarget};
use lanvpn::sockopt::SocketBinding;
use lanvpn::store::{ClientRecord, Store};

const USAGE: &str = "\
usage: lanvpn [--state DIR] [--name NAME] [-v] <command> [args]

commands:
  gateway [--port N] [--dns IP,IP]   run a gateway; approve pairing requests on the terminal
  pair <IP[:PORT] | lanvpn://pair?...>  pair with a gateway as a client
  client [<gateway-key>] [--configure]  (Linux, root) tunnel traffic through a paired gateway
  list                               show identity, approved clients and paired gateways

The state directory defaults to ~/.config/lanvpn.";

struct Args {
    state: PathBuf,
    name: String,
    verbose: bool,
    command: String,
    rest: Vec<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    let mut args = Args {
        state: home.join(".config").join("lanvpn"),
        name: hostname(),
        verbose: false,
        command: String::new(),
        rest: Vec::new(),
    };
    while let Some(a) = it.next() {
        match a.as_str() {
            "--state" => args.state = it.next().ok_or("--state needs a value")?.into(),
            "--name" => args.name = it.next().ok_or("--name needs a value")?,
            "-v" | "--verbose" => args.verbose = true,
            "-h" | "--help" => return Err(String::new()),
            _ if args.command.is_empty() => args.command = a,
            _ => args.rest.push(a),
        }
    }
    if args.command.is_empty() {
        return Err(String::new());
    }
    Ok(args)
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Computer".to_string())
}

fn take_flag(rest: &mut Vec<String>, flag: &str) -> bool {
    let before = rest.len();
    rest.retain(|a| a != flag);
    rest.len() != before
}

fn take_value(rest: &mut Vec<String>, flag: &str) -> Option<String> {
    let i = rest.iter().position(|a| a == flag)?;
    rest.remove(i);
    (i < rest.len()).then(|| rest.remove(i))
}

fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    format!("{v:.1} {}", UNITS[u])
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("error: {e}");
            }
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };
    init_stderr_logging(if args.verbose { LogLevel::Debug } else { LogLevel::Info });
    let result = match args.command.as_str() {
        "gateway" => cmd_gateway(&args),
        "pair" => cmd_pair(&args),
        "client" => cmd_client(&args),
        "list" => cmd_list(&args),
        other => Err(format!("unknown command {other}")),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn open_store(args: &Args) -> Result<Arc<Store>, String> {
    Store::open_dir(&args.state, &args.name).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------------------------

struct CliListener {
    requests: Mutex<mpsc::Sender<PairingRequest>>,
    gateway: Arc<Gateway>,
    pairing: OnceLock<Weak<PairingServer>>,
}

impl PairingListener for CliListener {
    fn on_request(&self, request: PairingRequest) {
        let _ = self.requests.lock().unwrap().send(request);
    }

    fn on_finished(&self, _request_id: u64, client: Option<ClientRecord>, error: Option<String>) {
        match client {
            Some(c) => {
                println!("✔ paired {} → {}", c.name, c.address_v4);
                if let Err(e) = self.gateway.reload_peers() {
                    eprintln!("reloading peers failed: {e}");
                }
                if let Some(pairing) = self.pairing.get().and_then(Weak::upgrade) {
                    println!("Updated pairing link:");
                    println!("  {}", pairing.pairing_uri());
                }
            }
            None => println!("✘ pairing not completed{}", error.map(|e| format!(": {e}")).unwrap_or_default()),
        }
    }
}

fn cmd_gateway(args: &Args) -> Result<(), String> {
    let mut rest = args.rest.clone();
    let store = open_store(args)?;
    if let Some(port) = take_value(&mut rest, "--port") {
        store.set_gateway_port(port.parse().map_err(|_| "bad port")?).map_err(|e| e.to_string())?;
    }
    let dns: Vec<String> =
        take_value(&mut rest, "--dns").map(|s| s.split(',').map(str::to_string).collect()).unwrap_or_default();

    let gateway = Gateway::new(store.clone());
    gateway
        .start(GatewayOptions {
            lan_binding: SocketBinding::Default,
            uplink_binding: SocketBinding::Default,
            dns_servers: dns,
            tcp_buffer_kib: 0,
            max_tcp_flows: 0,
            low_memory: false,
        })
        .map_err(|e| e.to_string())?;
    let (tx, rx) = mpsc::channel();
    let listener =
        Arc::new(CliListener { requests: Mutex::new(tx), gateway: gateway.clone(), pairing: OnceLock::new() });
    let pairing = PairingServer::start(store.clone(), listener.clone()).map_err(|e| e.to_string())?;
    let _ = listener.pairing.set(Arc::downgrade(&pairing));

    let id = store.identity();
    println!("Gateway \"{}\" ({}) on port {}", id.device_name, id.fingerprint, store.gateway_port());
    println!("LAN addresses: {}", lanvpn::ffi::lan_addresses().join(", "));
    println!("Pairing link (render as a QR code, or pair manually with an address above):");
    println!("  {}", pairing.pairing_uri());

    let status_gateway = gateway.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(30));
            let st = status_gateway.status();
            let online = st.peers.iter().filter(|p| p.connected).count();
            println!(
                "[status] {online}/{} clients online, {} TCP / {} UDP flows, rx {} tx {}",
                st.peers.len(),
                st.active_tcp_flows,
                st.active_udp_flows,
                human(st.rx_bytes),
                human(st.tx_bytes)
            );
        }
    });

    let stdin = std::io::stdin();
    for request in rx {
        println!();
        println!(
            "Pairing request from \"{}\" at {} ({})",
            request.client_name, request.remote_address, request.client_fingerprint
        );
        if request.via_qr {
            println!("  (scanned this gateway's QR code)");
        }
        println!("  Check that the client shows the code: {}", request.code);
        print!("  Approve? [y/N] ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        let _ = stdin.lock().read_line(&mut line);
        let approve = matches!(line.trim(), "y" | "Y" | "yes");
        pairing.respond(request.id, approve);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------

struct CliProgress {
    confirmation: Arc<PairingConfirmation>,
}

impl PairingProgress for CliProgress {
    fn on_code(&self, code: String) {
        println!("Verification code: {code}");
        print!("Does the gateway show the same code? [y/N] ");
        let _ = std::io::stdout().flush();
        // Answer from a plain thread: this callback runs on the async runtime and must not block.
        let confirmation = self.confirmation.clone();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = std::io::stdin().lock().read_line(&mut line);
            if matches!(line.trim(), "y" | "Y" | "yes") {
                println!("Confirmed; now approve the request on the gateway...");
                confirmation.confirm();
            } else {
                confirmation.cancel();
            }
        });
    }
}

fn cmd_pair(args: &Args) -> Result<(), String> {
    let target_arg = args.rest.first().ok_or("pair needs an address or a lanvpn:// link")?;
    let target: PairingTarget = if target_arg.get(..9).is_some_and(|p| p.eq_ignore_ascii_case("lanvpn://")) {
        lanvpn::ffi::parse_pairing_uri(target_arg.clone()).map_err(|e| e.to_string())?
    } else {
        let (host, port) = match target_arg.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') || (h.starts_with('[') && h.ends_with(']')) => {
                (h.trim_matches(['[', ']']).to_string(), p.parse().map_err(|_| "bad port")?)
            }
            _ => (target_arg.trim_matches(['[', ']']).to_string(), lanvpn::DEFAULT_PORT),
        };
        lanvpn::ffi::manual_pairing_target(host, port).map_err(|e| e.to_string())?
    };
    let store = open_store(args)?;
    let confirmation = PairingConfirmation::new();
    let progress = Arc::new(CliProgress { confirmation: confirmation.clone() });
    let profile = lanvpn::runtime::runtime()
        .block_on(lanvpn::pairing::client::pair(store, target, SocketBinding::Default, progress, confirmation))
        .map_err(|e| e.to_string())?;
    println!("Paired with \"{}\" at {}:{}", profile.name, profile.host, profile.port);
    println!("  this device: {}  gateway: {}", profile.client_address_v4, profile.gateway_address_v4);
    println!("  gateway key: {}", profile.public_key);
    Ok(())
}

// ---------------------------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn open_linux_tun(name: &str) -> Result<i32, String> {
    #[repr(C)]
    struct IfReq {
        name: [std::ffi::c_char; libc::IFNAMSIZ],
        flags: libc::c_short,
        _pad: [u8; 22],
    }
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    let path = std::ffi::CString::new("/dev/net/tun").unwrap();
    // SAFETY: plain syscalls with valid arguments.
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(format!("open /dev/net/tun: {}", std::io::Error::last_os_error()));
        }
        let mut req = IfReq {
            name: [0; libc::IFNAMSIZ],
            flags: (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short,
            _pad: [0; 22],
        };
        for (d, s) in req.name.iter_mut().zip(name.bytes().take(libc::IFNAMSIZ - 1)) {
            *d = s as std::ffi::c_char;
        }
        if libc::ioctl(fd, TUNSETIFF as _, &mut req as *mut IfReq) < 0 {
            let err = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("TUNSETIFF (are you root?): {err}"));
        }
        Ok(fd)
    }
}

#[cfg(target_os = "linux")]
fn run_ip(args: &[&str]) -> Result<(), String> {
    let status = std::process::Command::new("ip").args(args).status().map_err(|e| format!("ip: {e}"))?;
    if !status.success() {
        return Err(format!("`ip {}` failed", args.join(" ")));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn cmd_client(args: &Args) -> Result<(), String> {
    let mut rest = args.rest.clone();
    let configure = take_flag(&mut rest, "--configure");
    let store = open_store(args)?;
    let gateways = store.gateways();
    let profile = match rest.first() {
        Some(key) => store.gateway(key.clone()).ok_or("no paired gateway with that key")?,
        None => gateways.first().cloned().ok_or("no paired gateway; run `lanvpn pair` first")?,
    };
    let net = store.client_network_settings(profile.public_key.clone()).map_err(|e| e.to_string())?;
    let dev = "lanvpn0";
    let fd = open_linux_tun(dev)?;
    let mtu = net.mtu.to_string();
    let addr = format!("{}/32", net.address_v4);
    let mut commands: Vec<Vec<String>> = vec![
        vec!["addr".into(), "add".into(), addr, "dev".into(), dev.into()],
        vec!["link".into(), "set".into(), dev.into(), "up".into(), "mtu".into(), mtu],
    ];
    for route in net.effective_routes.iter().filter(|r| !r.contains(':')) {
        // Split the default route so it does not replace the existing one.
        if route == "0.0.0.0/0" {
            for half in ["0.0.0.0/1", "128.0.0.0/1"] {
                commands.push(vec!["route".into(), "add".into(), half.into(), "dev".into(), dev.into()]);
            }
        } else {
            commands.push(vec!["route".into(), "add".into(), route.clone(), "dev".into(), dev.into()]);
        }
    }
    if configure {
        for c in &commands {
            let refs: Vec<&str> = c.iter().map(String::as_str).collect();
            run_ip(&refs)?;
        }
    } else {
        println!("Configure the interface with:");
        for c in &commands {
            println!("  sudo ip {}", c.join(" "));
        }
    }
    println!("DNS server inside the tunnel: {}", net.dns_servers.join(", "));
    let tunnel = ClientTunnel::start(
        store.clone(),
        profile.public_key.clone(),
        fd,
        ClientTunnelOptions { lan_binding: SocketBinding::Default, tun_packet_info: false, owns_tun_fd: true },
    )
    .map_err(|e| e.to_string())?;
    println!("Tunnel to \"{}\" at {}:{} running; Ctrl-C to stop.", profile.name, profile.host, profile.port);
    loop {
        std::thread::sleep(Duration::from_secs(10));
        let st = tunnel.status();
        println!(
            "[status] {} last handshake {}s ago, rx {} tx {}",
            if st.connected { "connected" } else { "connecting" },
            st.last_handshake_secs.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
            human(st.rx_bytes),
            human(st.tx_bytes)
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn cmd_client(_args: &Args) -> Result<(), String> {
    Err("the client command is only implemented for Linux".into())
}

// ---------------------------------------------------------------------------------------------

fn cmd_list(args: &Args) -> Result<(), String> {
    let store = open_store(args)?;
    let id = store.identity();
    println!("This device: \"{}\" {} ({})", id.device_name, id.fingerprint, id.public_key);
    println!("Gateway port: {}", store.gateway_port());
    println!("Approved clients:");
    for c in store.clients() {
        println!("  {:<24} {:<16} {}", c.name, c.address_v4, lanvpn::ffi::key_fingerprint(c.public_key.clone()));
    }
    println!("Paired gateways:");
    for g in store.gateways() {
        println!("  {:<24} {}:{:<6} {}", g.name, g.host, g.port, lanvpn::ffi::key_fingerprint(g.public_key.clone()));
    }
    Ok(())
}

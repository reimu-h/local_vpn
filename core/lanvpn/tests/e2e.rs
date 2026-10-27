//! End-to-end tests: a client engine and a gateway engine talking WireGuard over loopback UDP,
//! with an in-memory TUN on the client side driven by a smoltcp "client OS", and real OS
//! sockets on the gateway side reaching local echo servers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use lanvpn::keys::{self, KeyPair};
use lanvpn::netstack::NetStackConfig;
use lanvpn::packet;
use lanvpn::pairing::client::{PairingConfirmation, PairingProgress};
use lanvpn::pairing::server::{PairingListener, PairingServerCore};
use lanvpn::pairing::{PairingRequest, PairingTarget};
use lanvpn::sockopt::SocketBinding;
use lanvpn::store::{ClientRecord, Store};
use lanvpn::tun::TunIo;
use lanvpn::wg::client::{ClientConfig, ClientEngine};
use lanvpn::wg::gateway::{GatewayConfig, GatewayEngine, PeerConfig};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc};

// ---------------------------------------------------------------------------------------------
// In-memory TUN

struct ChannelTun {
    from_os: Mutex<mpsc::Receiver<Vec<u8>>>,
    to_os: mpsc::Sender<Vec<u8>>,
}

impl TunIo for ChannelTun {
    async fn read_packet<'a>(&'a self, buf: &'a mut [u8]) -> std::io::Result<usize> {
        let p = self
            .from_os
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
        buf[..p.len()].copy_from_slice(&p);
        Ok(p.len())
    }

    async fn write_packet<'a>(&'a self, packet: &'a [u8]) -> std::io::Result<()> {
        self.to_os.send(packet.to_vec()).await.map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))
    }
}

/// The tunnel MTU of current clients and of the gateway's stack.
const TUNNEL_MTU: usize = lanvpn::DEFAULT_MTU as usize;

struct OsSide {
    to_engine: mpsc::Sender<Vec<u8>>,
    from_engine: mpsc::Receiver<Vec<u8>>,
    /// MTU of the tunnel interface in the simulated client OS.
    mtu: usize,
}

impl OsSide {
    async fn send(&self, p: Vec<u8>) {
        self.to_engine.send(p).await.unwrap();
    }

    /// Waits for the next packet matching `pred`.
    async fn recv_matching(&mut self, timeout: Duration, pred: impl Fn(&[u8]) -> bool) -> Vec<u8> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let p = tokio::time::timeout_at(deadline, self.from_engine.recv())
                .await
                .expect("timed out waiting for a packet")
                .expect("tunnel closed");
            if pred(&p) {
                return p;
            }
        }
    }
}

fn tun_pair() -> (Arc<ChannelTun>, OsSide) {
    let (to_engine, from_os) = mpsc::channel(4096);
    let (to_os, from_engine) = mpsc::channel(4096);
    let os = OsSide { to_engine, from_engine, mtu: TUNNEL_MTU };
    (Arc::new(ChannelTun { from_os: Mutex::new(from_os), to_os }), os)
}

/// TCP packets must fit the tunnel MTU in both directions whatever MTU the client OS uses: the
/// MSS the gateway announces limits what either side sends.
fn assert_fits_tunnel(packet: &[u8]) {
    assert!(packet.len() <= TUNNEL_MTU, "a {}-byte TCP packet exceeds the tunnel MTU", packet.len());
}

// ---------------------------------------------------------------------------------------------
// A smoltcp device for the simulated client OS (verifies all checksums).

struct OsDevice {
    rx: std::collections::VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
    mtu: usize,
}

impl OsDevice {
    fn new(mtu: usize) -> Self {
        Self { rx: std::collections::VecDeque::new(), tx: Vec::new(), mtu }
    }
}

struct OsRx(Vec<u8>);
impl phy::RxToken for OsRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct OsTx<'a>(&'a mut Vec<Vec<u8>>);
impl phy::TxToken for OsTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0u8; len];
        let r = f(&mut b);
        self.0.push(b);
        r
    }
}

impl Device for OsDevice {
    type RxToken<'a> = OsRx;
    type TxToken<'a> = OsTx<'a>;

    fn receive(&mut self, _t: smoltcp::time::Instant) -> Option<(OsRx, OsTx<'_>)> {
        let p = self.rx.pop_front()?;
        Some((OsRx(p), OsTx(&mut self.tx)))
    }

    fn transmit(&mut self, _t: smoltcp::time::Instant) -> Option<OsTx<'_>> {
        Some(OsTx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// Outcome of a TCP exchange driven through the tunnel.
#[derive(Debug, PartialEq)]
enum TcpOutcome {
    Echoed(Vec<u8>),
    Refused,
}

/// Opens a TCP connection from the client OS through the tunnel, sends `payload` and collects
/// everything echoed back, then closes the connection cleanly.
async fn tcp_exchange(
    os: &mut OsSide,
    client_ip: Ipv4Addr,
    gateway_ip: Ipv4Addr,
    target: SocketAddr,
    payload: &[u8],
    local_port: u16,
) -> TcpOutcome {
    tcp_exchange_many(os, client_ip, gateway_ip, target, &[payload.to_vec()], local_port).await.remove(0)
}

/// Like [`tcp_exchange`] but with one concurrent connection per payload (ports `first_port..`).
async fn tcp_exchange_many(
    os: &mut OsSide,
    client_ip: Ipv4Addr,
    gateway_ip: Ipv4Addr,
    target: SocketAddr,
    payloads: &[Vec<u8>],
    first_port: u16,
) -> Vec<TcpOutcome> {
    tcp_exchange_until(os, client_ip, gateway_ip, target, payloads, first_port, |i, rx| rx.len() >= payloads[i].len())
        .await
}

async fn tcp_exchange_until(
    os: &mut OsSide,
    client_ip: Ipv4Addr,
    gateway_ip: Ipv4Addr,
    target: SocketAddr,
    payloads: &[Vec<u8>],
    first_port: u16,
    mut is_done: impl FnMut(usize, &[u8]) -> bool,
) -> Vec<TcpOutcome> {
    struct Flow {
        handle: smoltcp::iface::SocketHandle,
        sent: usize,
        received: Vec<u8>,
        established: bool,
        outcome: Option<TcpOutcome>,
    }
    let start = std::time::Instant::now();
    let now = || smoltcp::time::Instant::from_micros(start.elapsed().as_micros() as i64);
    let mut dev = OsDevice::new(os.mtu);
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, now());
    iface.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::Ipv4(client_ip), 24)).unwrap();
    });
    iface.routes_mut().add_default_ipv4_route(gateway_ip).unwrap();
    let mut sockets = SocketSet::new(Vec::new());
    let mut flows: Vec<Flow> = Vec::new();
    for (i, _) in payloads.iter().enumerate() {
        let sock =
            tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 256 * 1024]), tcp::SocketBuffer::new(vec![0; 256 * 1024]));
        let handle = sockets.add(sock);
        sockets
            .get_mut::<tcp::Socket>(handle)
            .connect(iface.context(), (IpAddress::from(target.ip()), target.port()), first_port + i as u16)
            .unwrap();
        flows.push(Flow { handle, sent: 0, received: Vec::new(), established: false, outcome: None });
    }

    loop {
        assert!(start.elapsed() < Duration::from_secs(60), "TCP exchange timed out");
        while let Ok(p) = os.from_engine.try_recv() {
            assert_fits_tunnel(&p);
            dev.rx.push_back(p);
        }
        iface.poll(now(), &mut dev, &mut sockets);
        let mut all_done = true;
        for (i, (flow, payload)) in flows.iter_mut().zip(payloads).enumerate() {
            let s = sockets.get_mut::<tcp::Socket>(flow.handle);
            if s.state() == tcp::State::Established {
                flow.established = true;
            }
            if s.can_send() && flow.sent < payload.len() {
                flow.sent += s.send_slice(&payload[flow.sent..]).unwrap();
            }
            while s.can_recv() {
                s.recv(|b| {
                    flow.received.extend_from_slice(b);
                    (b.len(), ())
                })
                .unwrap();
            }
            if flow.outcome.is_none() && is_done(i, &flow.received) {
                flow.outcome = Some(TcpOutcome::Echoed(std::mem::take(&mut flow.received)));
                s.close();
            }
            if flow.outcome.is_none() && s.state() == tcp::State::Closed {
                assert!(!flow.established, "connection closed early after {} bytes", flow.received.len());
                flow.outcome = Some(TcpOutcome::Refused);
            }
            let fully_closed = matches!(s.state(), tcp::State::Closed | tcp::State::TimeWait);
            all_done &= flow.outcome.is_some() && fully_closed;
        }
        iface.poll(now(), &mut dev, &mut sockets);
        for p in dev.tx.drain(..) {
            assert_fits_tunnel(&p);
            os.send(p).await;
        }
        if all_done {
            return flows.into_iter().map(|f| f.outcome.unwrap()).collect();
        }
        if let Ok(Some(p)) = tokio::time::timeout(Duration::from_millis(2), os.from_engine.recv()).await {
            assert_fits_tunnel(&p);
            dev.rx.push_back(p);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Servers on the "internet" side

async fn tcp_echo_server() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });
    addr
}

async fn udp_echo_server() -> SocketAddr {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, from) = sock.recv_from(&mut buf).await.unwrap();
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            sock.send_to(&reply, from).await.unwrap();
        }
    });
    addr
}

fn closed_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

// ---------------------------------------------------------------------------------------------
// Engine setup

const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);
const GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 1);

struct Setup {
    gateway: GatewayEngine,
    client: ClientEngine<ChannelTun>,
    os: OsSide,
}

async fn wait_connected(client: &ClientEngine<ChannelTun>) {
    for _ in 0..100 {
        if client.info().connected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("handshake did not complete");
}

async fn setup(allow_loopback: bool) -> Setup {
    let gw_keys = KeyPair::generate();
    let cl_keys = KeyPair::generate();
    let psk = [7u8; 32];
    let mut stack = NetStackConfig::new(GATEWAY_IP, None);
    stack.allow_loopback = allow_loopback;
    let gateway = GatewayEngine::start(GatewayConfig {
        keypair: gw_keys.clone(),
        listen: "127.0.0.1:0".parse().unwrap(),
        lan_binding: SocketBinding::Default,
        uplink_binding: SocketBinding::Default,
        peers: vec![PeerConfig {
            name: "test-client".into(),
            public_key: cl_keys.public_bytes(),
            preshared_key: Some(psk),
            address_v4: CLIENT_IP,
            address_v6: None,
        }],
        stack,
    })
    .await
    .unwrap();
    let (tun, os) = tun_pair();
    let client = ClientEngine::start(
        ClientConfig {
            keypair: cl_keys,
            gateway_public_key: gw_keys.public_bytes(),
            preshared_key: Some(psk),
            endpoint: gateway.local_addr(),
            lan_binding: SocketBinding::Default,
            keepalive: 25,
        },
        tun,
    )
    .await
    .unwrap();
    wait_connected(&client).await;
    Setup { gateway, client, os }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

// ---------------------------------------------------------------------------------------------
// Tests

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_bulk_transfer_through_gateway() {
    let echo = tcp_echo_server().await;
    let mut s = setup(true).await;
    let payload = pattern(2 * 1024 * 1024);
    let out = tcp_exchange(&mut s.os, CLIENT_IP, GATEWAY_IP, echo, &payload, 40001).await;
    assert_eq!(out, TcpOutcome::Echoed(payload));
    let peers = s.gateway.peers();
    assert_eq!(peers.len(), 1);
    assert!(peers[0].connected());
    assert!(peers[0].rx_bytes > 2 * 1024 * 1024);
    assert!(s.client.info().tx_bytes > 2 * 1024 * 1024);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_fits_the_tunnel_mtu_for_a_client_with_a_larger_mtu() {
    // A client paired before the tunnel MTU was lowered from 1420 keeps using that MTU until
    // it is updated; `tcp_exchange` checks that no packet exceeds the current one.
    let echo = tcp_echo_server().await;
    let mut s = setup(true).await;
    s.os.mtu = 1420;
    let payload = pattern(512 * 1024);
    let out = tcp_exchange(&mut s.os, CLIENT_IP, GATEWAY_IP, echo, &payload, 40005).await;
    assert_eq!(out, TcpOutcome::Echoed(payload));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_tcp_flows_to_same_destination() {
    let echo = tcp_echo_server().await;
    let mut s = setup(true).await;
    // Distinct payloads on simultaneous connections to the same host:port must never be mixed.
    let payloads: Vec<Vec<u8>> = (0..8u8).map(|i| vec![b'a' + i; 100_000 + i as usize * 7_919]).collect();
    let outcomes = tcp_exchange_many(&mut s.os, CLIENT_IP, GATEWAY_IP, echo, &payloads, 41000).await;
    for (outcome, payload) in outcomes.into_iter().zip(payloads) {
        assert_eq!(outcome, TcpOutcome::Echoed(payload));
    }
    // Flows are cleaned up once both sides closed.
    for _ in 0..100 {
        if s.gateway.stack().stats().tcp_flows.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("TCP flows were not cleaned up");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_refused_is_reported_as_reset() {
    let mut s = setup(true).await;
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), closed_port());
    let started = std::time::Instant::now();
    let out = tcp_exchange(&mut s.os, CLIENT_IP, GATEWAY_IP, target, b"hello", 40002).await;
    assert_eq!(out, TcpOutcome::Refused);
    assert!(started.elapsed() < Duration::from_secs(5), "refusal should be immediate");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loopback_is_forbidden_by_default() {
    let echo = tcp_echo_server().await;
    let mut s = setup(false).await;
    let out = tcp_exchange(&mut s.os, CLIENT_IP, GATEWAY_IP, echo, b"hello", 40003).await;
    assert_eq!(out, TcpOutcome::Refused);

    if let Some(own_lan) = lanvpn::addr::lan_ipv4_addresses().first().copied() {
        let lan_target = SocketAddr::new(IpAddr::V4(own_lan), echo.port());
        let out_lan = tcp_exchange(&mut s.os, CLIENT_IP, GATEWAY_IP, lan_target, b"hello", 40004).await;
        assert_eq!(out_lan, TcpOutcome::Refused);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_round_trip_through_gateway() {
    let echo = udp_echo_server().await;
    let mut s = setup(true).await;
    let client = SocketAddr::new(IpAddr::V4(CLIENT_IP), 5353);
    for i in 0..3u8 {
        let payload = vec![b'x', i];
        for p in packet::build_udp(client, echo, &payload, TUNNEL_MTU) {
            s.os.send(p).await;
        }
        let reply =
            s.os.recv_matching(Duration::from_secs(5), |p| {
                packet::parse_ip(p).is_some_and(|ip| ip.protocol == packet::PROTO_UDP)
            })
            .await;
        let ip = packet::parse_ip(&reply).unwrap();
        assert_eq!(ip.src, echo.ip());
        assert_eq!(ip.dst, client.ip());
        assert_eq!(packet::transport_checksum(ip.src, ip.dst, packet::PROTO_UDP, ip.payload(&reply)), 0);
        let udp = packet::parse_udp(&reply, &ip).unwrap();
        assert_eq!(udp.src_port, echo.port());
        assert_eq!(udp.dst_port, 5353);
        let mut expected = b"echo:".to_vec();
        expected.extend_from_slice(&payload);
        assert_eq!(&reply[udp.payload], &expected[..]);
    }
}

fn dns_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut q = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns_is_answered_by_the_gateway() {
    let mut s = setup(false).await;
    let client = SocketAddr::new(IpAddr::V4(CLIENT_IP), 33333);
    let server = SocketAddr::new(IpAddr::V4(GATEWAY_IP), 53);
    for p in packet::build_udp(client, server, &dns_query("localhost", 1), TUNNEL_MTU) {
        s.os.send(p).await;
    }
    let reply =
        s.os.recv_matching(Duration::from_secs(10), |p| {
            packet::parse_ip(p).is_some_and(|ip| ip.protocol == packet::PROTO_UDP)
        })
        .await;
    let ip = packet::parse_ip(&reply).unwrap();
    assert_eq!(ip.src, server.ip());
    let udp = packet::parse_udp(&reply, &ip).unwrap();
    assert_eq!(udp.src_port, 53);
    let msg = &reply[udp.payload];
    assert_eq!(&msg[..2], &[0xab, 0xcd]);
    assert_eq!(msg[3] & 0x0f, 0, "rcode");
    assert!(msg.windows(4).any(|w| w == [127, 0, 0, 1]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns_over_tcp_to_gateway_succeeds() {
    let mut s = setup(false).await;
    let q = dns_query("localhost", 1);
    let mut frame = (q.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(&q);
    let target = SocketAddr::new(IpAddr::V4(GATEWAY_IP), 53);
    let out = tcp_exchange_until(&mut s.os, CLIENT_IP, GATEWAY_IP, target, &[frame], 40500, |_, rx| {
        rx.len() >= 2 && rx.len() >= 2 + u16::from_be_bytes([rx[0], rx[1]]) as usize
    })
    .await
    .remove(0);
    let TcpOutcome::Echoed(resp_frame) = out else {
        panic!("expected DNS-over-TCP answer, got {out:?}");
    };
    let n = u16::from_be_bytes([resp_frame[0], resp_frame[1]]) as usize;
    let msg = &resp_frame[2..2 + n];
    assert_eq!(&msg[..2], &[0xab, 0xcd]);
    assert_eq!(msg[3] & 0x0f, 0, "rcode");
    assert!(msg.windows(4).any(|w| w == [127, 0, 0, 1]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_answers_ping() {
    let mut s = setup(false).await;
    let echo = [8u8, 0, 0, 0, 0x42, 0x42, 0, 7, b'h', b'i'];
    for p in packet::build_icmp(IpAddr::V4(CLIENT_IP), IpAddr::V4(GATEWAY_IP), &echo, TUNNEL_MTU) {
        s.os.send(p).await;
    }
    let reply =
        s.os.recv_matching(Duration::from_secs(5), |p| {
            packet::parse_ip(p).is_some_and(|ip| ip.protocol == packet::PROTO_ICMP)
        })
        .await;
    let ip = packet::parse_ip(&reply).unwrap();
    let msg = ip.payload(&reply);
    assert_eq!(msg[0], 0, "echo reply");
    assert_eq!(&msg[4..], &echo[4..]);
    assert_eq!(packet::checksum(msg), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spoofed_source_addresses_are_dropped() {
    let echo = udp_echo_server().await;
    let mut s = setup(true).await;
    let spoofed = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 77)), 5000);
    for p in packet::build_udp(spoofed, echo, b"spoof", TUNNEL_MTU) {
        s.os.send(p).await;
    }
    let got = tokio::time::timeout(Duration::from_millis(500), s.os.from_engine.recv()).await;
    assert!(got.is_err(), "a spoofed packet must not produce a reply");
}

// ---------------------------------------------------------------------------------------------
// Pairing

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("lanvpn-e2e-{tag}-{}", keys::random_u64()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `(request id, stored client, error)` as reported by `PairingListener::on_finished`.
type Finished = (u64, Option<ClientRecord>, Option<String>);

struct TestListener {
    requests: StdMutex<mpsc::UnboundedSender<PairingRequest>>,
    finished: StdMutex<Vec<Finished>>,
}

impl PairingListener for TestListener {
    fn on_request(&self, request: PairingRequest) {
        let _ = self.requests.lock().unwrap().send(request);
    }

    fn on_finished(&self, request_id: u64, client: Option<ClientRecord>, error: Option<String>) {
        self.finished.lock().unwrap().push((request_id, client, error));
    }
}

/// Records the code shown to the client user and answers "codes match" automatically when
/// `auto_confirm` is set.
struct TestProgress {
    code: StdMutex<Option<String>>,
    confirmation: Arc<PairingConfirmation>,
    auto_confirm: bool,
}

impl TestProgress {
    fn new(auto_confirm: bool) -> Arc<Self> {
        Arc::new(Self { code: StdMutex::new(None), confirmation: PairingConfirmation::new(), auto_confirm })
    }

    fn code(&self) -> Option<String> {
        self.code.lock().unwrap().clone()
    }

    async fn wait_for_code(&self) -> String {
        for _ in 0..250 {
            if let Some(code) = self.code() {
                return code;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the client never showed a code");
    }
}

impl PairingProgress for TestProgress {
    fn on_code(&self, code: String) {
        *self.code.lock().unwrap() = Some(code);
        if self.auto_confirm {
            self.confirmation.confirm();
        }
    }
}

fn start_pairing(
    fx: &PairingFixture,
    target: PairingTarget,
    progress: &Arc<TestProgress>,
) -> tokio::task::JoinHandle<lanvpn::Result<lanvpn::store::GatewayProfile>> {
    tokio::spawn(lanvpn::pairing::client::pair(
        fx.client_store.clone(),
        target,
        SocketBinding::Default,
        progress.clone(),
        progress.confirmation.clone(),
    ))
}

fn manual_target(fx: &PairingFixture) -> PairingTarget {
    PairingTarget {
        hosts: vec!["127.0.0.1".into()],
        port: fx.port,
        gateway_public_key: None,
        token: None,
        gateway_name: None,
    }
}

struct PairingFixture {
    gateway_store: Arc<Store>,
    client_store: Arc<Store>,
    core: Arc<PairingServerCore>,
    listener: Arc<TestListener>,
    requests: mpsc::UnboundedReceiver<PairingRequest>,
    port: u16,
    dirs: Vec<PathBuf>,
}

impl Drop for PairingFixture {
    fn drop(&mut self) {
        for d in &self.dirs {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

async fn pairing_fixture() -> PairingFixture {
    let gdir = temp_dir("gw");
    let cdir = temp_dir("cl");
    let gateway_store = Store::open_dir(&gdir, "Gateway Phone").unwrap();
    let client_store = Store::open_dir(&cdir, "Client Tablet").unwrap();
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    gateway_store.set_gateway_port(port).unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    let listener = Arc::new(TestListener { requests: StdMutex::new(tx), finished: StdMutex::new(Vec::new()) });
    let core = PairingServerCore::new(gateway_store.clone(), listener.clone(), port);
    tokio::spawn(core.clone().serve(tcp));
    PairingFixture { gateway_store, client_store, core, listener, requests: rx, port, dirs: vec![gdir, cdir] }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qr_pairing_then_tunnel() {
    let echo = tcp_echo_server().await;
    let mut fx = pairing_fixture().await;
    let uri = fx.core.pairing_uri_for(&["127.0.0.1".to_string()]);
    let target = lanvpn::pairing::uri::parse(&uri).unwrap();
    assert_eq!(target.gateway_name.as_deref(), Some("Gateway Phone"));

    let progress = TestProgress::new(true);
    let pair = start_pairing(&fx, target, &progress);
    let request = tokio::time::timeout(Duration::from_secs(10), fx.requests.recv()).await.unwrap().unwrap();
    assert!(request.via_qr, "token from the QR code must be recognized");
    assert_eq!(request.client_name, "Client Tablet");
    assert_eq!(request.client_public_key, fx.client_store.identity().public_key);
    // Both screens show the same code.
    assert_eq!(progress.wait_for_code().await, request.code);
    fx.core.respond(request.id, true);
    let profile = pair.await.unwrap().unwrap();

    assert_eq!(profile.public_key, fx.gateway_store.identity().public_key);
    assert_eq!(profile.host, "127.0.0.1");
    let clients = fx.gateway_store.clients();
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0].address_v4, profile.client_address_v4);
    assert_eq!(clients[0].preshared_key, profile.preshared_key);
    assert_eq!(fx.client_store.gateways(), vec![profile.clone()]);
    let finished = fx.listener.finished.lock().unwrap().clone();
    assert_eq!(finished.len(), 1);
    assert!(finished[0].1.is_some());

    // Now bring up the tunnel exactly the way the FFI layer does, from the two stores.
    let (v4net, _) = fx.gateway_store.gateway_subnets().unwrap();
    let gateway_ip: Ipv4Addr = profile.gateway_address_v4.parse().unwrap();
    assert_eq!(gateway_ip, lanvpn::addr::nth_host_v4(&v4net, 1));
    let client_ip: Ipv4Addr = profile.client_address_v4.parse().unwrap();
    let mut stack = NetStackConfig::new(gateway_ip, None);
    stack.allow_loopback = true;
    let peers = clients
        .iter()
        .map(|c| PeerConfig {
            name: c.name.clone(),
            public_key: keys::decode_key(&c.public_key).unwrap(),
            preshared_key: Some(keys::decode_key(&c.preshared_key).unwrap()),
            address_v4: c.address_v4.parse().unwrap(),
            address_v6: c.address_v6.parse().ok(),
        })
        .collect();
    let gateway = GatewayEngine::start(GatewayConfig {
        keypair: fx.gateway_store.keypair(),
        listen: "127.0.0.1:0".parse().unwrap(),
        lan_binding: SocketBinding::Default,
        uplink_binding: SocketBinding::Default,
        peers,
        stack,
    })
    .await
    .unwrap();
    let (tun, mut os) = tun_pair();
    let client = ClientEngine::start(
        ClientConfig {
            keypair: fx.client_store.keypair(),
            gateway_public_key: keys::decode_key(&profile.public_key).unwrap(),
            preshared_key: Some(keys::decode_key(&profile.preshared_key).unwrap()),
            endpoint: gateway.local_addr(),
            lan_binding: SocketBinding::Default,
            keepalive: 25,
        },
        tun,
    )
    .await
    .unwrap();
    wait_connected(&client).await;
    let payload = pattern(300 * 1024);
    let out = tcp_exchange(&mut os, client_ip, gateway_ip, echo, &payload, 40100).await;
    assert_eq!(out, TcpOutcome::Echoed(payload));
    drop(client);
    drop(gateway);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_pairing_can_be_rejected() {
    let mut fx = pairing_fixture().await;
    let progress = TestProgress::new(true);
    let pair = start_pairing(&fx, manual_target(&fx), &progress);
    let request = tokio::time::timeout(Duration::from_secs(10), fx.requests.recv()).await.unwrap().unwrap();
    assert!(!request.via_qr);
    fx.core.respond(request.id, false);
    let err = pair.await.unwrap().unwrap_err();
    assert!(matches!(err, lanvpn::LanVpnError::Rejected), "{err:?}");
    assert!(fx.gateway_store.clients().is_empty());
    assert!(fx.client_store.gateways().is_empty());
    wait_finished(&fx.listener, 1).await;
    let finished = fx.listener.finished.lock().unwrap().clone();
    assert_eq!(finished[0].2, None, "the gateway user's own rejection is not an error");
}

async fn wait_finished(listener: &TestListener, n: usize) {
    for _ in 0..250 {
        if listener.finished.lock().unwrap().len() >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the gateway did not finish the request");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_approval_alone_stores_nothing() {
    let mut fx = pairing_fixture().await;
    let progress = TestProgress::new(false);
    let pair = start_pairing(&fx, manual_target(&fx), &progress);
    let request = tokio::time::timeout(Duration::from_secs(10), fx.requests.recv()).await.unwrap().unwrap();
    assert_eq!(progress.wait_for_code().await, request.code);
    fx.core.respond(request.id, true);
    // The client user has not confirmed the code yet: neither side may store anything.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(fx.gateway_store.clients().is_empty());
    assert!(fx.client_store.gateways().is_empty());
    assert!(!pair.is_finished());
    progress.confirmation.confirm();
    let profile = pair.await.unwrap().unwrap();
    assert_eq!(fx.gateway_store.clients().len(), 1);
    assert_eq!(fx.client_store.gateways(), vec![profile]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_can_reject_a_mismatching_code() {
    let mut fx = pairing_fixture().await;
    let progress = TestProgress::new(false);
    let pair = start_pairing(&fx, manual_target(&fx), &progress);
    let request = tokio::time::timeout(Duration::from_secs(10), fx.requests.recv()).await.unwrap().unwrap();
    progress.wait_for_code().await;
    fx.core.respond(request.id, true);
    progress.confirmation.cancel();
    let err = pair.await.unwrap().unwrap_err();
    assert!(matches!(err, lanvpn::LanVpnError::Cancelled), "{err:?}");
    wait_finished(&fx.listener, 1).await;
    let finished = fx.listener.finished.lock().unwrap().clone();
    assert!(finished[0].1.is_none());
    assert!(finished[0].2.as_deref().is_some_and(|e| e.contains("cancelled")), "{finished:?}");
    assert!(fx.gateway_store.clients().is_empty());
    assert!(fx.client_store.gateways().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_can_be_cancelled_before_the_code_is_shown() {
    let fx = pairing_fixture().await;
    let progress = TestProgress::new(false);
    progress.confirmation.cancel();
    let err = start_pairing(&fx, manual_target(&fx), &progress).await.unwrap().unwrap_err();
    assert!(matches!(err, lanvpn::LanVpnError::Cancelled), "{err:?}");
    assert!(fx.client_store.gateways().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_can_be_cancelled_after_confirming_while_waiting_for_approval() {
    let mut fx = pairing_fixture().await;
    let progress = TestProgress::new(true);
    let pair = start_pairing(&fx, manual_target(&fx), &progress);
    let request = tokio::time::timeout(Duration::from_secs(10), fx.requests.recv()).await.unwrap().unwrap();
    progress.wait_for_code().await;
    tokio::time::sleep(Duration::from_millis(100)).await; // the confirmation reaches the gateway
    progress.confirmation.cancel();
    let err = pair.await.unwrap().unwrap_err();
    assert!(matches!(err, lanvpn::LanVpnError::Cancelled), "{err:?}");
    // The gateway notices the client leaving; an approval afterwards stores nothing anywhere.
    wait_finished(&fx.listener, 1).await;
    fx.core.respond(request.id, true);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(fx.client_store.gateways().is_empty());
    assert!(fx.gateway_store.clients().is_empty());
    let finished = fx.listener.finished.lock().unwrap().clone();
    assert!(finished[0].1.is_none() && finished[0].2.as_deref().is_some_and(|e| e.contains("cancelled")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_a_client_closes_its_flows() {
    let echo = udp_echo_server().await;
    let mut s = setup(true).await;
    let client = SocketAddr::new(IpAddr::V4(CLIENT_IP), 6000);
    for p in packet::build_udp(client, echo, b"hi", TUNNEL_MTU) {
        s.os.send(p).await;
    }
    s.os.recv_matching(Duration::from_secs(5), |p| {
        packet::parse_ip(p).is_some_and(|ip| ip.protocol == packet::PROTO_UDP)
    })
    .await;
    let stats = || s.gateway.stack().stats().udp_mappings.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(stats(), 1);
    s.gateway.set_peers(Vec::new());
    for _ in 0..100 {
        if stats() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the removed client's UDP mapping is still alive");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qr_with_wrong_key_is_refused_by_the_client() {
    let fx = pairing_fixture().await;
    let target = PairingTarget {
        hosts: vec!["127.0.0.1".into()],
        port: fx.port,
        gateway_public_key: Some(KeyPair::generate().public_b64()),
        token: None,
        gateway_name: None,
    };
    let progress = TestProgress::new(true);
    let err = lanvpn::pairing::client::pair(
        fx.client_store.clone(),
        target,
        SocketBinding::Default,
        progress.clone(),
        progress.confirmation.clone(),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("identity"), "{err}");
    assert!(progress.code().is_none(), "no code must be shown for an impostor");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_stream_survives_slow_reader() {
    // The internet side reads slowly: back-pressure must hold data in buffers, not drop it.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let collected = Arc::new(StdMutex::new(Vec::new()));
    let sink = collected.clone();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        loop {
            tokio::time::sleep(Duration::from_millis(1)).await;
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    sink.lock().unwrap().extend_from_slice(&buf[..n]);
                    s.write_all(&buf[..n]).await.unwrap();
                }
            }
        }
    });
    let mut s = setup(true).await;
    let payload = pattern(512 * 1024);
    let out = tcp_exchange(&mut s.os, CLIENT_IP, GATEWAY_IP, addr, &payload, 40200).await;
    assert_eq!(out, TcpOutcome::Echoed(payload.clone()));
    assert_eq!(&collected.lock().unwrap()[..], &payload[..]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_falls_back_to_ipv6_and_dual_stack_gateway_serves_both() {
    let echo = tcp_echo_server().await;
    let gdir = temp_dir("v6-gw");
    let cdir = temp_dir("v6-cl");
    let gateway_store = Store::open_dir(&gdir, "Gateway Phone").unwrap();
    let client_store = Store::open_dir(&cdir, "Client Phone").unwrap();

    // Bind IPv6 pairing listener; pass a closed IPv4 address first in the QR URI to verify
    // `connect_first` connects over IPv6 and saves `::1` as the gateway host.
    let v6_tcp = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
    let port = v6_tcp.local_addr().unwrap().port();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let listener = Arc::new(TestListener { requests: StdMutex::new(tx), finished: StdMutex::new(Vec::new()) });
    let core = PairingServerCore::new(gateway_store.clone(), listener, port);
    let server_task = tokio::spawn(core.clone().serve_all(vec![v6_tcp]));

    let uri = core.pairing_uri_for(&["127.0.0.1".to_string(), "::1".to_string()]);
    let mut target = lanvpn::pairing::uri::parse(&uri).unwrap();
    // `127.0.0.1:port` has no listener, while `[::1]:port` is listening.
    target.hosts = vec!["127.0.0.1".to_string(), "::1".to_string()];
    let progress = TestProgress::new(true);
    let pair = tokio::spawn(lanvpn::pairing::client::pair(
        client_store.clone(),
        target,
        SocketBinding::Default,
        progress.clone(),
        progress.confirmation.clone(),
    ));
    let request = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.unwrap().unwrap();
    assert!(request.via_qr);
    assert_eq!(progress.wait_for_code().await, request.code);
    core.respond(request.id, true);
    let profile = pair.await.unwrap().unwrap();
    assert_eq!(profile.host, "::1");
    server_task.abort();

    // Start a dual-stack gateway (`0.0.0.0:0` -> binds both 0.0.0.0:P and [::]:P) and verify
    // both an IPv6 client and an IPv4 client pass traffic through it concurrently.
    let gw_keys = gateway_store.keypair();
    let c2_keys = KeyPair::generate();
    let c2_rec = gateway_store.add_client("Client 2", &c2_keys.public_bytes()).unwrap();
    let clients = gateway_store.clients();
    let (v4net, _) = gateway_store.gateway_subnets().unwrap();
    let gateway_ip = lanvpn::addr::nth_host_v4(&v4net, 1);
    let mut stack = NetStackConfig::new(gateway_ip, None);
    stack.allow_loopback = true;
    let peers = clients
        .iter()
        .map(|c| PeerConfig {
            name: c.name.clone(),
            public_key: keys::decode_key(&c.public_key).unwrap(),
            preshared_key: Some(keys::decode_key(&c.preshared_key).unwrap()),
            address_v4: c.address_v4.parse().unwrap(),
            address_v6: c.address_v6.parse().ok(),
        })
        .collect();
    let gateway = GatewayEngine::start(GatewayConfig {
        keypair: gw_keys.clone(),
        listen: "0.0.0.0:0".parse().unwrap(),
        lan_binding: SocketBinding::Default,
        uplink_binding: SocketBinding::Default,
        peers,
        stack,
    })
    .await
    .unwrap();
    let wg_port = gateway.local_addr().port();

    let (tun_v6, mut os_v6) = tun_pair();
    let client_v6 = ClientEngine::start(
        ClientConfig {
            keypair: client_store.keypair(),
            gateway_public_key: keys::decode_key(&profile.public_key).unwrap(),
            preshared_key: Some(keys::decode_key(&profile.preshared_key).unwrap()),
            endpoint: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), wg_port),
            lan_binding: SocketBinding::Default,
            keepalive: 25,
        },
        tun_v6,
    )
    .await
    .unwrap();
    wait_connected(&client_v6).await;

    let (tun_v4, mut os_v4) = tun_pair();
    let client_v4 = ClientEngine::start(
        ClientConfig {
            keypair: c2_keys,
            gateway_public_key: gw_keys.public_bytes(),
            preshared_key: Some(keys::decode_key(&c2_rec.preshared_key).unwrap()),
            endpoint: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), wg_port),
            lan_binding: SocketBinding::Default,
            keepalive: 25,
        },
        tun_v4,
    )
    .await
    .unwrap();
    wait_connected(&client_v4).await;

    let p1 = pattern(64 * 1024);
    let p2 = pattern(64 * 1024);
    let c1_ip: Ipv4Addr = profile.client_address_v4.parse().unwrap();
    let c2_ip: Ipv4Addr = c2_rec.address_v4.parse().unwrap();
    let (r1, r2) = tokio::join!(
        tcp_exchange(&mut os_v6, c1_ip, gateway_ip, echo, &p1, 40300),
        tcp_exchange(&mut os_v4, c2_ip, gateway_ip, echo, &p2, 40301),
    );
    assert_eq!(r1, TcpOutcome::Echoed(p1));
    assert_eq!(r2, TcpOutcome::Echoed(p2));

    drop(client_v6);
    drop(client_v4);
    drop(gateway);
    let _ = std::fs::remove_dir_all(gdir);
    let _ = std::fs::remove_dir_all(cdir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_endpoint_switches_while_handshaking() {
    let echo = tcp_echo_server().await;
    let gdir = temp_dir("roam-gw");
    let gateway_store = Store::open_dir(&gdir, "Gateway").unwrap();
    let gw_keys = gateway_store.keypair();
    let c_v6_keys = KeyPair::generate();
    let c_v4_keys = KeyPair::generate();
    let r1 = gateway_store.add_client("C1", &c_v6_keys.public_bytes()).unwrap();
    let r2 = gateway_store.add_client("C2", &c_v4_keys.public_bytes()).unwrap();
    let (v4net, _) = gateway_store.gateway_subnets().unwrap();
    let gateway_ip = lanvpn::addr::nth_host_v4(&v4net, 1);
    let mut stack = NetStackConfig::new(gateway_ip, None);
    stack.allow_loopback = true;
    let peers = gateway_store
        .clients()
        .iter()
        .map(|c| PeerConfig {
            name: c.name.clone(),
            public_key: keys::decode_key(&c.public_key).unwrap(),
            preshared_key: Some(keys::decode_key(&c.preshared_key).unwrap()),
            address_v4: c.address_v4.parse().unwrap(),
            address_v6: c.address_v6.parse().ok(),
        })
        .collect();
    let gateway = GatewayEngine::start(GatewayConfig {
        keypair: gw_keys.clone(),
        listen: "0.0.0.0:0".parse().unwrap(),
        lan_binding: SocketBinding::Default,
        uplink_binding: SocketBinding::Default,
        peers,
        stack,
    })
    .await
    .unwrap();
    let wg_port = gateway.local_addr().port();

    // Hold silent sockets so their ports cannot answer WireGuard handshakes.
    let dead_v6 = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
    let dead_v4 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_v6_addr = dead_v6.local_addr().unwrap();
    let dead_v4_addr = dead_v4.local_addr().unwrap();

    // Client 1 starts handshaking to an unreachable IPv6 address, then switches to IPv4.
    let (tun1, mut os1) = tun_pair();
    let client1 = ClientEngine::start(
        ClientConfig {
            keypair: c_v6_keys,
            gateway_public_key: gw_keys.public_bytes(),
            preshared_key: Some(keys::decode_key(&r1.preshared_key).unwrap()),
            endpoint: dead_v6_addr,
            lan_binding: SocketBinding::Default,
            keepalive: 25,
        },
        tun1,
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!client1.info().connected);
    client1.set_endpoint(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), wg_port)).unwrap();
    wait_connected(&client1).await;

    // Client 2 starts handshaking to an unreachable IPv4 address, then switches to IPv6.
    let (tun2, mut os2) = tun_pair();
    let client2 = ClientEngine::start(
        ClientConfig {
            keypair: c_v4_keys,
            gateway_public_key: gw_keys.public_bytes(),
            preshared_key: Some(keys::decode_key(&r2.preshared_key).unwrap()),
            endpoint: dead_v4_addr,
            lan_binding: SocketBinding::Default,
            keepalive: 25,
        },
        tun2,
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!client2.info().connected);
    client2.set_endpoint(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), wg_port)).unwrap();
    wait_connected(&client2).await;

    let payload = pattern(16 * 1024);
    let c1_ip: Ipv4Addr = r1.address_v4.parse().unwrap();
    let c2_ip: Ipv4Addr = r2.address_v4.parse().unwrap();
    let (res1, res2) = tokio::join!(
        tcp_exchange(&mut os1, c1_ip, gateway_ip, echo, &payload, 40400),
        tcp_exchange(&mut os2, c2_ip, gateway_ip, echo, &payload, 40401),
    );
    assert_eq!(res1, TcpOutcome::Echoed(payload.clone()));
    assert_eq!(res2, TcpOutcome::Echoed(payload));

    drop(client1);
    drop(client2);
    drop(gateway);
    drop(dead_v6);
    drop(dead_v4);
    let _ = std::fs::remove_dir_all(gdir);
}

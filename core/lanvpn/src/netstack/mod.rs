//! The gateway's userspace network stack.
//!
//! IP packets decrypted from WireGuard peers enter through [`NetStack::input`]. TCP is
//! terminated by smoltcp (one socket per flow, accepting any destination address) and each flow
//! is re-originated from a regular OS socket; UDP is NATed per client source address; ICMP echo
//! is answered or forwarded. Replies leave through a [`PacketSink`] (WireGuard encryption).
//!
//! A client's SYN is held (not handed to smoltcp) until the outbound connection succeeds; then a
//! socket is created and the SYN replayed, so clients see real "connection refused"/timeouts
//! instead of a connection that resets later, and pending connects cost no socket buffers.

pub mod device;
mod icmp;
mod tcp;
mod udp;

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use smoltcp::iface::{Config, Interface, PollIngressSingleResult, SocketHandle, SocketSet};
use smoltcp::socket::tcp as stcp;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address};
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio::task::{AbortHandle, JoinHandle};

use self::device::QueueDevice;
use self::icmp::{IcmpForwarder, IcmpKey};
use self::tcp::{FlowShared, SmolStream};
use self::udp::{UdpKey, UdpNat};
use crate::addr;
use crate::dns::DnsResponder;
use crate::keys::random_u64;
use crate::packet::{self, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};
use crate::sockopt::{self, SocketBinding};

/// Receives packets that the stack sends towards clients.
pub trait PacketSink: Send + Sync + 'static {
    fn send(&self, packet: &[u8]);
}

/// Static configuration of the stack.
#[derive(Debug, Clone)]
pub struct NetStackConfig {
    /// The gateway's own tunnel addresses (DNS responder, ping target).
    pub gateway_v4: Ipv4Addr,
    pub gateway_v6: Option<Ipv6Addr>,
    /// MTU of the tunnel (inner packets).
    pub mtu: usize,
    /// Per-direction buffer size of each TCP flow.
    pub tcp_buffer_size: usize,
    pub max_tcp_flows: usize,
    pub max_udp_mappings: usize,
    /// Limits per client address, so one client cannot exhaust the gateway for the others.
    pub max_tcp_flows_per_client: usize,
    pub max_pending_connects_per_client: usize,
    pub max_udp_mappings_per_client: usize,
    pub max_dns_in_flight_per_client: usize,
    /// Servers for DNS queries the gateway does not answer itself.
    pub dns_upstreams: Vec<SocketAddr>,
    /// Allow clients to reach the gateway's loopback interface (tests only).
    pub allow_loopback: bool,
}

impl NetStackConfig {
    pub fn new(gateway_v4: Ipv4Addr, gateway_v6: Option<Ipv6Addr>) -> Self {
        Self {
            gateway_v4,
            gateway_v6,
            mtu: crate::DEFAULT_MTU as usize,
            tcp_buffer_size: 128 * 1024,
            max_tcp_flows: 1024,
            max_udp_mappings: 1024,
            max_tcp_flows_per_client: 256,
            max_pending_connects_per_client: 64,
            max_udp_mappings_per_client: 256,
            max_dns_in_flight_per_client: 16,
            dns_upstreams: Vec::new(),
            allow_loopback: false,
        }
    }

    /// Scales flow limits and buffers down for memory-constrained processes (iOS extensions).
    pub fn constrained(mut self) -> Self {
        self.tcp_buffer_size = 32 * 1024;
        self.max_tcp_flows = 192;
        self.max_udp_mappings = 192;
        self.max_tcp_flows_per_client = 96;
        self.max_pending_connects_per_client = 32;
        self.max_udp_mappings_per_client = 96;
        self
    }
}

/// Counters exposed in the gateway status.
#[derive(Debug, Default)]
pub struct NetStackStats {
    pub packets_in: AtomicU64,
    pub dropped: AtomicU64,
    pub tcp_flows: AtomicU64,
    pub udp_mappings: AtomicU64,
    pub tcp_connect_failures: AtomicU64,
}

pub(crate) enum StackEvent {
    TcpConnected {
        key: FlowKey,
        generation: u64,
        result: io::Result<TcpStream>,
    },
    UdpClosed {
        key: UdpKey,
        generation: u64,
    },
    IcmpClosed {
        key: IcmpKey,
        generation: u64,
    },
    /// Drop all state of these client addresses (the peer was removed or replaced).
    ForgetClients(Vec<IpAddr>),
}

/// State shared with tasks spawned by the stack.
pub(crate) struct StackCtx {
    pub sink: Arc<dyn PacketSink>,
    pub events: mpsc::UnboundedSender<StackEvent>,
    pub uplink: Arc<RwLock<SocketBinding>>,
    pub stats: Arc<NetStackStats>,
    pub mtu: usize,
    pub start: std::time::Instant,
    pub gateway_v4: Ipv4Addr,
    pub gateway_v6: Option<Ipv6Addr>,
    pub allow_loopback: bool,
}

impl StackCtx {
    pub fn now_secs(&self) -> u64 {
        self.start.elapsed().as_secs()
    }

    pub fn uplink(&self) -> SocketBinding {
        self.uplink.read().unwrap().clone()
    }

    pub fn is_gateway_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => v4 == self.gateway_v4,
            IpAddr::V6(v6) => Some(v6) == self.gateway_v6,
        }
    }
}

/// Inner packets larger than this are dropped (clients use an MTU of at most 1420 bytes); bounds
/// the memory held by the input queue.
const MAX_INNER_PACKET: usize = 9216;

/// Handle to a running stack. Dropping it stops the stack and closes all flows.
pub struct NetStack {
    input: mpsc::Sender<Vec<u8>>,
    events: mpsc::UnboundedSender<StackEvent>,
    uplink: Arc<RwLock<SocketBinding>>,
    stats: Arc<NetStackStats>,
    dns: Arc<DnsResponder>,
    task: JoinHandle<()>,
}

impl NetStack {
    /// Starts the stack on the current tokio runtime.
    pub fn spawn(config: NetStackConfig, uplink: SocketBinding, sink: Arc<dyn PacketSink>) -> Self {
        sockopt::warm_nat64_prefix(&uplink);
        let (input_tx, input_rx) = mpsc::channel(2048);
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let uplink = Arc::new(RwLock::new(uplink));
        let stats = Arc::new(NetStackStats::default());
        let dns = Arc::new(DnsResponder::new(config.dns_upstreams.clone()));
        let ctx = Arc::new(StackCtx {
            sink,
            events: events_tx.clone(),
            uplink: uplink.clone(),
            stats: stats.clone(),
            mtu: config.mtu,
            start: std::time::Instant::now(),
            gateway_v4: config.gateway_v4,
            gateway_v6: config.gateway_v6,
            allow_loopback: config.allow_loopback,
        });
        let task = tokio::spawn(StackTask::new(config, ctx, dns.clone(), events_rx).run(input_rx));
        Self { input: input_tx, events: events_tx, uplink, stats, dns, task }
    }

    /// Whether the stack task is still running (it only ends if it panicked or was stopped).
    pub fn is_alive(&self) -> bool {
        !self.task.is_finished()
    }

    /// Replaces the DNS servers used for relayed queries.
    pub fn set_dns_upstreams(&self, upstreams: Vec<SocketAddr>) {
        self.dns.set_upstreams(upstreams);
    }

    /// Queues a packet received from a client. Returns false if it had to be dropped.
    pub fn input(&self, packet: Vec<u8>) -> bool {
        if packet.len() > MAX_INNER_PACKET {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        match self.input.try_send(packet) {
            Ok(()) => true,
            Err(_) => {
                self.stats.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Changes the network used for new outbound connections.
    pub fn set_uplink(&self, binding: SocketBinding) {
        sockopt::warm_nat64_prefix(&binding);
        *self.uplink.write().unwrap() = binding;
    }

    /// Closes every flow and mapping of these client addresses.
    pub fn forget_clients(&self, clients: Vec<IpAddr>) {
        let _ = self.events.send(StackEvent::ForgetClients(clients));
    }

    pub fn stats(&self) -> &NetStackStats {
        &self.stats
    }
}

impl Drop for NetStack {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct FlowKey {
    client: SocketAddr,
    remote: SocketAddr,
}

enum TcpFlow {
    /// Waiting for the outbound connection; holds the client's latest SYN to replay.
    Connecting {
        syn: Vec<u8>,
        generation: u64,
    },
    Open(OpenFlow),
}

struct OpenFlow {
    handle: SocketHandle,
    shared: Arc<FlowShared>,
    bridge: AbortHandle,
    fin_sent: bool,
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DNS_IN_FLIGHT: usize = 64;

struct StackTask {
    config: NetStackConfig,
    ctx: Arc<StackCtx>,
    iface: Interface,
    device: QueueDevice,
    sockets: SocketSet<'static>,
    flows: HashMap<FlowKey, TcpFlow>,
    next_connect_gen: u64,
    udp: UdpNat,
    icmp: IcmpForwarder,
    dns: Arc<DnsResponder>,
    dns_slots: Arc<Semaphore>,
    dns_client_slots: HashMap<IpAddr, Arc<Semaphore>>,
    events_rx: mpsc::UnboundedReceiver<StackEvent>,
    notify: Arc<Notify>,
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    IpAddress::from(ip)
}

impl StackTask {
    fn new(
        config: NetStackConfig,
        ctx: Arc<StackCtx>,
        dns: Arc<DnsResponder>,
        events_rx: mpsc::UnboundedReceiver<StackEvent>,
    ) -> Self {
        let mut device = QueueDevice::new(config.mtu);
        let mut iface_config = Config::new(HardwareAddress::Ip);
        iface_config.random_seed = random_u64();
        let now = smoltcp::time::Instant::from_micros(0);
        let mut iface = Interface::new(iface_config, &mut device, now);
        // With AnyIP, a catch-all address plus default routes makes smoltcp accept segments
        // for every destination; sockets listen on the exact destination of each flow.
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(0, 0, 0, 1), 0));
            let _ = addrs.push(IpCidr::new(IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 1), 0));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
        let _ = iface.routes_mut().add_default_ipv6_route(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1));
        iface.set_any_ip(true);

        Self {
            udp: UdpNat::new(config.max_udp_mappings, config.max_udp_mappings_per_client),
            icmp: IcmpForwarder::new(),
            dns,
            dns_slots: Arc::new(Semaphore::new(MAX_DNS_IN_FLIGHT)),
            dns_client_slots: HashMap::new(),
            config,
            ctx,
            iface,
            device,
            sockets: SocketSet::new(Vec::new()),
            flows: HashMap::new(),
            next_connect_gen: 1,
            events_rx,
            notify: Arc::new(Notify::new()),
        }
    }

    fn now(&self) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_micros(self.ctx.start.elapsed().as_micros() as i64)
    }

    async fn run(mut self, mut input: mpsc::Receiver<Vec<u8>>) {
        loop {
            let mut budget = 512;
            loop {
                match input.try_recv() {
                    Ok(p) => {
                        self.handle_packet(p);
                        budget -= 1;
                        if budget == 0 {
                            break;
                        }
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => return,
                }
            }
            while let Ok(ev) = self.events_rx.try_recv() {
                self.handle_event(ev);
            }
            self.pump();
            if budget == 0 {
                tokio::task::yield_now().await;
                continue;
            }
            let delay = self.next_poll_delay();
            tokio::select! {
                p = input.recv() => match p {
                    Some(p) => self.handle_packet(p),
                    None => return,
                },
                Some(ev) = self.events_rx.recv() => self.handle_event(ev),
                _ = self.notify.notified() => {}
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }

    fn next_poll_delay(&mut self) -> Duration {
        let now = self.now();
        self.iface
            .poll_delay(now, &self.sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or(Duration::from_secs(5))
            .clamp(Duration::from_millis(1), Duration::from_secs(5))
    }

    /// Runs smoltcp and moves data between sockets and bridges until nothing changes.
    fn pump(&mut self) {
        for _ in 0..32 {
            let now = self.now();
            self.iface.poll(now, &mut self.device, &mut self.sockets);
            self.flush();
            if !self.service_flows() {
                break;
            }
        }
        let now = self.now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        self.flush();
        self.ctx.stats.tcp_flows.store(self.flows.len() as u64, Ordering::Relaxed);
        self.ctx.stats.udp_mappings.store(self.udp.len() as u64, Ordering::Relaxed);
    }

    fn flush(&mut self) {
        for p in self.device.tx.drain(..) {
            self.ctx.sink.send(&p);
        }
    }

    fn ingress(&mut self) {
        loop {
            let now = self.now();
            if matches!(
                self.iface.poll_ingress_single(now, &mut self.device, &mut self.sockets),
                PollIngressSingleResult::None
            ) {
                break;
            }
        }
    }

    /// Hands a packet to smoltcp (which answers segments without a socket with a RST).
    fn feed_smoltcp(&mut self, pkt: Vec<u8>) {
        self.device.rx.push_back(pkt);
        self.ingress();
    }

    fn handle_packet(&mut self, pkt: Vec<u8>) {
        self.ctx.stats.packets_in.fetch_add(1, Ordering::Relaxed);
        let Some(ip) = packet::parse_ip(&pkt) else {
            self.ctx.stats.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if ip.is_fragment {
            self.ctx.stats.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        match ip.protocol {
            PROTO_TCP => self.handle_tcp(pkt, ip),
            PROTO_UDP => self.handle_udp(&pkt, &ip),
            PROTO_ICMP | PROTO_ICMPV6 => self.icmp.handle(&self.ctx, &pkt, &ip),
            _ => {
                self.ctx.stats.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn dns_client_slots(&mut self, client: IpAddr) -> Arc<Semaphore> {
        let per_client = self.config.max_dns_in_flight_per_client;
        self.dns_client_slots.entry(client).or_insert_with(|| Arc::new(Semaphore::new(per_client))).clone()
    }

    fn handle_udp(&mut self, pkt: &[u8], ip: &packet::IpHeader) {
        let Some(u) = packet::parse_udp(pkt, ip) else {
            return;
        };
        let client = SocketAddr::new(ip.src, u.src_port);
        let dst = SocketAddr::new(ip.dst, u.dst_port);
        let payload = &pkt[u.payload.clone()];
        if self.ctx.is_gateway_ip(ip.dst) {
            if u.dst_port == 53 {
                let client_slots = self.dns_client_slots(ip.src);
                let (Ok(permit), Ok(client_permit)) =
                    (self.dns_slots.clone().try_acquire_owned(), client_slots.try_acquire_owned())
                else {
                    self.ctx.stats.dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                let dns = self.dns.clone();
                let ctx = self.ctx.clone();
                let binding = ctx.uplink();
                let query = payload.to_vec();
                tokio::spawn(async move {
                    if let Some(resp) = dns.respond(&query, &binding).await {
                        for p in packet::build_udp(dst, client, &resp, ctx.mtu) {
                            ctx.sink.send(&p);
                        }
                    }
                    drop((permit, client_permit));
                });
            }
            return;
        }
        if addr::is_forbidden_destination(ip.dst, self.config.allow_loopback) {
            return;
        }
        self.udp.send(&self.ctx, client, dst, payload);
    }

    /// Whether `client` may open another flow (global and per-client limits).
    fn may_open_flow(&self, client: IpAddr) -> bool {
        if self.flows.len() >= self.config.max_tcp_flows {
            return false;
        }
        let (mut total, mut pending) = (0usize, 0usize);
        for (key, flow) in &self.flows {
            if key.client.ip() == client {
                total += 1;
                pending += matches!(flow, TcpFlow::Connecting { .. }) as usize;
            }
        }
        total < self.config.max_tcp_flows_per_client && pending < self.config.max_pending_connects_per_client
    }

    fn handle_tcp(&mut self, pkt: Vec<u8>, ip: packet::IpHeader) {
        let Some(t) = packet::parse_tcp(&pkt, &ip) else {
            return;
        };
        let key = FlowKey { client: SocketAddr::new(ip.src, t.src_port), remote: SocketAddr::new(ip.dst, t.dst_port) };
        match self.flows.get_mut(&key) {
            Some(TcpFlow::Connecting { syn, .. }) => {
                if t.rst {
                    // The client gave up; the connect result will be discarded.
                    self.flows.remove(&key);
                } else if t.syn && !t.ack {
                    *syn = pkt; // retransmission: replay the latest one
                }
                // Nothing else is valid before our SYN|ACK; don't let smoltcp reset it.
                return;
            }
            Some(TcpFlow::Open(_)) => {
                self.feed_smoltcp(pkt);
                return;
            }
            None => {}
        }
        if t.syn && !t.ack && !t.rst && self.may_open_flow(key.client.ip()) {
            if self.ctx.is_gateway_ip(key.remote.ip()) {
                if key.remote.port() == 53 {
                    self.open_local_dns_tcp(key, pkt);
                    return;
                }
            } else if !addr::is_forbidden_destination(key.remote.ip(), self.config.allow_loopback) {
                let generation = self.next_connect_gen;
                self.next_connect_gen += 1;
                self.flows.insert(key, TcpFlow::Connecting { syn: pkt, generation });
                let events = self.ctx.events.clone();
                let binding = self.ctx.uplink();
                tokio::spawn(async move {
                    let result = sockopt::tcp_connect(key.remote, &binding, CONNECT_TIMEOUT).await;
                    let _ = events.send(StackEvent::TcpConnected { key, generation, result });
                });
                return;
            }
        }
        // Refused SYN or a segment of an unknown flow: smoltcp answers with a RST.
        self.feed_smoltcp(pkt);
    }

    fn new_socket(&self) -> stcp::Socket<'static> {
        let size = self.config.tcp_buffer_size;
        let mut sock =
            stcp::Socket::new(stcp::SocketBuffer::new(vec![0u8; size]), stcp::SocketBuffer::new(vec![0u8; size]));
        sock.set_nagle_enabled(false);
        // Immediate ACKs: flows are removed right after TIME-WAIT is entered, so the final ACK
        // must not be delayed.
        sock.set_ack_delay(None);
        sock.set_congestion_control(stcp::CongestionControl::Cubic);
        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(75)));
        sock.set_timeout(Some(smoltcp::time::Duration::from_secs(240)));
        sock
    }

    fn accept_open_flow<F, Fut>(&mut self, key: FlowKey, syn: Vec<u8>, spawn_task: F)
    where
        F: FnOnce(SmolStream) -> Fut,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let mut sock = self.new_socket();
        let endpoint = IpListenEndpoint { addr: Some(to_smol_ip(key.remote.ip())), port: key.remote.port() };
        if sock.listen(endpoint).is_err() {
            return;
        }
        let handle = self.sockets.add(sock);
        self.feed_smoltcp(syn);
        let sock = self.sockets.get::<stcp::Socket>(handle);
        let expected = (to_smol_ip(key.client.ip()), key.client.port());
        let accepted = sock.state() == stcp::State::SynReceived
            && sock.remote_endpoint().map(|e| (e.addr, e.port)) == Some(expected);
        if !accepted {
            self.sockets.remove(handle);
            return;
        }
        let shared = Arc::new(FlowShared::new(self.config.tcp_buffer_size));
        let bridge = tokio::spawn(spawn_task(SmolStream::new(shared.clone(), self.notify.clone()))).abort_handle();
        self.flows.insert(key, TcpFlow::Open(OpenFlow { handle, shared, bridge, fin_sent: false }));
    }

    fn open_local_dns_tcp(&mut self, key: FlowKey, syn: Vec<u8>) {
        let dns = self.dns.clone();
        let binding = self.ctx.uplink();
        self.accept_open_flow(key, syn, move |local| DnsResponder::serve_tcp(dns, local, binding));
    }

    fn on_tcp_connected(&mut self, key: FlowKey, generation: u64, result: io::Result<TcpStream>) {
        let syn = match self.flows.get(&key) {
            Some(TcpFlow::Connecting { syn, generation: g }) if *g == generation => syn.clone(),
            _ => return, // the client gave up or replaced the flow meanwhile; drop the stream
        };
        self.flows.remove(&key);
        let stream = match result {
            Ok(stream) => stream,
            Err(e) => {
                let n = self.ctx.stats.tcp_connect_failures.fetch_add(1, Ordering::Relaxed) + 1;
                log::debug!("tcp: connect for a client flow failed (#{n}): {e}");
                // No socket listens for it, so smoltcp answers the replayed SYN with a RST.
                self.feed_smoltcp(syn);
                return;
            }
        };
        self.accept_open_flow(key, syn, move |local| tcp::bridge(stream, local));
    }

    fn handle_event(&mut self, ev: StackEvent) {
        match ev {
            StackEvent::TcpConnected { key, generation, result } => self.on_tcp_connected(key, generation, result),
            StackEvent::UdpClosed { key, generation } => self.udp.on_closed(key, generation),
            StackEvent::IcmpClosed { key, generation } => self.icmp.on_closed(key, generation),
            StackEvent::ForgetClients(clients) => self.forget_clients(&clients),
        }
    }

    fn forget_clients(&mut self, clients: &[IpAddr]) {
        let set: HashSet<IpAddr> = clients.iter().copied().collect();
        let doomed: Vec<FlowKey> = self.flows.keys().filter(|k| set.contains(&k.client.ip())).copied().collect();
        for key in doomed {
            if let Some(TcpFlow::Open(flow)) = self.flows.get(&key) {
                self.sockets.get_mut::<stcp::Socket>(flow.handle).abort();
            }
            self.remove_flow(&key);
        }
        self.udp.forget(&set);
        self.icmp.forget(&set);
        for ip in &set {
            self.dns_client_slots.remove(ip);
        }
        log::info!("closed the flows of {} removed client address(es)", set.len());
    }

    /// Moves bytes between smoltcp sockets and bridges; returns true if anything moved.
    fn service_flows(&mut self) -> bool {
        let mut moved = false;
        let mut dead: Vec<FlowKey> = Vec::new();
        let StackTask { flows, sockets, .. } = self;
        for (key, flow) in flows.iter_mut() {
            let TcpFlow::Open(flow) = flow else {
                continue;
            };
            let sock = sockets.get_mut::<stcp::Socket>(flow.handle);
            if sock.state() == stcp::State::Listen {
                // The client reset the connection before it was established.
                dead.push(*key);
                continue;
            }
            let cap = flow.shared.cap;
            let mut st = flow.shared.lock();
            if st.abort && sock.state() != stcp::State::Closed {
                sock.abort();
                moved = true;
            }

            // Client -> internet.
            let mut wake_reader = false;
            while sock.can_recv() && st.to_remote.len() < cap {
                let space = cap - st.to_remote.len();
                let r = sock.recv(|data| {
                    let n = data.len().min(space);
                    st.to_remote.extend(&data[..n]);
                    (n, n)
                });
                match r {
                    Ok(n) if n > 0 => {
                        wake_reader = true;
                        moved = true;
                    }
                    _ => break,
                }
            }
            let state = sock.state();
            if !st.client_eof
                && sock.recv_queue() == 0
                && matches!(
                    state,
                    stcp::State::CloseWait | stcp::State::LastAck | stcp::State::Closing | stcp::State::TimeWait
                )
            {
                st.client_eof = true;
                wake_reader = true;
            }

            // Internet -> client.
            let mut wake_writer = false;
            while sock.can_send() && !st.to_client.is_empty() {
                let r = sock.send(|buf| {
                    let n = buf.len().min(st.to_client.len());
                    let (a, b) = st.to_client.as_slices();
                    let from_a = n.min(a.len());
                    buf[..from_a].copy_from_slice(&a[..from_a]);
                    if n > from_a {
                        buf[from_a..n].copy_from_slice(&b[..n - from_a]);
                    }
                    st.to_client.drain(..n);
                    (n, n)
                });
                match r {
                    Ok(n) if n > 0 => {
                        wake_writer = true;
                        moved = true;
                    }
                    _ => break,
                }
            }
            if st.remote_eof
                && st.to_client.is_empty()
                && !flow.fin_sent
                && matches!(state, stcp::State::Established | stcp::State::CloseWait)
            {
                sock.close();
                flow.fin_sent = true;
                moved = true;
            }

            let state = sock.state();
            if state == stcp::State::Closed && !(st.client_eof && flow.fin_sent) && !st.reset {
                // Reset by the client, timed out, or aborted: stop the bridge even if it is not
                // currently polling the client side (e.g. waiting on a silent server).
                st.reset = true;
                wake_reader = true;
                wake_writer = true;
                flow.bridge.abort();
            }
            if matches!(state, stcp::State::Closed | stcp::State::TimeWait) && st.bridge_done {
                dead.push(*key);
            }
            let r = if wake_reader { st.read_waker.take() } else { None };
            let w = if wake_writer { st.write_waker.take() } else { None };
            drop(st);
            if let Some(r) = r {
                r.wake();
            }
            if let Some(w) = w {
                w.wake();
            }
        }
        for key in dead {
            self.remove_flow(&key);
        }
        moved
    }

    fn remove_flow(&mut self, key: &FlowKey) {
        if let Some(TcpFlow::Open(flow)) = self.flows.remove(key) {
            flow.shared.reset();
            flow.bridge.abort();
            self.sockets.remove(flow.handle);
        }
    }
}

impl Drop for StackTask {
    fn drop(&mut self) {
        // Stop every bridge task so its OS socket gets closed, even if it is not polling.
        for (_, flow) in self.flows.drain() {
            if let TcpFlow::Open(flow) = flow {
                flow.shared.reset();
                flow.bridge.abort();
            }
        }
        self.udp.clear();
    }
}

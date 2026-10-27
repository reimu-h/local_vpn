import Foundation
import Network
import NetworkExtension

/// Runs inside the iOS Network Extension (`app.lanvpn.tunnel`) and supports
/// both **Client** mode (routing traffic into the utun interface and over WireGuard
/// to a LAN gateway) and **Gateway** mode (keeping a WireGuard responder + userspace
/// NAT stack alive in the background while using a local-only dummy tunnel configuration
/// that does not alter the iPhone/iPad's own default route).
final class PacketTunnelProvider: NEPacketTunnelProvider {

    /// Serializes all access to the mutable state below: NetworkExtension, the app's messages and
    /// the network monitors call in on different threads.
    private let queue = DispatchQueue(label: "app.lanvpn.tunnel.provider")
    private var store: Store?
    private var gateway: Gateway?
    private var clientTunnel: ClientTunnel?
    private var mode: String = "client"
    private var preferCellular: Bool = true
    private var uplinkObserverId: UUID?
    private var pathMonitor: NWPathMonitor?
    private var sawInitialPath = false
    private var watchdogTimer: DispatchSourceTimer?

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        initLogging(level: .info)
        setLogSink(sink: OsLogSink(category: "tunnel"))
        _ = GatewayUplinkMonitor.shared

        // Without the App Group the extension would silently create an identity of its own,
        // different from the app's and unknown to the paired devices.
        guard let storeDir = LanVpnAppGroup.sharedStoreDirectoryPath() else {
            completionHandler(tunnelError(
                3,
                "The App Group \(LanVpnAppGroup.groupId) is not available to the tunnel extension. "
                    + "Add it to the App Groups capability of both the app and the extension."
            ))
            return
        }

        let protoConfig = protocolConfiguration as? NETunnelProviderProtocol
        let providerConfig = protoConfig?.providerConfiguration ?? [:]
        let requestedMode = (options?["mode"] as? String)
            ?? (providerConfig["mode"] as? String)
            ?? "client"
        let preferCellular = (providerConfig["prefer_cellular"] as? Bool) ?? true
        let gatewayPk = (options?["gateway_public_key"] as? String)
            ?? (providerConfig["gateway_public_key"] as? String)

        queue.async {
            self.mode = requestedMode
            do {
                let openedStore = try Store.open(
                    dir: storeDir,
                    defaultDeviceName: "iOS Device"
                )
                self.store = openedStore

                if requestedMode == "gateway" {
                    self.startGatewayMode(
                        store: openedStore,
                        preferCellular: preferCellular,
                        completionHandler: completionHandler
                    )
                } else {
                    guard let gatewayPk = gatewayPk, !gatewayPk.isEmpty else {
                        throw tunnelError(1, "Missing gateway_public_key")
                    }
                    try self.startClientMode(
                        store: openedStore,
                        gatewayPublicKey: gatewayPk,
                        completionHandler: completionHandler
                    )
                }
            } catch {
                completionHandler(readableError(error))
            }
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        queue.async {
            self.cleanupOnQueue()
            completionHandler()
        }
    }

    /// Called on `queue`.
    private func cleanupOnQueue() {
        watchdogTimer?.cancel()
        watchdogTimer = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        if let id = uplinkObserverId {
            GatewayUplinkMonitor.shared.removeObserver(id)
            uplinkObserverId = nil
        }
        clientTunnel?.stop()
        clientTunnel = nil
        gateway?.stop()
        gateway = nil
    }

    /// Called on `queue`. Tears down the tunnel session if the Rust engine exits on its own.
    private func startWatchdog() {
        watchdogTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 2, repeating: 2)
        timer.setEventHandler { [weak self] in
            guard let self = self else { return }
            if self.mode == "gateway" {
                if let gw = self.gateway, !gw.isRunning() {
                    self.cleanupOnQueue()
                    self.cancelTunnelWithError(tunnelError(6, "The gateway stopped unexpectedly"))
                }
            } else if let tunnel = self.clientTunnel, !tunnel.status().running {
                self.cleanupOnQueue()
                self.cancelTunnelWithError(tunnelError(7, "The client tunnel stopped unexpectedly"))
            }
        }
        timer.resume()
        watchdogTimer = timer
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard let req = try? JSONDecoder().decode(TunnelIpcRequest.self, from: messageData) else {
            completionHandler?(nil)
            return
        }

        queue.async {
            var logs: [String]?
            switch req.command {
            case "reload_peers":
                try? self.gateway?.reloadPeers()
            case "set_endpoint":
                if let host = req.host, let port = req.port {
                    try? self.clientTunnel?.setEndpoint(host: host, port: port)
                }
            case "set_uplink":
                if let pref = req.preferCellular {
                    self.preferCellular = pref
                    try? self.gateway?.setBindings(
                        lanBinding: .default,
                        uplinkBinding: GatewayUplink.binding(preferCellular: pref)
                    )
                }
            case "logs":
                logs = recentLogs(max: 200)
            default:
                break
            }

            let response = TunnelIpcResponse(
                mode: self.mode,
                gatewayStatusJson: self.gateway?.statusJson(),
                clientStatusJson: self.clientTunnel?.statusJson(),
                logs: logs
            )
            let encoded = try? JSONEncoder().encode(response)
            completionHandler?(encoded)
        }
    }

    // MARK: - Client Mode

    /// Called on `queue`.
    private func startClientMode(
        store: Store,
        gatewayPublicKey: String,
        completionHandler: @escaping (Error?) -> Void
    ) throws {
        let netSettings = try store.clientNetworkSettings(gatewayPublicKey: gatewayPublicKey)

        let tunnelSettings = NEPacketTunnelNetworkSettings(
            tunnelRemoteAddress: netSettings.gatewayHost
        )
        tunnelSettings.mtu = NSNumber(value: netSettings.mtu)

        // IPv4 address & routes
        let ipv4Settings = NEIPv4Settings(
            addresses: [netSettings.addressV4],
            subnetMasks: ["255.255.255.0"]
        )
        var includedV4: [NEIPv4Route] = []
        var excludedV4: [NEIPv4Route] = []

        for cidr in netSettings.includedRoutes {
            if let r = parseIPv4Route(cidr) {
                includedV4.append(r)
            }
        }
        for cidr in netSettings.excludedRoutes {
            if let r = parseIPv4Route(cidr) {
                excludedV4.append(r)
            }
        }
        ipv4Settings.includedRoutes = includedV4
        ipv4Settings.excludedRoutes = excludedV4
        tunnelSettings.ipv4Settings = ipv4Settings

        // IPv6 address & routes (optional)
        if let v6Addr = netSettings.addressV6 {
            let ipv6Settings = NEIPv6Settings(
                addresses: [v6Addr],
                networkPrefixLengths: [NSNumber(value: 64)]
            )
            var includedV6: [NEIPv6Route] = []
            var excludedV6: [NEIPv6Route] = []
            for cidr in netSettings.includedRoutes {
                if let r = parseIPv6Route(cidr) {
                    includedV6.append(r)
                }
            }
            for cidr in netSettings.excludedRoutes {
                if let r = parseIPv6Route(cidr) {
                    excludedV6.append(r)
                }
            }
            ipv6Settings.includedRoutes = includedV6
            ipv6Settings.excludedRoutes = excludedV6
            tunnelSettings.ipv6Settings = ipv6Settings
        }

        // DNS settings (answered by the LAN gateway's built-in DNS responder)
        let dnsSettings = NEDNSSettings(servers: netSettings.dnsServers)
        dnsSettings.matchDomains = [""]
        tunnelSettings.dnsSettings = dnsSettings

        setTunnelNetworkSettings(tunnelSettings) { [weak self] error in
            if let error = error {
                completionHandler(error)
                return
            }
            guard let self = self else {
                completionHandler(tunnelError(5, "The tunnel provider was released while starting"))
                return
            }
            self.queue.async {
                let utunFd = findTunnelFd()
                if utunFd < 0 {
                    completionHandler(tunnelError(2, "Failed to locate utun file descriptor"))
                    return
                }
                do {
                    // The provider's own sockets bypass its tunnel, so the default network is
                    // safe (a fixed en0 would break Ethernet); `startPathMonitor` rebinds the
                    // socket when the device moves to another network.
                    let opts = ClientTunnelOptions(
                        lanBinding: .default,
                        tunPacketInfo: true,
                        ownsTunFd: false
                    )
                    self.clientTunnel = try ClientTunnel.start(
                        store: store,
                        gatewayPublicKey: gatewayPublicKey,
                        tunFd: utunFd,
                        options: opts
                    )
                    self.startPathMonitor()
                    self.startWatchdog()
                    completionHandler(nil)
                } catch {
                    completionHandler(readableError(error))
                }
            }
        }
    }

    /// Called on `queue`. Re-creates the client socket after network changes (e.g. Wi-Fi to
    /// cellular), since the old socket may stay tied to a network that is gone.
    private func startPathMonitor() {
        pathMonitor?.cancel()
        sawInitialPath = false
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self else { return }
            // The first update describes the network the tunnel has just started on.
            guard self.sawInitialPath else {
                self.sawInitialPath = true
                return
            }
            guard path.status == .satisfied else { return }
            try? self.clientTunnel?.rebind(lanBinding: .default)
        }
        monitor.start(queue: queue)
        pathMonitor = monitor
    }

    // MARK: - Gateway Mode

    /// Called on `queue`.
    private func startGatewayMode(
        store: Store,
        preferCellular: Bool,
        completionHandler: @escaping (Error?) -> Void
    ) {
        self.preferCellular = preferCellular
        // Configure a local-only /32 address with no included routes so iOS keeps the
        // Network Extension running in the background without capturing local traffic.
        let dummyIp = "10.254.254.1"
        let tunnelSettings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: dummyIp)
        let ipv4Settings = NEIPv4Settings(addresses: [dummyIp], subnetMasks: ["255.255.255.255"])
        ipv4Settings.includedRoutes = []
        tunnelSettings.ipv4Settings = ipv4Settings

        setTunnelNetworkSettings(tunnelSettings) { [weak self] error in
            if let error = error {
                completionHandler(error)
                return
            }
            guard let self = self else {
                completionHandler(tunnelError(5, "The tunnel provider was released while starting"))
                return
            }
            self.queue.async {
                do {
                    let gw = Gateway(store: store)
                    let options = GatewayOptions(
                        lanBinding: .default,
                        uplinkBinding: GatewayUplink.binding(preferCellular: preferCellular),
                        dnsServers: [],
                        tcpBufferKib: 0,
                        maxTcpFlows: 0,
                        // Packet tunnel extensions are limited to about 50 MB of memory.
                        lowMemory: true
                    )
                    try gw.start(options: options)
                    self.gateway = gw
                    if let oldId = self.uplinkObserverId {
                        GatewayUplinkMonitor.shared.removeObserver(oldId)
                    }
                    self.uplinkObserverId = GatewayUplinkMonitor.shared.addObserver { [weak self] in
                        guard let self = self else { return }
                        self.queue.async {
                            try? self.gateway?.setBindings(
                                lanBinding: .default,
                                uplinkBinding: GatewayUplink.binding(preferCellular: self.preferCellular)
                            )
                        }
                    }
                    self.startWatchdog()
                    completionHandler(nil)
                } catch {
                    completionHandler(readableError(error))
                }
            }
        }
    }

    // MARK: - Route Helpers

    private func parseIPv4Route(_ cidr: String) -> NEIPv4Route? {
        if cidr.contains(":") { return nil }
        let parts = cidr.split(separator: "/")
        guard parts.count == 2, let prefix = Int(parts[1]) else { return nil }
        let addr = String(parts[0])
        if prefix == 0 {
            return NEIPv4Route.default()
        }
        return NEIPv4Route(
            destinationAddress: addr,
            subnetMask: ipv4MaskString(prefixLen: prefix)
        )
    }

    private func parseIPv6Route(_ cidr: String) -> NEIPv6Route? {
        if !cidr.contains(":") { return nil }
        let parts = cidr.split(separator: "/")
        guard parts.count == 2, let prefix = Int(parts[1]) else { return nil }
        let addr = String(parts[0])
        if prefix == 0 {
            return NEIPv6Route.default()
        }
        return NEIPv6Route(
            destinationAddress: addr,
            networkPrefixLength: NSNumber(value: prefix)
        )
    }

    private func ipv4MaskString(prefixLen: Int) -> String {
        let clamped = max(0, min(32, prefixLen))
        let mask: UInt32 = clamped == 0 ? 0 : (~UInt32(0) << (32 - clamped))
        let b0 = (mask >> 24) & 0xff
        let b1 = (mask >> 16) & 0xff
        let b2 = (mask >> 8) & 0xff
        let b3 = mask & 0xff
        return "\(b0).\(b1).\(b2).\(b3)"
    }
}

private func tunnelError(_ code: Int, _ message: String) -> NSError {
    NSError(
        domain: "app.lanvpn.tunnel",
        code: code,
        userInfo: [NSLocalizedDescriptionKey: message]
    )
}

/// `error` with a readable description for NetworkExtension: a core error describes itself as a
/// debug dump of the enum case.
private func readableError(_ error: Error) -> Error {
    guard error is LanVpnError else { return error }
    return tunnelError(4, userFacingMessage(error))
}

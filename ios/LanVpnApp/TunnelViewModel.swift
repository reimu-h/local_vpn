import Foundation
#if !LANVPN_NO_EXTENSION
import NetworkExtension
#endif
import UIKit

enum IosPairingState: Equatable {
    case idle
    case connecting(host: String, port: UInt16)
    /// The user compares `code` with the gateway's screen, then confirms or cancels.
    case confirmCode(host: String, code: String)
    /// The user confirmed the code; the gateway's user still has to approve.
    case waitingApproval(host: String, code: String)
    case succeeded(gatewayName: String, assignedIp: String)
    case failed(reason: String)
}

/// App state and actions. Builds with the packet tunnel extension run the client tunnel and the
/// gateway in the extension. Builds without it (`LANVPN_NO_EXTENSION`, for free developer
/// accounts) only offer the gateway, which runs in the app process while the app is open.
@MainActor
final class TunnelViewModel: ObservableObject {

#if LANVPN_NO_EXTENSION
    /// Client mode needs the packet tunnel extension.
    let supportsClientMode = false
    private var inAppGateway: Gateway?
    private let backgroundKeepAlive = BackgroundKeepAlive()
#else
    let supportsClientMode = true
    /// The app's VPN configuration, cached so that the status poll does not reload it every
    /// second. Reloaded when a tunnel starts and when the app returns to the foreground.
    private var tunnelManager: NETunnelProviderManager?
    private var tunnelManagerGeneration = 0
    private var vpnStatusObserver: NSObjectProtocol?
    /// Set while a tunnel is being started, so that double taps cannot create a second
    /// configuration or interleave two starts.
    private var tunnelStartInProgress = false
    /// Candidate endpoint being probed while the active tunnel is handshaking; saved into the
    /// store only after a WireGuard handshake succeeds through it.
    private var pendingEndpoint: (publicKey: String, host: String, port: UInt16)?
    private var endpointProbeAttemptAt: Date = .distantPast
    private static let endpointProbeInterval: TimeInterval = 5.0
#endif

    private let store: Store
    private let bonjour = BonjourService()
    private var pairingServer: PairingServer?
    private var pairingTimeoutTask: Task<Void, Never>?
    private var pollTimer: Timer?
    private var uplinkObserverId: UUID?
    private var foregroundObserver: NSObjectProtocol?
    private var pairingTask: Task<Void, Never>?
    private var pairingConfirmation: PairingConfirmation?

    private static let preferCellularDefaultsKey = "prefer_cellular_uplink"
    private static let pairingWindowSeconds: UInt64 = 600

    @Published var identity: Identity
    @Published var gatewayPort: UInt16
    @Published var gateways: [GatewayProfile] = []
    @Published var clients: [ClientRecord] = []
    @Published var clientSettings: ClientSettings
    @Published var discoveredGateways: [DiscoveredLanGateway] = []
    @Published var lanAddrs: [String] = []
    @Published var logs: [String] = []

    @Published var gatewayStatus: GatewayStatus?
    @Published var clientStatus: ClientStatus?
    @Published var activeGatewayPublicKey: String?

    @Published var preferCellularUplink: Bool {
        didSet {
            guard preferCellularUplink != oldValue else { return }
            UserDefaults.standard.set(preferCellularUplink, forKey: Self.preferCellularDefaultsKey)
            applyUplinkBinding()
        }
    }
    @Published var uplinkDescription: String
    @Published var keepAliveDescription: String = "Inactive"
    @Published var pairingUri: String?
    @Published var pendingRequests: [PairingRequest] = []
    @Published var clientPairingState: IosPairingState = .idle
    @Published var errorBanner: String?

    init(store: Store) {
        _ = GatewayUplinkMonitor.shared
        let savedPreferCellular =
            UserDefaults.standard.object(forKey: Self.preferCellularDefaultsKey) as? Bool ?? true
        self.preferCellularUplink = savedPreferCellular
        self.store = store
        self.identity = store.identity()
        self.gatewayPort = store.gatewayPort()
        self.gateways = store.gateways()
        self.clients = store.clients()
        self.clientSettings = store.clientSettings()
        self.lanAddrs = lanAddresses()
        self.logs = recentLogs(max: 200)
        self.uplinkDescription = GatewayUplink.activeDescription(preferCellular: savedPreferCellular)

        uplinkObserverId = GatewayUplinkMonitor.shared.addObserver { [weak self] in
            Task { @MainActor in
                guard let self = self else { return }
                self.applyUplinkBinding()
                self.recheckDiscoveredGateways()
            }
        }

        bonjour.onGatewaysChanged = { [weak self] items in
            Task { @MainActor in
                self?.handleDiscoveredGateways(items)
            }
        }
        bonjour.startDiscovery(ownPublicKey: identity.publicKey)

        pollTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                await self?.pollStatus()
            }
        }

#if LANVPN_NO_EXTENSION
        backgroundKeepAlive.onStatusChanged = { [weak self] text in
            self?.keepAliveDescription = text
        }
        foregroundObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.willEnterForegroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.handleWillEnterForeground()
            }
        }
#else
        foregroundObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.willEnterForegroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                guard let self = self else { return }
                self.bonjour.restartDiscovery(ownPublicKey: self.identity.publicKey)
                // The configuration may have been changed or removed in Settings meanwhile.
                await self.refreshTunnelManager()
            }
        }
        Task { [weak self] in
            await self?.refreshTunnelManager()
        }
#endif
    }

    func reloadStore() {
        try? store.reload()
        identity = store.identity()
        gatewayPort = store.gatewayPort()
        gateways = store.gateways()
        clients = store.clients()
        clientSettings = store.clientSettings()
    }

    private func recheckDiscoveredGateways() {
        handleDiscoveredGateways(discoveredGateways)
    }

    private func handleDiscoveredGateways(_ items: [DiscoveredLanGateway]) {
        discoveredGateways = items
        var changed = false
        for item in items {
            // The TXT key is unauthenticated and only selects which paired gateway moved; the
            // WireGuard handshake still authenticates whoever answers at the new address.
            guard let pk = item.publicKeyBase64,
                  let known = store.gateway(publicKey: pk)
            else { continue }
            let usable = EndpointSelection.filterAndOrderGatewayHosts(item.hosts)
            let portMatches = known.port == item.port
            guard let preferred = EndpointSelection.choosePreferredHost(
                usableHosts: usable,
                currentKnownHost: known.host,
                portMatches: portMatches
            ) else { continue }

#if !LANVPN_NO_EXTENSION
            if activeGatewayPublicKey == pk {
                // Never overwrite the stored endpoint or disturb a working tunnel from
                // unauthenticated Bonjour data; probe only while disconnected and persist after a
                // handshake succeeds.
                if let st = clientStatus {
                    if st.connected { continue }
                    if let current = EndpointSelection.parseEndpoint(st.endpoint),
                       current.port == item.port,
                       usable.contains(where: { EndpointSelection.sameIpHost($0, current.host) }) {
                        continue
                    }
                    Task {
                        await switchClientTunnelEndpoint(
                            publicKey: pk,
                            host: preferred,
                            port: item.port
                        )
                    }
                }
                continue
            }
#endif

            if !EndpointSelection.sameIpHost(known.host, preferred) || !portMatches {
                do {
                    try store.updateGatewayHost(publicKey: pk, host: preferred, port: item.port)
                    changed = true
                } catch {
                    continue
                }
            }
        }
        if changed {
            gateways = store.gateways()
        }
    }

    // MARK: - Identity & Settings

    func saveDeviceName(_ name: String) {
        do {
            try store.setDeviceName(name: name)
            reloadStore()
            if isGatewayActive || pairingServer != nil {
                let port = pairingServer?.port() ?? gatewayStatus?.port ?? gatewayPort
                bonjour.startAdvertising(store: store, port: port)
            }
        } catch {
            errorBanner = userFacingMessage(error)
        }
    }

    func saveGatewayPort(_ port: UInt16) {
        do {
            try store.setGatewayPort(port: port)
            reloadStore()
        } catch {
            errorBanner = userFacingMessage(error)
        }
    }

    func saveClientSettings(_ settings: ClientSettings) {
        do {
            try store.setClientSettings(settings: settings)
            reloadStore()
        } catch {
            errorBanner = userFacingMessage(error)
        }
    }

    // MARK: - Gateway Pairing Server

    func startPairingServer() {
        stopPairingServer()
        do {
            let listener = PairingCallbackBridge(
                onReq: { [weak self] req in
                    Task { @MainActor in
                        guard let self = self else { return }
                        self.pendingRequests.removeAll { $0.id == req.id }
                        self.pendingRequests.append(req)
                    }
                },
                onDone: { [weak self] reqId, client, err in
                    Task { @MainActor in
                        guard let self = self else { return }
                        self.pendingRequests.removeAll { $0.id == reqId }
                        if client != nil {
                            // A QR pairing used up the one-time token: show the new one.
                            self.pairingUri = self.pairingServer?.pairingUri()
                            self.reloadStore()
                            await self.notifyPeersChanged()
                        } else if let err = err, !err.isEmpty {
                            // `err` is nil when this device's user rejected the request.
                            self.errorBanner = "Pairing failed: \(err)"
                        }
                    }
                }
            )
            let server = try PairingServer.start(store: store, listener: listener)
            self.pairingServer = server
            self.pairingUri = server.pairingUri()
            bonjour.startAdvertising(store: store, port: server.port())
            // Don't leave the pairing TCP listener open indefinitely.
            pairingTimeoutTask = Task { [weak self] in
                try? await Task.sleep(nanoseconds: Self.pairingWindowSeconds * 1_000_000_000)
                guard !Task.isCancelled else { return }
                self?.stopPairingServer()
            }
        } catch {
            errorBanner = userFacingMessage(error)
        }
    }

    func stopPairingServer() {
        pairingTimeoutTask?.cancel()
        pairingTimeoutTask = nil
        pairingServer?.stop()
        pairingServer = nil
        pairingUri = nil
        pendingRequests = []
        // A running gateway keeps advertising, so that its clients can follow address changes.
        if !isGatewayActive {
            bonjour.stopAdvertising()
        }
    }

    func respondPairing(requestId: UInt64, approve: Bool) {
        pairingServer?.respond(requestId: requestId, approve: approve)
        pendingRequests.removeAll { $0.id == requestId }
    }

    func removeClient(publicKey: String) {
        do {
            try store.removeClient(publicKey: publicKey)
            reloadStore()
            Task {
                await notifyPeersChanged()
            }
        } catch {
            errorBanner = userFacingMessage(error)
        }
    }

    // MARK: - Client Pairing

    func pairWithQrUri(_ uri: String) {
        do {
            let target = try parsePairingUri(uri: uri)
            executeClientPairing(target: target)
        } catch {
            cancelClientPairing()
            clientPairingState = .failed(reason: userFacingMessage(error))
        }
    }

    func pairWithManualEndpoint(host: String, port: UInt16) {
        do {
            let target = try manualPairingTarget(host: host, port: port)
            executeClientPairing(target: target)
        } catch {
            cancelClientPairing()
            clientPairingState = .failed(reason: userFacingMessage(error))
        }
    }

    func pairWithDiscoveredGateway(hosts: [String], port: UInt16) {
        let usable = EndpointSelection.filterAndOrderGatewayHosts(hosts)
        let ordered = usable.isEmpty ? hosts : usable
        do {
            let target = try pairingTargetForHosts(hosts: ordered, port: port)
            executeClientPairing(target: target)
        } catch {
            cancelClientPairing()
            clientPairingState = .failed(reason: userFacingMessage(error))
        }
    }

    /// The user sees the same code on the gateway: the gateway's user may now approve.
    func confirmPairingCode() {
        guard case .confirmCode(let host, let code) = clientPairingState else { return }
        pairingConfirmation?.confirm()
        clientPairingState = .waitingApproval(host: host, code: code)
    }

    /// Ends the current client pairing attempt, if any, and returns to idle. An attempt that
    /// is still running is cancelled, so nothing is stored for it.
    func cancelClientPairing() {
        pairingConfirmation?.cancel()
        pairingConfirmation = nil
        pairingTask?.cancel()
        pairingTask = nil
        clientPairingState = .idle
    }

    private func executeClientPairing(target: PairingTarget) {
        cancelClientPairing()
        let host = target.hosts.first ?? "gateway"
        clientPairingState = .connecting(host: host, port: target.port)

        // Identifies this attempt: callbacks of a cancelled or replaced attempt are ignored.
        let confirmation = PairingConfirmation()
        pairingConfirmation = confirmation
        let progress = ProgressCallbackBridge { [weak self] code in
            Task { @MainActor in
                guard let self = self, self.pairingConfirmation === confirmation else { return }
                self.clientPairingState = .confirmCode(host: host, code: code)
            }
        }
        let storeRef = self.store
        pairingTask = Task { [weak self] in
            do {
                let profile = try await pairWithGateway(
                    store: storeRef,
                    target: target,
                    lanBinding: .default,
                    progress: progress,
                    confirmation: confirmation
                )
                guard let self = self else { return }
                // Also when the sheet was closed after confirming: the gateway is stored now.
                self.reloadStore()
                guard self.pairingConfirmation === confirmation else { return }
                self.pairingConfirmation = nil
                self.pairingTask = nil
                self.clientPairingState = .succeeded(
                    gatewayName: profile.name,
                    assignedIp: profile.clientAddressV4
                )
            } catch {
                guard let self = self, self.pairingConfirmation === confirmation else { return }
                self.pairingConfirmation = nil
                self.pairingTask = nil
                if let coreError = error as? LanVpnError, case .Cancelled = coreError {
                    self.clientPairingState = .idle
                } else {
                    self.clientPairingState = .failed(reason: userFacingMessage(error))
                }
            }
        }
    }

    func removeGateway(publicKey: String) {
        do {
            if activeGatewayPublicKey == publicKey {
                Task { await stopTunnel() }
            }
            try store.removeGateway(publicKey: publicKey)
            reloadStore()
        } catch {
            errorBanner = userFacingMessage(error)
        }
    }

    // MARK: - Tunnel Lifecycle (Client & Gateway Modes)

    /// Refreshes the stored endpoint for `gatewayPublicKey` from current Bonjour discovery before
    /// starting the tunnel so `NEPacketTunnelProvider` gets the freshest reachable LAN address.
    private func prepareGatewayForConnect(gatewayPublicKey: String) {
        guard let resolved = discoveredGateways.first(where: { $0.publicKeyBase64 == gatewayPublicKey }),
              let known = store.gateway(publicKey: gatewayPublicKey)
        else { return }
        let usable = EndpointSelection.filterAndOrderGatewayHosts(resolved.hosts)
        let portMatches = known.port == resolved.port
        guard let preferred = EndpointSelection.choosePreferredHost(
            usableHosts: usable,
            currentKnownHost: known.host,
            portMatches: portMatches
        ) else { return }
        if !EndpointSelection.sameIpHost(known.host, preferred) || !portMatches {
            if (try? store.updateGatewayHost(
                publicKey: gatewayPublicKey,
                host: preferred,
                port: resolved.port
            )) != nil {
                gateways = store.gateways()
            }
        }
    }

    func startClientTunnel(gatewayPublicKey: String) async {
#if LANVPN_NO_EXTENSION
        errorBanner = "Client mode needs the full LanVpn app (Network Extensions capability)."
#else
        prepareGatewayForConnect(gatewayPublicKey: gatewayPublicKey)
        let started = await startTunnelExtension(
            mode: "client",
            extraConfig: ["gateway_public_key": gatewayPublicKey as NSString]
        )
        guard started else { return }
        activeGatewayPublicKey = gatewayPublicKey
        pendingEndpoint = nil
        endpointProbeAttemptAt = Date()
        // The client session replaced the gateway session, if there was one.
        if pairingServer == nil {
            bonjour.stopAdvertising()
        }
#endif
    }

    func startGateway() async {
#if LANVPN_NO_EXTENSION
        let started = startInAppGateway()
#else
        let started = await startTunnelExtension(
            mode: "gateway",
            extraConfig: ["prefer_cellular": NSNumber(value: preferCellularUplink)]
        )
#endif
        if started {
            bonjour.startAdvertising(store: store, port: gatewayPort)
        }
    }

    /// Stops the client tunnel or the gateway, whichever is running.
    func stopTunnel() async {
        // An open pairing screen keeps advertising, so that new clients can still find it.
        if pairingServer == nil {
            bonjour.stopAdvertising()
        }
#if LANVPN_NO_EXTENSION
        stopInAppGateway()
#else
        if tunnelManager == nil {
            await refreshTunnelManager()
        }
        tunnelManager?.connection.stopVPNTunnel()
#endif
        clearTunnelStatus()
    }

    private func pollStatus() async {
        lanAddrs = lanAddresses()
        uplinkDescription = GatewayUplink.activeDescription(preferCellular: preferCellularUplink)
        let appLogs = recentLogs(max: 200)

#if LANVPN_NO_EXTENSION
        logs = appLogs
        let status = inAppGateway?.status()
        gatewayStatus = status
        if inAppGateway != nil && status?.running != true {
            stopInAppGateway()
            if pairingServer == nil {
                bonjour.stopAdvertising()
            }
            errorBanner = "The gateway stopped unexpectedly."
        }
#else
        // Statuses of a session that ended are cleared by `handleVpnStatusChange`; a response
        // that arrives after the session ended is ignored.
        guard let resp = await sendTunnelMessage(TunnelIpcRequest(command: "logs")),
              tunnelManager?.connection.status == .connected
        else {
            logs = appLogs
            return
        }
        if let gwJson = resp.gatewayStatusJson, !gwJson.isEmpty {
            gatewayStatus = try? decodeGatewayStatus(json: gwJson)
        } else {
            gatewayStatus = nil
        }
        if let clJson = resp.clientStatusJson, !clJson.isEmpty {
            clientStatus = try? decodeClientStatus(json: clJson)
        } else {
            clientStatus = nil
        }
        logs = Self.mergeLogs(app: appLogs, tunnel: resp.logs ?? [])

        await commitPendingEndpointIfReady()
        await rotateCandidateEndpointIfNeeded()
#endif
    }

    private func applyUplinkBinding() {
        uplinkDescription = GatewayUplink.activeDescription(preferCellular: preferCellularUplink)
#if LANVPN_NO_EXTENSION
        try? inAppGateway?.setBindings(
            lanBinding: .default,
            uplinkBinding: GatewayUplink.binding(preferCellular: preferCellularUplink)
        )
#else
        if gatewayStatus?.running == true {
            let pref = preferCellularUplink
            Task {
                await sendTunnelMessage(TunnelIpcRequest(command: "set_uplink", preferCellular: pref))
            }
        }
#endif
    }

    /// Tells the running gateway that the approved clients changed.
    private func notifyPeersChanged() async {
#if LANVPN_NO_EXTENSION
        try? inAppGateway?.reloadPeers()
#else
        await sendTunnelMessage(TunnelIpcRequest(command: "reload_peers"))
#endif
    }

#if !LANVPN_NO_EXTENSION
    /// Saves `pendingEndpoint` into the store once a WireGuard handshake succeeds through it.
    private func commitPendingEndpointIfReady() async {
        guard let pending = pendingEndpoint else { return }
        guard let st = clientStatus, activeGatewayPublicKey == pending.publicKey else {
            pendingEndpoint = nil
            return
        }
        guard st.connected,
              let handshakeAge = st.lastHandshakeSecs,
              handshakeAge < 10,
              let current = EndpointSelection.parseEndpoint(st.endpoint),
              EndpointSelection.sameIpHost(current.host, pending.host),
              current.port == pending.port
        else { return }

        pendingEndpoint = nil
        do {
            try store.updateGatewayHost(
                publicKey: pending.publicKey,
                host: pending.host,
                port: pending.port
            )
            gateways = store.gateways()
        } catch {
            // Keep running; next connection or discovery will retry persistence.
        }
    }

    /// Cycles through discovered gateway IPv4/IPv6 candidates while handshaking has not completed.
    private func rotateCandidateEndpointIfNeeded() async {
        guard let pk = activeGatewayPublicKey,
              let st = clientStatus,
              st.running,
              !st.connected
        else { return }
        guard let resolved = discoveredGateways.first(where: { $0.publicKeyBase64 == pk }) else {
            return
        }
        let usable = EndpointSelection.filterAndOrderGatewayHosts(resolved.hosts)
        guard !usable.isEmpty else { return }
        let current = EndpointSelection.parseEndpoint(st.endpoint)
        let currentIdx = current.flatMap { cur -> Int? in
            guard cur.port == resolved.port else { return nil }
            return usable.firstIndex(where: { EndpointSelection.sameIpHost($0, cur.host) })
        }
        if currentIdx == nil {
            let targetHost = usable[0]
            if pendingEndpoint?.publicKey == pk,
               pendingEndpoint?.port == resolved.port,
               let pendingHost = pendingEndpoint?.host,
               EndpointSelection.sameIpHost(pendingHost, targetHost),
               Date().timeIntervalSince(endpointProbeAttemptAt) < Self.endpointProbeInterval {
                return
            }
            await switchClientTunnelEndpoint(publicKey: pk, host: targetHost, port: resolved.port)
            return
        }
        guard usable.count > 1,
              Date().timeIntervalSince(endpointProbeAttemptAt) >= Self.endpointProbeInterval
        else { return }
        let nextIdx = (currentIdx! + 1) % usable.count
        await switchClientTunnelEndpoint(publicKey: pk, host: usable[nextIdx], port: resolved.port)
    }

    private func switchClientTunnelEndpoint(
        publicKey: String,
        host: String,
        port: UInt16
    ) async {
        pendingEndpoint = (publicKey: publicKey, host: host, port: port)
        endpointProbeAttemptAt = Date()
        let resp = await sendTunnelMessage(
            TunnelIpcRequest(command: "set_endpoint", host: host, port: port)
        )
        if resp == nil,
           pendingEndpoint?.publicKey == publicKey,
           pendingEndpoint?.host == host,
           pendingEndpoint?.port == port {
            pendingEndpoint = nil
        }
    }
#endif

    /// Forgets the status of a tunnel or gateway that is no longer running.
    private func clearTunnelStatus() {
        gatewayStatus = nil
        clientStatus = nil
        activeGatewayPublicKey = nil
#if !LANVPN_NO_EXTENSION
        pendingEndpoint = nil
        endpointProbeAttemptAt = .distantPast
#endif
    }

    /// Whether this device serves as a gateway (or is starting to).
    private var isGatewayActive: Bool {
#if LANVPN_NO_EXTENSION
        return inAppGateway != nil
#else
        guard let manager = tunnelManager, Self.isActive(manager.connection.status) else {
            return false
        }
        let config = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        return (config?["mode"] as? String) == "gateway"
#endif
    }

#if LANVPN_NO_EXTENSION
    // MARK: - In-App Gateway

    /// Starts the gateway, or restarts its engine if that stopped working on its own.
    @discardableResult
    private func startInAppGateway() -> Bool {
        let gateway = inAppGateway ?? Gateway(store: store)
        do {
            try gateway.start(options: GatewayOptions(
                lanBinding: .default,
                uplinkBinding: GatewayUplink.binding(preferCellular: preferCellularUplink),
                dnsServers: [],
                tcpBufferKib: 0,
                maxTcpFlows: 0,
                lowMemory: false
            ))
        } catch {
            errorBanner = userFacingMessage(error)
            return false
        }
        inAppGateway = gateway
        gatewayStatus = gateway.status()
        backgroundKeepAlive.start()
        keepAliveDescription = backgroundKeepAlive.statusSummary()
        return true
    }

    private func stopInAppGateway() {
        backgroundKeepAlive.stop()
        keepAliveDescription = backgroundKeepAlive.statusSummary()
        inAppGateway?.stop()
        inAppGateway = nil
    }

    private func handleWillEnterForeground() {
        bonjour.restartDiscovery(ownPublicKey: identity.publicKey)
        guard inAppGateway != nil else { return }
        backgroundKeepAlive.ensureRunning()
        applyUplinkBinding()
        bonjour.startAdvertising(store: store, port: gatewayPort)
    }
#else
    // MARK: - Packet Tunnel Extension

    private static func isActive(_ status: NEVPNStatus) -> Bool {
        status == .connected || status == .connecting || status == .reasserting
    }

    /// Reloads the VPN configuration, unless a tunnel start replaced it meanwhile.
    private func refreshTunnelManager() async {
        let generation = tunnelManagerGeneration
        let managers = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
        guard generation == tunnelManagerGeneration, !tunnelStartInProgress else { return }
        setTunnelManager(managers.first)
    }

    /// Caches `manager` and follows the status of its connection.
    private func setTunnelManager(_ manager: NETunnelProviderManager?) {
        tunnelManagerGeneration += 1
        tunnelManager = manager
        if let observer = vpnStatusObserver {
            NotificationCenter.default.removeObserver(observer)
            vpnStatusObserver = nil
        }
        if let connection = manager?.connection {
            vpnStatusObserver = NotificationCenter.default.addObserver(
                forName: .NEVPNStatusDidChange,
                object: connection,
                queue: .main
            ) { [weak self] _ in
                Task { @MainActor in
                    self?.handleVpnStatusChange()
                }
            }
        }
        handleVpnStatusChange()
    }

    /// Clears the statuses when the session ends, including when it is stopped from Settings,
    /// replaced by another VPN or terminated by iOS, and restores the active gateway of a
    /// client session (e.g. after the app was relaunched).
    private func handleVpnStatusChange() {
        guard let manager = tunnelManager, Self.isActive(manager.connection.status) else {
            clearTunnelStatus()
            return
        }
        let config = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        if (config?["mode"] as? String) == "client",
           let pk = config?["gateway_public_key"] as? String {
            activeGatewayPublicKey = pk
            if endpointProbeAttemptAt == .distantPast {
                endpointProbeAttemptAt = Date()
            }
        }
    }

    /// Starts the extension in `mode`. Returns whether the session is starting.
    private func startTunnelExtension(
        mode: String,
        extraConfig: [String: NSObject]
    ) async -> Bool {
        guard !tunnelStartInProgress else { return false }
        tunnelStartInProgress = true
        defer { tunnelStartInProgress = false }
        do {
            let manager = try await NETunnelProviderManager.loadAllFromPreferences().first
                ?? NETunnelProviderManager()
            setTunnelManager(manager)
            // A running session keeps the configuration it started with, so switching the mode
            // or the gateway needs a fresh session.
            await stopSessionAndWait(manager.connection)

            let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol)
                ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = LanVpnAppGroup.tunnelBundleId
            proto.serverAddress = "LAN VPN (\(mode.capitalized))"
            var config: [String: Any] = ["mode": mode]
            for (k, v) in extraConfig {
                config[k] = v
            }
            proto.providerConfiguration = config
            manager.protocolConfiguration = proto
            manager.localizedDescription = "LAN VPN"
            manager.isEnabled = true

            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            setTunnelManager(manager)
            try manager.connection.startVPNTunnel(options: extraConfig)
            return true
        } catch {
            errorBanner = userFacingMessage(error)
            return false
        }
    }

    /// Stops the session of `connection`, if one is active, and waits up to `timeout` seconds
    /// for it to end.
    private func stopSessionAndWait(_ connection: NEVPNConnection, timeout: TimeInterval = 5) async {
        guard connection.status != .disconnected, connection.status != .invalid else { return }
        connection.stopVPNTunnel()
        let deadline = Date().addingTimeInterval(timeout)
        while connection.status != .disconnected, connection.status != .invalid, Date() < deadline {
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
    }

    @discardableResult
    private func sendTunnelMessage(_ req: TunnelIpcRequest) async -> TunnelIpcResponse? {
        guard let session = tunnelManager?.connection as? NETunnelProviderSession,
              session.status == .connected,
              let data = try? JSONEncoder().encode(req)
        else {
            return nil
        }
        return await withCheckedContinuation { continuation in
            do {
                try session.sendProviderMessage(data) { responseData in
                    guard let responseData = responseData,
                          let decoded = try? JSONDecoder().decode(TunnelIpcResponse.self, from: responseData)
                    else {
                        continuation.resume(returning: nil)
                        return
                    }
                    continuation.resume(returning: decoded)
                }
            } catch {
                continuation.resume(returning: nil)
            }
        }
    }

    /// Interleaves the app's and the extension's log lines by their leading Unix timestamp.
    private static func mergeLogs(app: [String], tunnel: [String]) -> [String] {
        func timestamp(_ line: String) -> Double {
            Double(line.prefix(while: { $0 != " " })) ?? 0
        }
        let entries = app.map { (timestamp($0), $0) }
            + tunnel.map { (timestamp($0), "[tunnel] \($0)") }
        return entries.enumerated()
            .sorted { ($0.element.0, $0.offset) < ($1.element.0, $1.offset) }
            .map { $0.element.1 }
    }
#endif
}

private final class PairingCallbackBridge: PairingListener {
    private let onReq: @Sendable (PairingRequest) -> Void
    private let onDone: @Sendable (UInt64, ClientRecord?, String?) -> Void

    init(
        onReq: @escaping @Sendable (PairingRequest) -> Void,
        onDone: @escaping @Sendable (UInt64, ClientRecord?, String?) -> Void
    ) {
        self.onReq = onReq
        self.onDone = onDone
    }

    func onRequest(request: PairingRequest) {
        onReq(request)
    }

    func onFinished(requestId: UInt64, client: ClientRecord?, error: String?) {
        onDone(requestId, client, error)
    }
}

private final class ProgressCallbackBridge: PairingProgress {
    private let onCodeReceived: @Sendable (String) -> Void

    init(onCodeReceived: @escaping @Sendable (String) -> Void) {
        self.onCodeReceived = onCodeReceived
    }

    func onCode(code: String) {
        onCodeReceived(code)
    }
}

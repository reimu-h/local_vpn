import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct ContentView: View {
    @ObservedObject var vm: TunnelViewModel

    var body: some View {
        TabView {
            if vm.supportsClientMode {
                IosClientScreen(vm: vm)
                    .tabItem {
                        Label("Client", systemImage: "shield.lefthalf.filled")
                    }
            }

            IosGatewayScreen(vm: vm)
                .tabItem {
                    Label("Gateway", systemImage: "wifi.router")
                }
                .badge(vm.pendingRequests.count)

            IosSettingsLogsScreen(vm: vm)
                .tabItem {
                    Label("Identity & Logs", systemImage: "terminal")
                }
        }
        .alert(
            "Error",
            isPresented: Binding(
                get: { vm.errorBanner != nil },
                set: { if !$0 { vm.errorBanner = nil } }
            ),
            actions: {
                Button("OK") { vm.errorBanner = nil }
            },
            message: {
                Text(vm.errorBanner ?? "")
            }
        )
    }
}

/// Shown instead of `ContentView` when the saved state cannot be opened.
struct StoreRecoveryView: View {
    let message: String
    let onRetry: () -> Void
    let onReset: () -> Void
    @State private var confirmReset = false

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 44))
                .foregroundStyle(.orange)
            Text("LAN VPN Cannot Open Its Data")
                .font(.headline)
            Text(message)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button("Try Again", action: onRetry)
                .buttonStyle(.bordered)
            Button("Reset LAN VPN Data", role: .destructive) {
                confirmReset = true
            }
            .buttonStyle(.borderedProminent)
        }
        .padding(24)
        .alert(
            "Reset LAN VPN Data?",
            isPresented: $confirmReset,
            actions: {
                Button("Reset", role: .destructive, action: onReset)
                Button("Cancel", role: .cancel) {}
            },
            message: {
                Text("This device gets a new identity, and all paired gateways and clients are forgotten: they have to pair again. The damaged files are kept next to the new ones.")
            }
        )
    }
}

// MARK: - Client Tab

private struct IosClientScreen: View {
    @ObservedObject var vm: TunnelViewModel
    @State private var showQrScanner = false
    @State private var showManualSheet = false
    @State private var manualHost = ""
    @State private var manualPort = "51820"
    @State private var customRoutesText = ""

    var body: some View {
        NavigationStack {
            List {
                Section("Client Tunnel Status") {
                    if let st = vm.clientStatus, st.running {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(st.connected ? "Connected to \(st.gatewayName)" : "Handshaking with \(st.gatewayName)...")
                                    .font(.headline)
                                Spacer()
                                Button("Disconnect", role: .destructive) {
                                    Task { await vm.stopTunnel() }
                                }
                                .buttonStyle(.borderedProminent)
                            }
                            Text("Endpoint: \(st.endpoint)")
                                .font(.caption.monospaced())
                            Text("↓ \(formatBytes(st.rxBytes))   ↑ \(formatBytes(st.txBytes))")
                                .font(.caption.monospaced())
                        }
                    } else {
                        Text("Disconnected. Select a paired LAN gateway below to delegate traffic.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }

                Section("Pair with a LAN Gateway") {
                    HStack(spacing: 12) {
                        Button {
                            showQrScanner = true
                        } label: {
                            Label("Scan QR / URI", systemImage: "qrcode.viewfinder")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)

                        Button {
                            showManualSheet = true
                        } label: {
                            Label("Enter IP", systemImage: "plus.circle")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                    }
                }

                if !vm.discoveredGateways.isEmpty {
                    Section("Discovered on LAN (_lanvpn._tcp)") {
                        ForEach(vm.discoveredGateways) { item in
                            let isPaired = vm.gateways.contains { $0.publicKey == item.publicKeyBase64 }
                            HStack {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(item.serviceName).font(.headline)
                                    Text("\(item.host):\(item.port)" + (item.fingerprint.map { " • \($0)" } ?? ""))
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if isPaired {
                                    Text("Paired")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                } else {
                                    Button("Pair") {
                                        // The TXT record's key is unauthenticated, so it is not
                                        // pinned; comparing the code on both screens is what
                                        // authenticates the gateway.
                                        vm.pairWithDiscoveredGateway(hosts: item.hosts, port: item.port)
                                    }
                                    .buttonStyle(.borderedProminent)
                                }
                            }
                        }
                    }
                }

                Section("Paired Gateways (\(vm.gateways.count))") {
                    if vm.gateways.isEmpty {
                        Text("No gateways paired yet.")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(vm.gateways, id: \.publicKey) { gw in
                            let isConnected = vm.clientStatus?.running == true && vm.activeGatewayPublicKey == gw.publicKey
                            VStack(alignment: .leading, spacing: 8) {
                                HStack {
                                    VStack(alignment: .leading) {
                                        Text(gw.name).font(.headline)
                                        Text("Fingerprint: \(keyFingerprint(publicKey: gw.publicKey))")
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    Button(role: .destructive) {
                                        vm.removeGateway(publicKey: gw.publicKey)
                                    } label: {
                                        Image(systemName: "trash")
                                    }
                                    .buttonStyle(.borderless)
                                }
                                Text("Endpoint: \(gw.host):\(gw.port) • Tunnel IP: \(gw.clientAddressV4) → \(gw.gatewayAddressV4)")
                                    .font(.caption.monospaced())
                                HStack {
                                    Spacer()
                                    if isConnected {
                                        Button("Disconnect") {
                                            Task { await vm.stopTunnel() }
                                        }
                                        .buttonStyle(.bordered)
                                    } else {
                                        Button("Delegate Traffic via \(gw.name)") {
                                            Task { await vm.startClientTunnel(gatewayPublicKey: gw.publicKey) }
                                        }
                                        .buttonStyle(.borderedProminent)
                                    }
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }

                Section("Delegated Traffic & Routing") {
                    Toggle(
                        "Route All Traffic",
                        isOn: Binding(
                            get: { vm.clientSettings.routeAllTraffic },
                            set: { val in
                                var s = vm.clientSettings
                                s.routeAllTraffic = val
                                vm.saveClientSettings(s)
                            }
                        )
                    )
                    Toggle(
                        "Bypass Local LAN Subnets",
                        isOn: Binding(
                            get: { vm.clientSettings.bypassLan },
                            set: { val in
                                var s = vm.clientSettings
                                s.bypassLan = val
                                vm.saveClientSettings(s)
                            }
                        )
                    )
                    Toggle(
                        "Enable IPv6 in Tunnel",
                        isOn: Binding(
                            get: { vm.clientSettings.routeIpv6 },
                            set: { val in
                                var s = vm.clientSettings
                                s.routeIpv6 = val
                                vm.saveClientSettings(s)
                            }
                        )
                    )
                    if !vm.clientSettings.routeAllTraffic {
                        TextField("Custom CIDRs (e.g. 1.1.1.0/24, 8.8.8.0/24)", text: $customRoutesText)
                            .font(.caption.monospaced())
                        Button("Apply Custom Subnets") {
                            var s = vm.clientSettings
                            s.customRoutes = customRoutesText
                                .split(separator: ",")
                                .map { $0.trimmingCharacters(in: .whitespaces) }
                                .filter { !$0.isEmpty }
                            vm.saveClientSettings(s)
                        }
                    }
                }
            }
            .navigationTitle("LAN VPN Client")
            .onAppear {
                customRoutesText = vm.clientSettings.customRoutes.joined(separator: ", ")
            }
            .sheet(isPresented: $showQrScanner) {
                QrScannerSheet { uri in
                    vm.pairWithQrUri(uri)
                }
            }
            .alert("Pair by Gateway LAN IP", isPresented: $showManualSheet) {
                TextField("Gateway LAN IP (e.g. 192.168.1.10)", text: $manualHost)
                TextField("Port", text: $manualPort)
                Button("Pair") {
                    let trimmedPort = manualPort.trimmingCharacters(in: .whitespacesAndNewlines)
                    if let p = UInt16(trimmedPort), p > 0 {
                        vm.pairWithManualEndpoint(host: manualHost, port: p)
                    } else {
                        vm.errorBanner = "Port must be between 1 and 65535."
                    }
                }
                Button("Cancel", role: .cancel) {}
            }
            .sheet(
                isPresented: Binding(
                    get: { vm.clientPairingState != .idle },
                    // Dismissing the sheet cancels a running attempt.
                    set: { if !$0 { vm.cancelClientPairing() } }
                )
            ) {
                PairingProgressModal(
                    state: vm.clientPairingState,
                    onConfirm: { vm.confirmPairingCode() },
                    onClose: { vm.cancelClientPairing() }
                )
                .presentationDetents([.medium])
            }
        }
    }
}

private struct PairingProgressModal: View {
    let state: IosPairingState
    /// The codes on both screens match.
    let onConfirm: () -> Void
    /// Cancels a running attempt (or the codes differ), or closes a finished one.
    let onClose: () -> Void

    var body: some View {
        VStack(spacing: 16) {
            switch state {
            case .idle:
                EmptyView()
            case .connecting(let host, let port):
                ProgressView()
                Text("Connecting to \(host):\(port)...")
                    .font(.headline)
                Button("Cancel", role: .cancel, action: onClose)
                    .buttonStyle(.bordered)
            case .confirmCode(let host, let code):
                Text("Verify the Gateway (\(host))")
                    .font(.headline)
                Text("Does the Gateway screen show the same 6-digit code?")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                Text(code)
                    .font(.system(size: 34, weight: .bold, design: .monospaced))
                    .foregroundStyle(.tint)
                HStack {
                    Button("Codes Differ", role: .destructive, action: onClose)
                        .buttonStyle(.bordered)
                    Spacer()
                    Button("Codes Match", action: onConfirm)
                        .buttonStyle(.borderedProminent)
                }
            case .waitingApproval(let host, let code):
                Text("Approve on Gateway (\(host))")
                    .font(.headline)
                Text("Code confirmed. Waiting for the Gateway to approve this device:")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                Text(code)
                    .font(.system(size: 34, weight: .bold, design: .monospaced))
                    .foregroundStyle(.tint)
                ProgressView()
                Button("Cancel", role: .cancel, action: onClose)
                    .buttonStyle(.bordered)
            case .succeeded(let name, let ip):
                Image(systemName: "checkmark.circle.fill")
                    .font(.system(size: 44))
                    .foregroundStyle(.green)
                Text("Paired with \(name)!")
                    .font(.headline)
                Text("Assigned Tunnel IP: \(ip)")
                    .font(.subheadline.monospaced())
                Button("Done", action: onClose)
                    .buttonStyle(.borderedProminent)
            case .failed(let reason):
                Image(systemName: "xmark.octagon.fill")
                    .font(.system(size: 44))
                    .foregroundStyle(.red)
                Text("Pairing Failed")
                    .font(.headline)
                Text(reason)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                Button("Close", action: onClose)
                    .buttonStyle(.bordered)
            }
        }
        .padding(24)
    }
}

// MARK: - Gateway Tab

private struct IosGatewayScreen: View {
    @ObservedObject var vm: TunnelViewModel
    @State private var portInput: String = ""

    var body: some View {
        NavigationStack {
            List {
                Section("Gateway Engine (Userspace WireGuard + NAT)") {
                    let isRunning = vm.gatewayStatus?.running == true
                    Toggle(
                        isRunning ? "Gateway Running (Port \(vm.gatewayStatus?.port ?? vm.gatewayPort))" : "Start Gateway Mode",
                        isOn: Binding(
                            get: { isRunning },
                            set: { on in
                                Task {
                                    if on {
                                        await vm.startGateway()
                                    } else {
                                        await vm.stopTunnel()
                                    }
                                }
                            }
                        )
                    )
                    Text("LAN Addresses: " + (vm.lanAddrs.isEmpty ? "No LAN address detected" : vm.lanAddrs.joined(separator: " • ")))
                        .font(.caption.monospaced())
                    if let st = vm.gatewayStatus, st.running {
                        let online = st.peers.filter { $0.connected }.count
                        Text("Online Peers: \(online)/\(st.peers.count) • Active NAT Flows: TCP \(st.activeTcpFlows) / UDP \(st.activeUdpFlows)")
                            .font(.caption.monospaced())
                    }
                    Toggle("Prefer Cellular Uplink", isOn: $vm.preferCellularUplink)
                    Text("Outbound Uplink: \(vm.uplinkDescription)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                    if !vm.supportsClientMode {
                        if isRunning {
                            Text("Background Keep-Alive: \(vm.keepAliveDescription)")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        Text("Keeps running when you switch apps or lock the screen (allow Location \"While Using App\" when prompted so phone calls and video apps never interrupt it). Do not swipe-close the app from the App Switcher.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }

                if !vm.pendingRequests.isEmpty {
                    Section("Pending Pairing Approvals (\(vm.pendingRequests.count))") {
                        ForEach(vm.pendingRequests, id: \.id) { req in
                            VStack(alignment: .leading, spacing: 8) {
                                Text("Request from \(req.clientName)")
                                    .font(.headline)
                                Text("Address: \(req.remoteAddress) • Fingerprint: \(req.clientFingerprint)")
                                    .font(.caption.monospaced())
                                Text(req.viaQr ? "QR Token Verified ✓" : "Manual Pairing — Verify SAS Code:")
                                    .font(.caption)
                                Text("SAS Code: \(req.code)")
                                    .font(.title3.monospaced().bold())
                                    .foregroundStyle(.tint)
                                HStack {
                                    Button("Reject", role: .destructive) {
                                        vm.respondPairing(requestId: req.id, approve: false)
                                    }
                                    .buttonStyle(.bordered)
                                    Spacer()
                                    Button("Approve Client") {
                                        vm.respondPairing(requestId: req.id, approve: true)
                                    }
                                    .buttonStyle(.borderedProminent)
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }

                Section("Pair New Client") {
                    if let uri = vm.pairingUri {
                        VStack(spacing: 12) {
                            QrCodeImageView(content: uri)
                                .frame(width: 200, height: 200)
                            Text(uri)
                                .font(.caption2.monospaced())
                                .lineLimit(2)
                            HStack {
                                Button("Copy URI") {
                                    // The URI carries the one-time pairing token: keep it off
                                    // other devices (Universal Clipboard) and let it expire.
                                    UIPasteboard.general.setItems(
                                        [[UTType.plainText.identifier: uri]],
                                        options: [
                                            .localOnly: true,
                                            .expirationDate: Date().addingTimeInterval(120),
                                        ]
                                    )
                                }
                                .buttonStyle(.bordered)
                                Spacer()
                                Button("Close Pairing") {
                                    vm.stopPairingServer()
                                }
                                .buttonStyle(.bordered)
                            }
                        }
                        .frame(maxWidth: .infinity)
                    } else {
                        Button {
                            vm.startPairingServer()
                        } label: {
                            Label("Open Pairing QR Code", systemImage: "qrcode")
                        }
                    }
                }

                Section("Approved Client Peers (\(vm.clients.count))") {
                    if vm.clients.isEmpty {
                        Text("No clients paired yet.")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(vm.clients, id: \.publicKey) { client in
                            let live = vm.gatewayStatus?.peers.first { $0.publicKey == client.publicKey }
                            HStack {
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack {
                                        Circle()
                                            .fill((live?.connected == true) ? Color.green : Color.gray)
                                            .frame(width: 8, height: 8)
                                        Text(client.name).font(.headline)
                                    }
                                    Text("Tunnel IP: \(client.addressV4) • \(keyFingerprint(publicKey: client.publicKey))")
                                        .font(.caption.monospaced())
                                    if let live = live {
                                        Text("↓ \(formatBytes(live.rxBytes)) ↑ \(formatBytes(live.txBytes))")
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                Spacer()
                                Button(role: .destructive) {
                                    vm.removeClient(publicKey: client.publicKey)
                                } label: {
                                    Image(systemName: "trash")
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                    }
                }

                Section("Gateway Port") {
                    let canEditPort = vm.gatewayStatus?.running != true && vm.pairingUri == nil
                    HStack {
                        TextField("UDP/TCP Port", text: $portInput)
                            .keyboardType(.numberPad)
                            .disabled(!canEditPort)
                        Button("Save Port") {
                            let trimmedPort = portInput.trimmingCharacters(in: .whitespacesAndNewlines)
                            if let p = UInt16(trimmedPort) {
                                vm.saveGatewayPort(p)
                            } else {
                                vm.errorBanner = "Port must be between 1024 and 65535."
                            }
                        }
                        .disabled(!canEditPort)
                    }
                }
            }
            .navigationTitle("LAN VPN Gateway")
            .onAppear {
                portInput = String(vm.gatewayPort)
            }
        }
    }
}

// MARK: - Identity & Logs Tab

private struct IosSettingsLogsScreen: View {
    @ObservedObject var vm: TunnelViewModel
    @State private var nameInput: String = ""
    @State private var showLicenses = false

    var body: some View {
        NavigationStack {
            List {
                Section("Device Cryptographic Identity") {
                    HStack {
                        TextField("Device Name", text: $nameInput)
                        Button("Save") {
                            vm.saveDeviceName(nameInput)
                        }
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        Text("WireGuard Public Key")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(vm.identity.publicKey)
                            .font(.caption.monospaced())
                    }
                    Text("Fingerprint: \(vm.identity.fingerprint) • Core v\(coreVersion())")
                        .font(.caption.monospaced())
                    Button("Copy Public Key") {
                        UIPasteboard.general.string = vm.identity.publicKey
                    }
                }

                Section("About") {
                    Button("Open-Source Licenses") {
                        showLicenses = true
                    }
                }

                Section("Core Engine Logs (\(vm.logs.count))") {
                    Button("Copy All Logs") {
                        UIPasteboard.general.string = vm.logs.joined(separator: "\n")
                    }
                    ForEach(Array(vm.logs.suffix(120).reversed().enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.caption2.monospaced())
                    }
                }
            }
            .navigationTitle("Identity & Logs")
            .onAppear {
                nameInput = vm.identity.deviceName
            }
            .sheet(isPresented: $showLicenses) {
                OpenSourceLicensesSheet()
            }
        }
    }
}

private struct OpenSourceLicensesSheet: View {
    @Environment(\.dismiss) private var dismiss

    private static let licenseText: String = {
        let thirdParty = Bundle.main.url(forResource: "THIRD_PARTY_NOTICES", withExtension: "txt")
            .flatMap { try? String(contentsOf: $0, encoding: .utf8) }
        let appLicense = Bundle.main.url(forResource: "LICENSE", withExtension: "txt")
            .flatMap { try? String(contentsOf: $0, encoding: .utf8) }
        let sections = [thirdParty, appLicense].compactMap {
            $0?.trimmingCharacters(in: .whitespacesAndNewlines)
        }.filter { !$0.isEmpty }
        return sections.isEmpty
            ? "License notices are unavailable in this build."
            : sections.joined(separator: "\n\n" + String(repeating: "─", count: 40) + "\n\n")
    }()

    var body: some View {
        NavigationStack {
            ScrollView {
                Text(Self.licenseText)
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
            }
            .navigationTitle("Open-Source Licenses")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}

private func formatBytes(_ bytes: UInt64) -> String {
    if bytes < 1024 { return "\(bytes) B" }
    let kb = Double(bytes) / 1024.0
    if kb < 1024 { return String(format: "%.1f KB", kb) }
    let mb = kb / 1024.0
    if mb < 1024 { return String(format: "%.1f MB", mb) }
    let gb = mb / 1024.0
    return String(format: "%.2f GB", gb)
}

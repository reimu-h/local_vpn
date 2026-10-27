import Darwin
import Foundation
import Network

/// Pure IP-literal parsing, local-network reachability filtering, and endpoint selection helpers
/// matching Android `EndpointSelection`.
enum EndpointSelection {

    private struct LocalIpv4Subnet {
        let addr: UInt32
        let mask: UInt32
    }

    private enum ParsedIp {
        case v4(IPv4Address)
        case v6(IPv6Address)

        var rawValue: Data {
            switch self {
            case .v4(let addr): return addr.rawValue
            case .v6(let addr): return addr.rawValue
            }
        }
    }

    private static func cleanedIpString(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("[") && s.hasSuffix("]") && s.count >= 2 {
            s.removeFirst()
            s.removeLast()
        }
        if let pct = s.firstIndex(of: "%") {
            s = String(s[..<pct])
        }
        return s
    }

    private static func parseIpLiteral(_ raw: String) -> ParsedIp? {
        let cleaned = cleanedIpString(raw)
        guard !cleaned.isEmpty else { return nil }
        if let v4 = IPv4Address(cleaned) { return .v4(v4) }
        if let v6 = IPv6Address(cleaned) { return .v6(v6) }
        return nil
    }

    private static func formatCanonicalIp(_ parsed: ParsedIp) -> String {
        switch parsed {
        case .v4(let addr):
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            var raw = in_addr()
            addr.rawValue.withUnsafeBytes { bytes in
                if let base = bytes.baseAddress {
                    memcpy(&raw, base, MemoryLayout<in_addr>.size)
                }
            }
            guard inet_ntop(AF_INET, &raw, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else {
                return cleanedIpString(addr.debugDescription)
            }
            return String(cString: buf)
        case .v6(let addr):
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            var raw = in6_addr()
            addr.rawValue.withUnsafeBytes { bytes in
                if let base = bytes.baseAddress {
                    memcpy(&raw, base, MemoryLayout<in6_addr>.size)
                }
            }
            guard inet_ntop(AF_INET6, &raw, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else {
                return cleanedIpString(addr.debugDescription)
            }
            return String(cString: buf)
        }
    }

    static func sameIpHost(_ a: String, _ b: String) -> Bool {
        if let pa = parseIpLiteral(a), let pb = parseIpLiteral(b) {
            return pa.rawValue == pb.rawValue
        }
        return a.trimmingCharacters(in: .whitespacesAndNewlines)
            .caseInsensitiveCompare(b.trimmingCharacters(in: .whitespacesAndNewlines)) == .orderedSame
    }

    /// Parses `1.2.3.4:51820` or `[2607:...]:51820` into `(host, port)`.
    static func parseEndpoint(_ endpoint: String) -> (host: String, port: UInt16)? {
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let host: String
        let portSub: Substring
        if trimmed.hasPrefix("[") {
            guard let close = trimmed.firstIndex(of: "]"),
                  close > trimmed.index(after: trimmed.startIndex)
            else { return nil }
            let afterClose = trimmed.index(after: close)
            guard afterClose < trimmed.endIndex, trimmed[afterClose] == ":" else { return nil }
            let portStart = trimmed.index(after: afterClose)
            guard portStart < trimmed.endIndex else { return nil }
            host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<close])
            portSub = trimmed[portStart...]
        } else {
            guard let firstColon = trimmed.firstIndex(of: ":"),
                  let lastColon = trimmed.lastIndex(of: ":"),
                  firstColon == lastColon,
                  firstColon > trimmed.startIndex
            else { return nil }
            let portStart = trimmed.index(after: lastColon)
            guard portStart < trimmed.endIndex else { return nil }
            host = String(trimmed[..<lastColon])
            portSub = trimmed[portStart...]
        }
        guard let port = UInt16(portSub), port > 0 else { return nil }
        return (host, port)
    }

    private static func ipv4UInt32(_ addr: IPv4Address) -> UInt32 {
        let bytes = Array(addr.rawValue)
        guard bytes.count == 4 else { return 0 }
        return (UInt32(bytes[0]) << 24)
            | (UInt32(bytes[1]) << 16)
            | (UInt32(bytes[2]) << 8)
            | UInt32(bytes[3])
    }

    private static func isExcludedInterface(_ name: String) -> Bool {
        let prefixes = ["lo", "utun", "tun", "ppp", "ipsec", "pdp_ip", "awdl", "llw", "clat"]
        return prefixes.contains { name.hasPrefix($0) }
    }

    private static func collectLocalIpv4Subnets() -> (hasPrimaryLanIpv4: Bool, otherSubnets: [LocalIpv4Subnet]) {
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else {
            return (false, [])
        }
        defer { freeifaddrs(first) }

        var hasPrimaryLanIpv4 = false
        var otherSubnets: [LocalIpv4Subnet] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }
            let ifa = current.pointee
            let flags = Int32(ifa.ifa_flags)
            guard (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING),
                  (flags & IFF_LOOPBACK) == 0,
                  let sa = ifa.ifa_addr,
                  sa.pointee.sa_family == UInt8(AF_INET)
            else { continue }

            let name = String(cString: ifa.ifa_name)
            guard !isExcludedInterface(name) else { continue }

            var addrIn = sockaddr_in()
            memcpy(&addrIn, sa, MemoryLayout<sockaddr_in>.size)
            let addr = UInt32(bigEndian: addrIn.sin_addr.s_addr)
            // Skip unspecified (0.0.0.0), loopback (127.0.0.0/8), and link-local (169.254.0.0/16).
            guard addr != 0, (addr >> 24) != 127, (addr >> 16) != 0xa9fe else { continue }

            var mask: UInt32 = 0xffff_ffff
            if let nm = ifa.ifa_netmask, nm.pointee.sa_family == UInt8(AF_INET) {
                var maskIn = sockaddr_in()
                memcpy(&maskIn, nm, MemoryLayout<sockaddr_in>.size)
                let parsedMask = UInt32(bigEndian: maskIn.sin_addr.s_addr)
                if parsedMask != 0 {
                    mask = parsedMask
                }
            }

            if name.hasPrefix("en") {
                hasPrimaryLanIpv4 = true
            } else {
                otherSubnets.append(LocalIpv4Subnet(addr: addr, mask: mask))
            }
        }
        return (hasPrimaryLanIpv4, otherSubnets)
    }

    static func lanHasIpv4() -> Bool {
        collectLocalIpv4Subnets().hasPrimaryLanIpv4
    }

    private static func isHostOnOtherLocalInterface(
        _ addr: IPv4Address,
        otherSubnets: [LocalIpv4Subnet]
    ) -> Bool {
        guard !otherSubnets.isEmpty else { return false }
        let target = ipv4UInt32(addr)
        return otherSubnets.contains { subnet in
            target == subnet.addr || (target & subnet.mask) == (subnet.addr & subnet.mask)
        }
    }

    /// Filters and orders gateway hosts by current LAN reachability:
    /// - On IPv6-only Wi-Fi (`!hasPrimaryLanIpv4`), IPv4 hosts not on another local interface
    ///   (e.g. hotspot bridge) are omitted and IPv6 addresses come first.
    /// - On IPv4-capable LANs, IPv4 addresses come before IPv6.
    static func filterAndOrderGatewayHosts(_ hosts: [String]) -> [String] {
        let (hasPrimaryLanIpv4, otherSubnets) = collectLocalIpv4Subnets()
        var v4: [String] = []
        var v6: [String] = []
        var seen: [Data] = []
        for raw in hosts {
            if let parsed = parseIpLiteral(raw) {
                if seen.contains(parsed.rawValue) { continue }
                seen.append(parsed.rawValue)
                let canonical = formatCanonicalIp(parsed)
                switch parsed {
                case .v4(let addr):
                    if !hasPrimaryLanIpv4
                        && !isHostOnOtherLocalInterface(addr, otherSubnets: otherSubnets) {
                        continue
                    }
                    if !v4.contains(canonical) { v4.append(canonical) }
                case .v6:
                    if !v6.contains(canonical) { v6.append(canonical) }
                }
            } else {
                let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { continue }
                if !v6.contains(trimmed) { v6.append(trimmed) }
            }
        }
        return hasPrimaryLanIpv4 ? (v4 + v6) : (v6 + v4)
    }

    /// Chooses the best target from `usableHosts`, keeping `currentKnownHost` if `portMatches` and
    /// it remains usable to avoid churning a valid endpoint.
    static func choosePreferredHost(
        usableHosts: [String],
        currentKnownHost: String?,
        portMatches: Bool
    ) -> String? {
        guard !usableHosts.isEmpty else { return nil }
        if portMatches,
           let known = currentKnownHost,
           !known.isEmpty,
           let matching = usableHosts.first(where: { sameIpHost($0, known) }) {
            return matching
        }
        return usableHosts.first
    }
}

struct DiscoveredLanGateway: Identifiable, Equatable {
    var id: String { "\(serviceName)-\(host)-\(port)" }
    let serviceName: String
    let host: String
    let hosts: [String]
    let port: UInt16
    let publicKeyBase64: String?
    let fingerprint: String?
}

/// Advertises and discovers `_lanvpn._tcp` services over Bonjour/mDNS on the local Wi-Fi network.
final class BonjourService: NSObject, NetServiceDelegate, NetServiceBrowserDelegate {

    private let browser = NetServiceBrowser()
    private var resolvingServices: [NetService] = []
    private var advertisedService: NetService?
    private var ownPublicKey: String = ""

    var onGatewaysChanged: (([DiscoveredLanGateway]) -> Void)?
    private var discoveredByName: [String: DiscoveredLanGateway] = [:]

    override init() {
        super.init()
        browser.delegate = self
        // Gateways are on the same LAN; peer-to-peer Wi-Fi (AWDL) is of no use here.
        browser.includesPeerToPeer = false
    }

    func startDiscovery(ownPublicKey: String) {
        self.ownPublicKey = ownPublicKey
        browser.stop()
        for pending in resolvingServices {
            pending.stop()
        }
        resolvingServices.removeAll()
        browser.searchForServices(ofType: "_lanvpn._tcp.", inDomain: "local.")
    }

    func stopDiscovery() {
        browser.stop()
        for pending in resolvingServices {
            pending.stop()
        }
        resolvingServices.removeAll()
        if !discoveredByName.isEmpty {
            discoveredByName.removeAll()
            onGatewaysChanged?([])
        }
    }

    func restartDiscovery(ownPublicKey: String) {
        stopDiscovery()
        startDiscovery(ownPublicKey: ownPublicKey)
    }

    func startAdvertising(store: Store, port: UInt16) {
        stopAdvertising()
        let identity = store.identity()
        let txtMap = gatewayTxtRecord(store: store)
        var txtDict: [String: Data] = [:]
        for (k, v) in txtMap {
            txtDict[k] = Data(v.utf8)
        }
        let service = NetService(
            domain: "local.",
            type: "_lanvpn._tcp.",
            name: identity.deviceName,
            port: Int32(port)
        )
        service.includesPeerToPeer = false
        service.setTXTRecord(NetService.data(fromTXTRecord: txtDict))
        service.delegate = self
        service.publish()
        advertisedService = service
    }

    func stopAdvertising() {
        advertisedService?.stop()
        advertisedService = nil
    }

    // MARK: - NetServiceBrowserDelegate

    func netServiceBrowser(
        _ browser: NetServiceBrowser,
        didFind service: NetService,
        moreComing: Bool
    ) {
        for pending in resolvingServices where pending.name == service.name {
            pending.stop()
        }
        resolvingServices.removeAll { $0.name == service.name }
        service.delegate = self
        resolvingServices.append(service)
        service.resolve(withTimeout: 5.0)
    }

    func netServiceBrowser(
        _ browser: NetServiceBrowser,
        didRemove service: NetService,
        moreComing: Bool
    ) {
        for pending in resolvingServices where pending.name == service.name {
            pending.stop()
        }
        resolvingServices.removeAll { $0.name == service.name }
        discoveredByName.removeValue(forKey: service.name)
        onGatewaysChanged?(Array(discoveredByName.values).sorted { $0.serviceName < $1.serviceName })
    }

    // MARK: - NetServiceDelegate

    func netServiceDidResolveAddress(_ sender: NetService) {
        // Without a usable address yet, keep resolving: more addresses may follow.
        guard let addresses = sender.addresses,
              let resolvedHosts = extractAddresses(from: addresses),
              sender.port > 0
        else { return }
        let usableHosts = EndpointSelection.filterAndOrderGatewayHosts(resolvedHosts)
        guard let host = usableHosts.first else { return }

        var pkBase64: String?
        var fp: String?
        if let txtData = sender.txtRecordData() {
            let dict = NetService.dictionary(fromTXTRecord: txtData)
            if let kBytes = dict["k"], let kUrl = String(data: kBytes, encoding: .utf8) {
                pkBase64 = txtKeyToPublicKey(txtKey: kUrl)
                fp = pkBase64.map { keyFingerprint(publicKey: $0) }
            }
        }

        if let pkBase64 = pkBase64, pkBase64 == ownPublicKey {
            if discoveredByName.removeValue(forKey: sender.name) != nil {
                onGatewaysChanged?(Array(discoveredByName.values).sorted { $0.serviceName < $1.serviceName })
            }
            finishResolving(sender)
            return
        }

        let item = DiscoveredLanGateway(
            serviceName: sender.name,
            host: host,
            hosts: resolvedHosts,
            port: UInt16(sender.port),
            publicKeyBase64: pkBase64,
            fingerprint: fp
        )
        discoveredByName[sender.name] = item
        onGatewaysChanged?(Array(discoveredByName.values).sorted { $0.serviceName < $1.serviceName })
        // Keep resolving until the 5s timeout so additional A/AAAA records can still arrive.
    }

    func netService(_ sender: NetService, didNotResolve errorDict: [String: NSNumber]) {
        resolvingServices.removeAll { $0 === sender }
    }

    func netServiceDidStop(_ sender: NetService) {
        resolvingServices.removeAll { $0 === sender }
    }

    /// Stops resolving `sender` and releases it.
    private func finishResolving(_ sender: NetService) {
        sender.stop()
        resolvingServices.removeAll { $0 === sender }
    }

    private func extractAddresses(from addresses: [Data]) -> [String]? {
        var v4: [String] = []
        var v6: [String] = []
        for data in addresses {
            var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let result = data.withUnsafeBytes { ptr -> Int32 in
                guard let sockaddrPtr = ptr.baseAddress?.assumingMemoryBound(to: sockaddr.self) else {
                    return -1
                }
                return getnameinfo(
                    sockaddrPtr,
                    socklen_t(data.count),
                    &hostname,
                    socklen_t(hostname.count),
                    nil,
                    0,
                    NI_NUMERICHOST
                )
            }
            if result == 0 {
                let ip = String(cString: hostname)
                // Link-local addresses are skipped: IPv4 ones (169.254.x.x) only exist without
                // DHCP, and IPv6 ones need a scope ID that the stored gateway host cannot keep.
                if let addr = IPv4Address(ip) {
                    if !addr.isLoopback && !addr.isLinkLocal && !v4.contains(ip) {
                        v4.append(ip)
                    }
                } else if let bare = ip.components(separatedBy: "%").first,
                          let addr = IPv6Address(bare),
                          !addr.isLoopback && !addr.isLinkLocal && !v6.contains(bare) {
                    v6.append(bare)
                }
            }
        }
        let all = v4 + v6
        return all.isEmpty ? nil : all
    }
}

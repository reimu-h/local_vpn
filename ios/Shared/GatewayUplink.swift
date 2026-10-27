import Darwin
import Foundation
import Network

/// Tracks whether an active cellular data interface (`pdp_ip*`) currently has connectivity.
///
/// XNU pre-allocates `pdp_ip0`..`pdp_ip4` even when Cellular Data is turned off, Airplane Mode is
/// enabled, or an iPhone/iPad is getting internet exclusively over Wired Ethernet or Wi-Fi, so
/// `if_nametoindex("pdp_ip0") != 0` is always true and cannot be used to test cellular readiness.
/// Furthermore, Dual-SIM / eSIM devices frequently place active cellular data on `pdp_ip1` or
/// `pdp_ip2` while `pdp_ip0` is down or reserved for IMS/VoLTE.
final class GatewayUplinkMonitor: @unchecked Sendable {
    static let shared = GatewayUplinkMonitor()

    private let lock = NSLock()
    private let queue = DispatchQueue(label: "app.lanvpn.uplink-monitor")
    private let monitor = NWPathMonitor(requiredInterfaceType: .cellular)
    private var hasPathSample = false
    private var cellularInterfaceFromPath: String?
    private var observers: [UUID: @Sendable () -> Void] = [:]

    private init() {
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self else { return }
            let nextIface: String?
            if path.status == .satisfied {
                nextIface = path.availableInterfaces.first(where: { $0.type == .cellular })?.name
                    ?? Self.activeCellularInterfaceFromAddrs()
            } else {
                nextIface = nil
            }

            var callbacks: [@Sendable () -> Void] = []
            self.lock.lock()
            let changed = !self.hasPathSample || self.cellularInterfaceFromPath != nextIface
            self.hasPathSample = true
            self.cellularInterfaceFromPath = nextIface
            if changed {
                callbacks = Array(self.observers.values)
            }
            self.lock.unlock()

            for cb in callbacks {
                cb()
            }
        }
        monitor.start(queue: queue)
    }

    func currentCellularInterface() -> String? {
        lock.lock()
        let sampled = hasPathSample
        let fromPath = cellularInterfaceFromPath
        lock.unlock()
        if sampled {
            return fromPath
        }
        return Self.activeCellularInterfaceFromAddrs()
    }

    @discardableResult
    func addObserver(_ handler: @escaping @Sendable () -> Void) -> UUID {
        let id = UUID()
        lock.lock()
        observers[id] = handler
        lock.unlock()
        return id
    }

    func removeObserver(_ id: UUID) {
        lock.lock()
        observers.removeValue(forKey: id)
        lock.unlock()
    }

    /// Synchronous fallback before `NWPathMonitor` delivers its first path snapshot: finds a
    /// `pdp_ip*` interface that is both `IFF_UP | IFF_RUNNING` and assigned a non-link-local IP.
    private static func activeCellularInterfaceFromAddrs() -> String? {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else {
            return nil
        }
        defer { freeifaddrs(first) }

        let requiredFlags = UInt32(IFF_UP | IFF_RUNNING)
        var candidates: [String] = []
        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let ptr = cur {
            let ifa = ptr.pointee
            cur = ifa.ifa_next

            guard (ifa.ifa_flags & requiredFlags) == requiredFlags,
                  let namePtr = ifa.ifa_name,
                  let addrPtr = ifa.ifa_addr
            else {
                continue
            }
            let name = String(cString: namePtr)
            guard name.hasPrefix("pdp_ip") else { continue }

            let family = Int32(addrPtr.pointee.sa_family)
            let usable: Bool
            if family == AF_INET {
                usable = addrPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sinPtr in
                    let hostOrder = UInt32(bigEndian: sinPtr.pointee.sin_addr.s_addr)
                    let isUnspecified = hostOrder == 0
                    let isLoopback = (hostOrder & 0xff00_0000) == 0x7f00_0000
                    let isLinkLocal = (hostOrder & 0xffff_0000) == 0xa9fe_0000
                    return !isUnspecified && !isLoopback && !isLinkLocal
                }
            } else if family == AF_INET6 {
                usable = addrPtr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6Ptr in
                    withUnsafeBytes(of: sin6Ptr.pointee.sin6_addr) { raw in
                        guard raw.count == 16 else { return false }
                        let allZero = !raw.contains(where: { $0 != 0 })
                        if allZero { return false }
                        let isLoopback = raw.dropLast().allSatisfy({ $0 == 0 }) && raw[15] == 1
                        let isLinkLocal = raw[0] == 0xfe && (raw[1] & 0xc0) == 0x80
                        return !isLoopback && !isLinkLocal
                    }
                }
            } else {
                usable = false
            }

            if usable && !candidates.contains(name) {
                candidates.append(name)
            }
        }
        return candidates.sorted().first
    }
}

enum GatewayUplink {
    /// Network for the gateway's outbound connections: the active cellular data interface
    /// (`pdp_ip*`) when preferred and online, otherwise `.default` (which automatically uses
    /// Wired Ethernet, Wi-Fi, or Cellular according to the system routing table).
    static func binding(preferCellular: Bool) -> SocketBinding {
        if preferCellular, let iface = GatewayUplinkMonitor.shared.currentCellularInterface() {
            return .interface(name: iface)
        }
        return .default
    }

    static func activeDescription(preferCellular: Bool) -> String {
        if preferCellular, let iface = GatewayUplinkMonitor.shared.currentCellularInterface() {
            return "Cellular (\(iface))"
        }
        return "System Default (Wi-Fi / Ethernet / Cellular)"
    }
}

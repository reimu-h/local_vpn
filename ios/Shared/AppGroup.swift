import Foundation

enum LanVpnAppGroup {
    static let groupId = "group.app.lanvpn"
    static let tunnelBundleId = "app.lanvpn.tunnel"

    /// The App Group container URL shared by the app and its packet tunnel extension, or nil
    /// without the App Groups entitlement (as in the gateway-only build signed with a free team).
    static func sharedContainerURL() -> URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupId)
    }

    /// The App Group container path shared by the app and its packet tunnel extension, or nil without
    /// the App Groups entitlement (as in the gateway-only build signed with a free team).
    static func sharedContainerPath() -> String? {
        sharedContainerURL()?.path
    }

    /// Backup-excluded `LanVpn/` directory inside the App Group container, or nil without the App
    /// Groups entitlement. Migrates state from the container root if needed.
    static func sharedStoreDirectoryPath() -> String? {
        sharedStoreDirectory
    }

    /// Shared directory path where `Store.open(dir:defaultDeviceName:)` stores `lanvpn-state.json`.
    /// Builds without the App Group use a private directory instead (see `privateStoreDirectory`).
    static func storeDirectoryPath() -> String {
        sharedStoreDirectoryPath() ?? privateStoreDirectory
    }

    private static let sharedStoreDirectory: String? = {
        guard let container = sharedContainerURL() else { return nil }
        return prepareExcludedStoreDirectory(
            container.appendingPathComponent("LanVpn", isDirectory: true),
            migrateFrom: container
        ).path
    }()

    /// `Application Support/LanVpn`, excluded from backups so that restoring a backup on another
    /// device cannot clone this device's identity. State that older versions kept in Documents is
    /// moved there; if that fails, Documents stays in use so that the identity is kept.
    private static let privateStoreDirectory: String = {
        let fm = FileManager.default
        let docs = fm.urls(for: .documentDirectory, in: .userDomainMask).first!
        guard let support = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
        else {
            return docs.path
        }
        return prepareExcludedStoreDirectory(
            support.appendingPathComponent("LanVpn", isDirectory: true),
            migrateFrom: docs
        ).path
    }()

    /// Ensures `targetDir` exists and is excluded from iOS backups, migrating existing state files
    /// from `legacyDir` if needed. Falls back to `legacyDir` if setup or migration fails.
    private static func prepareExcludedStoreDirectory(
        _ targetDir: URL,
        migrateFrom legacyDir: URL
    ) -> URL {
        let fm = FileManager.default
        var dir = targetDir
        do {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true)
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try dir.setResourceValues(values)
        } catch {
            return legacyDir
        }

        let stateFile = "lanvpn-state.json"
        let movedFiles = ["\(stateFile).bak", stateFile]
        let hasNewState = fm.fileExists(atPath: dir.appendingPathComponent(stateFile).path)
        let hasOldState = movedFiles.contains {
            fm.fileExists(atPath: legacyDir.appendingPathComponent($0).path)
        }
        if !hasNewState && hasOldState {
            // Move the backup first, so legacyDir keeps the main file if a move fails.
            for name in movedFiles {
                let source = legacyDir.appendingPathComponent(name)
                guard fm.fileExists(atPath: source.path) else { continue }
                let destination = dir.appendingPathComponent(name)
                do {
                    if fm.fileExists(atPath: destination.path) {
                        try fm.removeItem(at: destination)
                    }
                    try fm.moveItem(at: source, to: destination)
                } catch {
                    return fm.fileExists(atPath: dir.appendingPathComponent(stateFile).path)
                        ? dir
                        : legacyDir
                }
            }
        }
        return dir
    }
}

/// JSON message sent from the main app to `PacketTunnelProvider.handleAppMessage`.
struct TunnelIpcRequest: Codable {
    var command: String
    var host: String?
    var port: UInt16?
    var preferCellular: Bool?
}

/// JSON response returned by `PacketTunnelProvider.handleAppMessage`.
struct TunnelIpcResponse: Codable {
    var mode: String
    var gatewayStatusJson: String?
    var clientStatusJson: String?
    /// The extension's recent log lines (only for the `logs` command).
    var logs: [String]?
}

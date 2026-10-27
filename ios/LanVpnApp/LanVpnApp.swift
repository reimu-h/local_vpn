import SwiftUI
import UIKit

@main
struct LanVpnApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            if let viewModel = model.viewModel {
                ContentView(vm: viewModel)
            } else {
                StoreRecoveryView(
                    message: model.storeError ?? "",
                    onRetry: { model.openStore() },
                    onReset: { model.resetDataAndReopen() }
                )
            }
        }
    }
}

/// Opens the saved state before the main UI exists, so that a damaged state file leads to a
/// recovery screen instead of a crash.
@MainActor
final class AppModel: ObservableObject {
    @Published private(set) var viewModel: TunnelViewModel?
    @Published private(set) var storeError: String?

    init() {
        initLogging(level: .info)
        setLogSink(sink: OsLogSink(category: "app"))
        openStore()
    }

    func openStore() {
        guard viewModel == nil else { return }
        do {
            let store = try Store.open(
                dir: LanVpnAppGroup.storeDirectoryPath(),
                defaultDeviceName: UIDevice.current.name
            )
            storeError = nil
            viewModel = TunnelViewModel(store: store)
        } catch {
            storeError = userFacingMessage(error)
        }
    }

    /// Moves the damaged state aside and starts over with a new identity.
    func resetDataAndReopen() {
        do {
            try resetStore(dir: LanVpnAppGroup.storeDirectoryPath())
        } catch {
            storeError = userFacingMessage(error)
            return
        }
        openStore()
    }
}

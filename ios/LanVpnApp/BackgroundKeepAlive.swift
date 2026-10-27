import AVFoundation
import CoreLocation
import Foundation
import UIKit

/// Keeps the in-app gateway (`LanVpnGateway`, built without the paid `NEPacketTunnelProvider`
/// entitlement) running when the user switches to another app or locks the screen.
///
/// Combines two `Info.plist`-only `UIBackgroundModes` that work with free personal Apple IDs:
/// 1. **Coarse Background Location** (`kCLLocationAccuracyThreeKilometers`, cell/Wi-Fi only, no GPS
///    chip drain) — immune to media playback, YouTube, Camera, and phone/FaceTime calls.
/// 2. **Silent Audio Loop** (`AVAudioSession` `.playback` + `.mixWithOthers` playing digital
///    silence) — works immediately with zero permission prompts (including before Location is
///    approved or on Wi-Fi-only iPads) and auto-resumes after audio interruptions.
@MainActor
final class BackgroundKeepAlive {

    var onStatusChanged: ((String) -> Void)?

    private let locationManager = CLLocationManager()
    private var locationDelegate: LocationDelegateBridge?
    private var audioPlayer: AVAudioPlayer?
    private var isActive = false
    private var locationDelivering = false
    private var audioPlaying = false
    private var bgTaskId: UIBackgroundTaskIdentifier = .invalid
    private var observers: [NSObjectProtocol] = []

    init() {
        let bridge = LocationDelegateBridge(
            onAuthChanged: { [weak self] in
                Task { @MainActor in
                    self?.handleLocationAuthChanged()
                }
            },
            onLocationsUpdated: { [weak self] in
                Task { @MainActor in
                    guard let self = self, self.isActive else { return }
                    if !self.locationDelivering {
                        self.locationDelivering = true
                        self.emitStatus()
                    }
                }
            },
            onFailed: { [weak self] err in
                Task { @MainActor in
                    guard let self = self, self.isActive else { return }
                    if let clErr = err as? CLError, clErr.code == .denied {
                        self.locationDelivering = false
                        self.emitStatus()
                    }
                }
            }
        )
        self.locationDelegate = bridge
        locationManager.delegate = bridge
        locationManager.desiredAccuracy = kCLLocationAccuracyThreeKilometers
        locationManager.distanceFilter = kCLDistanceFilterNone
        locationManager.pausesLocationUpdatesAutomatically = false

        let nc = NotificationCenter.default
        observers.append(
            nc.addObserver(
                forName: AVAudioSession.interruptionNotification,
                object: nil,
                queue: .main
            ) { [weak self] note in
                let rawType = note.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt
                Task { @MainActor in
                    self?.handleAudioInterruption(rawType: rawType)
                }
            }
        )
        observers.append(
            nc.addObserver(
                forName: AVAudioSession.mediaServicesWereResetNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                Task { @MainActor in
                    guard let self = self, self.isActive else { return }
                    self.audioPlayer = nil
                    self.startSilentAudio()
                    self.emitStatus()
                }
            }
        )
        observers.append(
            nc.addObserver(
                forName: UIApplication.didEnterBackgroundNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                Task { @MainActor in
                    self?.handleDidEnterBackground()
                }
            }
        )
    }

    func start() {
        isActive = true
        startSilentAudio()
        startCoarseLocation()
        emitStatus()
    }

    func ensureRunning() {
        guard isActive else { return }
        if audioPlayer?.isPlaying != true {
            startSilentAudio()
        }
        startCoarseLocation()
        emitStatus()
    }

    func stop() {
        isActive = false
        locationDelivering = false
        audioPlaying = false
        endTransitionTask()

        locationManager.stopUpdatingLocation()

        audioPlayer?.stop()
        audioPlayer = nil
        try? AVAudioSession.sharedInstance().setActive(
            false,
            options: [.notifyOthersOnDeactivation]
        )
        emitStatus()
    }

    func statusSummary() -> String {
        guard isActive else { return "Inactive" }
        let auth = locationManager.authorizationStatus
        let hasLocAuth = (auth == .authorizedWhenInUse || auth == .authorizedAlways)
        switch (hasLocAuth, audioPlaying) {
        case (true, true):
            return "Active (Coarse Location + Silent Audio)"
        case (true, false):
            return "Active (Coarse Location)"
        case (false, true) where auth == .notDetermined:
            return "Active (Silent Audio • Allow Location for call/video immunity)"
        case (false, true):
            return "Active (Silent Audio)"
        case (false, false):
            return "Limited (Enable Location in Settings to prevent suspension)"
        }
    }

    // MARK: - Coarse Location

    private func startCoarseLocation() {
        locationManager.desiredAccuracy = kCLLocationAccuracyThreeKilometers
        locationManager.distanceFilter = kCLDistanceFilterNone
        locationManager.pausesLocationUpdatesAutomatically = false

        switch locationManager.authorizationStatus {
        case .notDetermined:
            locationManager.requestWhenInUseAuthorization()
        case .authorizedWhenInUse, .authorizedAlways:
            locationManager.allowsBackgroundLocationUpdates = true
            locationManager.showsBackgroundLocationIndicator = true
            locationManager.startUpdatingLocation()
            locationDelivering = true
        case .denied, .restricted:
            locationDelivering = false
        @unknown default:
            break
        }
    }

    private func handleLocationAuthChanged() {
        guard isActive else { return }
        startCoarseLocation()
        emitStatus()
    }

    // MARK: - Silent Audio

    private func startSilentAudio() {
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
            try session.setActive(true)
            let player: AVAudioPlayer
            if let existing = audioPlayer {
                player = existing
            } else {
                let created = try AVAudioPlayer(
                    data: Self.silentWavData,
                    fileTypeHint: AVFileType.wav.rawValue
                )
                created.numberOfLoops = -1
                created.volume = 0.01
                created.prepareToPlay()
                audioPlayer = created
                player = created
            }
            audioPlaying = player.isPlaying || player.play()
        } catch {
            audioPlaying = false
        }
    }

    private func handleAudioInterruption(rawType: UInt?) {
        guard isActive,
              let rawType = rawType,
              let type = AVAudioSession.InterruptionType(rawValue: rawType)
        else { return }

        switch type {
        case .began:
            audioPlaying = false
            emitStatus()
        case .ended:
            startSilentAudio()
            emitStatus()
        @unknown default:
            break
        }
    }

    // MARK: - Background Transition Bridge

    private func handleDidEnterBackground() {
        guard isActive else { return }
        ensureRunning()
        endTransitionTask()
        bgTaskId = UIApplication.shared.beginBackgroundTask(withName: "LanVpnGatewayKeepAlive") { [weak self] in
            Task { @MainActor in
                self?.endTransitionTask()
            }
        }
        // Release the short transition assertion once persistent audio/location assertions take over.
        Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 10_000_000_000)
            self?.endTransitionTask()
        }
    }

    private func endTransitionTask() {
        if bgTaskId != .invalid {
            UIApplication.shared.endBackgroundTask(bgTaskId)
            bgTaskId = .invalid
        }
    }

    private func emitStatus() {
        onStatusChanged?(statusSummary())
    }

    /// 1 second of 8 kHz, 16-bit mono digital silence in RIFF WAVE format (~16 KB).
    private static let silentWavData: Data = {
        let sampleRate: UInt32 = 8000
        let numChannels: UInt16 = 1
        let bitsPerSample: UInt16 = 16
        let blockAlign: UInt16 = numChannels * (bitsPerSample / 8)
        let byteRate: UInt32 = sampleRate * UInt32(blockAlign)
        let dataBytes: UInt32 = sampleRate * UInt32(blockAlign) // 1 second
        let riffChunkSize: UInt32 = 36 + dataBytes

        var data = Data(capacity: Int(44 + dataBytes))
        data.append(contentsOf: "RIFF".utf8)
        appendLE(&data, riffChunkSize)
        data.append(contentsOf: "WAVE".utf8)
        data.append(contentsOf: "fmt ".utf8)
        appendLE(&data, UInt32(16)) // PCM chunk size
        appendLE(&data, UInt16(1))  // WAVE_FORMAT_PCM
        appendLE(&data, numChannels)
        appendLE(&data, sampleRate)
        appendLE(&data, byteRate)
        appendLE(&data, blockAlign)
        appendLE(&data, bitsPerSample)
        data.append(contentsOf: "data".utf8)
        appendLE(&data, dataBytes)
        data.append(Data(count: Int(dataBytes)))
        return data
    }()

    private static func appendLE(_ data: inout Data, _ value: UInt16) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    private static func appendLE(_ data: inout Data, _ value: UInt32) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }
}

private final class LocationDelegateBridge: NSObject, CLLocationManagerDelegate {
    private let onAuthChanged: @Sendable () -> Void
    private let onLocationsUpdated: @Sendable () -> Void
    private let onFailed: @Sendable (Error) -> Void

    init(
        onAuthChanged: @escaping @Sendable () -> Void,
        onLocationsUpdated: @escaping @Sendable () -> Void,
        onFailed: @escaping @Sendable (Error) -> Void
    ) {
        self.onAuthChanged = onAuthChanged
        self.onLocationsUpdated = onLocationsUpdated
        self.onFailed = onFailed
    }

    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        onAuthChanged()
    }

    func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        onLocationsUpdated()
    }

    func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        onFailed(error)
    }
}

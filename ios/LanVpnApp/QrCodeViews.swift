import AVFoundation
import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

/// Renders a crisp QR code image from a `lanvpn://pair?...` URI using CoreImage.
struct QrCodeImageView: View {
    let content: String

    private static let context = CIContext()
    private static let cache: NSCache<NSString, UIImage> = {
        let c = NSCache<NSString, UIImage>()
        c.countLimit = 8
        return c
    }()

    var body: some View {
        if let uiImage = Self.image(for: content) {
            Image(uiImage: uiImage)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
        } else {
            Text("Unable to generate QR code")
                .font(.caption)
        }
    }

    private static func image(for text: String) -> UIImage? {
        guard !text.isEmpty else { return nil }
        if let cached = cache.object(forKey: text as NSString) {
            return cached
        }
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let outputImage = filter.outputImage else { return nil }
        let scaled = outputImage.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        guard let cgImage = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        let image = UIImage(cgImage: cgImage)
        cache.setObject(image, forKey: text as NSString)
        return image
    }
}

/// Sheet presenting a camera QR scanner alongside a manual URI paste field.
struct QrScannerSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var manualUri: String = ""
    let onScanned: (String) -> Void

    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                CameraQrScannerRepresentable { code in
                    guard code.lowercased().hasPrefix("lanvpn://") else { return false }
                    onScanned(code)
                    dismiss()
                    return true
                }
                .frame(height: 260)
                .clipShape(RoundedRectangle(cornerRadius: 12))

                Text("Point the camera at the Gateway's QR code, or paste the URI below:")
                    .font(.footnote)
                    .foregroundStyle(.secondary)

                TextField("lanvpn://pair?...", text: $manualUri)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .textFieldStyle(.roundedBorder)

                Button("Pair with URI") {
                    onScanned(manualUri.trimmingCharacters(in: .whitespacesAndNewlines))
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .disabled(manualUri.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                Spacer()
            }
            .padding()
            .navigationTitle("Scan Gateway QR")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
    }
}

private struct CameraQrScannerRepresentable: UIViewControllerRepresentable {
    /// Returns whether the code was accepted; scanning continues until one is.
    let onDetected: (String) -> Bool

    func makeUIViewController(context: Context) -> ScannerViewController {
        let vc = ScannerViewController()
        vc.onDetected = onDetected
        return vc
    }

    func updateUIViewController(_ uiViewController: ScannerViewController, context: Context) {}

    final class ScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
        var onDetected: ((String) -> Bool)?
        private let session = AVCaptureSession()
        private let sessionQueue = DispatchQueue(label: "app.lanvpn.qrscanner.session")
        private let stateLock = NSLock()
        private var isDisappearing = false
        private var isConfigured = false
        private var previewLayer: AVCaptureVideoPreviewLayer?
        private var statusLabel: UILabel?
        private var delivered = false

        override func viewDidLoad() {
            super.viewDidLoad()
            view.backgroundColor = .black

            let layer = AVCaptureVideoPreviewLayer(session: session)
            layer.videoGravity = .resizeAspectFill
            layer.frame = view.layer.bounds
            view.layer.addSublayer(layer)
            previewLayer = layer

            checkAuthorizationAndStart()
        }

        override func viewWillAppear(_ animated: Bool) {
            super.viewWillAppear(animated)
            setDisappearing(false)
            sessionQueue.async { [weak self] in
                guard let self = self,
                      self.isConfigured,
                      !self.checkIsDisappearing(),
                      !self.session.isRunning
                else { return }
                self.session.startRunning()
            }
        }

        override func viewDidLayoutSubviews() {
            super.viewDidLayoutSubviews()
            previewLayer?.frame = view.bounds
        }

        override func viewWillDisappear(_ animated: Bool) {
            super.viewWillDisappear(animated)
            setDisappearing(true)
            sessionQueue.async { [weak self] in
                guard let self = self, self.session.isRunning else { return }
                self.session.stopRunning()
            }
        }

        private func setDisappearing(_ value: Bool) {
            stateLock.lock()
            isDisappearing = value
            stateLock.unlock()
        }

        private func checkIsDisappearing() -> Bool {
            stateLock.lock()
            defer { stateLock.unlock() }
            return isDisappearing
        }

        private func checkAuthorizationAndStart() {
            switch AVCaptureDevice.authorizationStatus(for: .video) {
            case .authorized:
                configureAndStartSession()
            case .notDetermined:
                AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                    DispatchQueue.main.async {
                        guard let self = self, !self.checkIsDisappearing() else { return }
                        if granted {
                            self.configureAndStartSession()
                        } else {
                            self.showStatusMessage(
                                "Camera access is required to scan QR codes. Enable Camera permission in Settings."
                            )
                        }
                    }
                }
            case .denied, .restricted:
                showStatusMessage(
                    "Camera access is denied. Enable Camera permission in Settings to scan QR codes."
                )
            @unknown default:
                showStatusMessage("Camera is unavailable on this device.")
            }
        }

        private func configureAndStartSession() {
            sessionQueue.async { [weak self] in
                guard let self = self, !self.checkIsDisappearing() else { return }
                if !self.isConfigured {
                    guard self.configureSession() else { return }
                    self.isConfigured = true
                }
                guard !self.checkIsDisappearing(), !self.session.isRunning else { return }
                self.session.startRunning()
            }
        }

        private func configureSession() -> Bool {
            guard let device = AVCaptureDevice.default(for: .video),
                  let input = try? AVCaptureDeviceInput(device: device),
                  session.canAddInput(input)
            else {
                DispatchQueue.main.async { [weak self] in
                    self?.showStatusMessage("Camera is unavailable on this device.")
                }
                return false
            }

            let output = AVCaptureMetadataOutput()
            session.beginConfiguration()
            defer { session.commitConfiguration() }
            session.addInput(input)
            guard session.canAddOutput(output) else {
                session.removeInput(input)
                DispatchQueue.main.async { [weak self] in
                    self?.showStatusMessage("QR code scanning is unavailable on this device.")
                }
                return false
            }
            session.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: .main)
            output.metadataObjectTypes = [.qr]
            return true
        }

        private func showStatusMessage(_ message: String) {
            let label = statusLabel ?? {
                let l = UILabel()
                l.translatesAutoresizingMaskIntoConstraints = false
                l.textColor = .white
                l.font = .preferredFont(forTextStyle: .subheadline)
                l.textAlignment = .center
                l.numberOfLines = 0
                view.addSubview(l)
                NSLayoutConstraint.activate([
                    l.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 24),
                    l.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -24),
                    l.centerYAnchor.constraint(equalTo: view.centerYAnchor),
                ])
                statusLabel = l
                return l
            }()
            label.text = message
        }

        func metadataOutput(
            _ output: AVCaptureMetadataOutput,
            didOutput metadataObjects: [AVMetadataObject],
            from connection: AVCaptureConnection
        ) {
            guard !delivered,
                  let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
                  let str = obj.stringValue
            else { return }
            // Other QR codes in view must not stop the scanner.
            if onDetected?(str) == true {
                delivered = true
            }
        }
    }
}

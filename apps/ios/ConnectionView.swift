import AVFoundation
import SharedSwift
import SwiftUI
import VisionKit

struct ConnectionView: View {
    @ObservedObject var client: PinnedWSSClient
    @Environment(\.openURL) private var openURL
    @State private var scanning = false
    @State private var requestingCamera = false
    @State private var notice: Notice?

    private enum Notice {
        case invalidQR, unsupportedVersion, cameraDenied, cameraUnavailable
    }

    var body: some View {
        ContentUnavailableView {
            Label(title, systemImage: "desktopcomputer")
        } description: {
            if client.state == .paired {
                Text("Current session status: authenticated")
            } else {
                Text("QR protocol v\(PairingOffer.version)")
            }
        } actions: {
            if client.hasRegistration {
                Button("Remove Mac") { client.forgetRegistration() }
                    .disabled(client.state == .revoking)
                if client.state == .failed(.network) || client.state == .failed(.timedOut)
                    || client.state == .failed(.localNetworkDenied) {
                    Button("Retry connection", action: client.restoreSession)
                }
            } else {
                switch client.state {
                case .connecting, .verified, .authenticating:
                    Button("Disconnect", action: client.disconnect)
                default:
                    Button("Scan pairing QR") { requestCamera() }
                        .disabled(requestingCamera || scanning)
                }
            }
            if notice == .cameraDenied || client.state == .failed(.localNetworkDenied) {
                Button("Open Settings") {
                    if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
                }
            }
        }
        .sheet(isPresented: $scanning) {
            NavigationStack {
                PairingScanner(scan: readQR, fail: {
                    guard scanning else { return }
                    scanning = false
                    notice = .cameraUnavailable
                })
                .navigationTitle("Scan pairing QR")
                .toolbar { Button("Cancel") { scanning = false } }
            }
        }
    }

    private func requestCamera() {
        guard !requestingCamera else { return }
        notice = nil
        guard DataScannerViewController.isSupported else {
            notice = .cameraUnavailable
            return
        }
        requestingCamera = true
        Task { @MainActor in
            defer { requestingCamera = false }
            let granted: Bool
            switch AVCaptureDevice.authorizationStatus(for: .video) {
            case .authorized: granted = true
            case .notDetermined: granted = await AVCaptureDevice.requestAccess(for: .video)
            default: granted = false
            }
            guard granted else { notice = .cameraDenied; return }
            guard DataScannerViewController.isAvailable else { notice = .cameraUnavailable; return }
            scanning = true
        }
    }

    private func readQR(_ payload: String) {
        guard scanning else { return }
        scanning = false
        do {
            let offer = try PairingOffer.decodeQR(Data(payload.utf8))
            client.pair(offer: offer)
        } catch PairingOfferError.unsupportedVersion {
            notice = .unsupportedVersion
        } catch {
            notice = .invalidQR
        }
    }

    private var title: LocalizedStringKey {
        if let notice {
            switch notice {
            case .invalidQR: return "Invalid pairing QR"
            case .unsupportedVersion: return "Unsupported QR version"
            case .cameraDenied: return "Camera access denied"
            case .cameraUnavailable: return "Camera scanner unavailable"
            }
        }
        return switch client.state {
        case .idle: "No Mac connected"
        case .connecting: "Verifying Mac"
        case .reconnecting: "Reconnecting to Mac"
        case .verified: "Secure transport connected"
        case .authenticating: "Authenticating session"
        case .paired: "Session connected"
        case .rejected: "Pairing rejected. Request a new QR."
        case .expired: "Pairing QR expired"
        case .closed: "Connection closed"
        case .revoking: "Revoking registration"
        case .revoked: "The Mac revoked this session"
        case .removedConfirmed: "Mac removed and server revocation confirmed"
        case .removedUnconfirmed: "Mac removed here. Server revocation unconfirmed."
        case .failed(let failure):
            switch failure {
            case .invalidEndpoint: "Invalid local address"
            case .serverIdentity: "Mac identity changed or could not be verified. Remove it and scan a new QR."
            case .tls: "Secure connection failed"
            case .network: "Saved address unavailable. Retry or remove the Mac to scan a new QR."
            case .localNetworkDenied: "Local network access denied"
            case .timedOut: "Connection timed out"
            case .unexpectedMessage: "Unexpected server message"
            case .storage: "Session storage unavailable. Check Keychain or retry removal."
            case .revocationCleanup: "Server revoked the session. Local Keychain removal failed."
            }
        }
    }
}

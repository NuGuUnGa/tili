import SharedSwift
import SwiftUI
#if DEBUG
import AppKit
#endif

struct AgentMenu: View {
    @ObservedObject var server: LocalWSSServer
    let pairingProtocolVersion: Int
    let start: () -> Void
    let quit: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            controls
        }
        .padding()
        .frame(width: 320)
    }

    @ViewBuilder private var controls: some View {
        Text("QR protocol v\(pairingProtocolVersion)")
        switch server.state {
        case .stopped:
            Button("Start local WSS server", action: start)
        case .starting:
            Text("Starting local WSS server")
            Button("Stop server", action: server.stop)
        case .listening(let endpoint):
            Text("Listening on \(endpoint.host):\(endpoint.port)")
            if server.peerConnected { Text("Secure transport connected") }
            #if DEBUG
            Button("Copy transport check arguments") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(
                    "--wss-check \(endpoint.host) \(endpoint.port) \(endpoint.certificateSHA256)", forType: .string)
            }
            #endif
            if server.sessionAuthenticated {
                Text("Session connected")
            } else {
                pairingControls
            }
            Button("Stop server", action: server.stop)
        case .failed(let failure):
            switch failure {
            case .noLocalAddress: Text("No local Wi-Fi address")
            case .identity: Text("Could not create the TLS identity")
            case .listener: Text("Could not start the WSS server")
            }
            Button("Start local WSS server", action: start)
        }
        if server.hasRegistration || server.sessionStorageUnavailable {
            Button("Revoke mobile session", action: server.revokeRegistration)
        }
        if server.sessionStorageUnavailable {
            Text("Session storage unavailable")
        }
        Divider()
        Button("Quit tili Agent", action: quit)
            .keyboardShortcut("q")
    }

    private var pairingControls: some View {
        Group {
            if let offer = server.pairingOffer, let deadline = server.pairingDeadline {
                PairingCodeView(offer: offer, deadline: deadline).id(offer.offerID)
                Button("Issue a new QR") { Task { await server.issuePairingOffer() } }
                Button("Cancel pairing", action: server.cancelPairing)
            } else {
                switch server.pairingState {
                case .accepted: Text("Pairing verified")
                case .expired: Text("Pairing QR expired")
                case .issuing: Text("Generating pairing QR")
                case .unavailable: Text("Could not generate pairing QR")
                default: EmptyView()
                }
                if server.pairingState != .issuing {
                    Button("Start QR pairing") { Task { await server.issuePairingOffer() } }
                } else {
                    Button("Cancel pairing", action: server.cancelPairing)
                }
            }
        }
    }
}

private struct PairingCodeView: View {
    let offer: PairingOffer
    let deadline: ContinuousClock.Instant
    @State private var code: CGImage?

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            let remaining = ContinuousClock.now.duration(to: deadline).components
            let seconds = max(0, remaining.seconds + (remaining.attoseconds > 0 ? 1 : 0))
            if seconds > 0 {
                if let code {
                    Image(decorative: code, scale: 1)
                        .interpolation(.none)
                        .resizable()
                        .scaledToFit()
                        .frame(width: 270, height: 270)
                        .accessibilityLabel("Pairing QR")
                } else {
                    Text("Could not generate pairing QR")
                }
                Text("Expires at \(offer.expiresAt, style: .time)")
                Text("\(seconds) seconds remaining").monospacedDigit()
            } else {
                Text("Pairing QR expired")
            }
        }
        .task { code = try? PairingQRCode.image(for: offer) }
    }
}

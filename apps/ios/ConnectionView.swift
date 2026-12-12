import SharedSwift
import SwiftUI

struct ConnectionView: View {
    let state: PinnedWSSClient.State
    let pairingProtocolVersion: Int
    let disconnect: () -> Void

    var body: some View {
        ContentUnavailableView {
            Label(title, systemImage: "desktopcomputer")
        } description: {
            if state == .verified {
                Text("Ready for pairing")
            } else {
                Text("QR protocol v\(pairingProtocolVersion)")
            }
        } actions: {
            if state == .connecting || state == .verified {
                Button("Disconnect", action: disconnect)
            }
        }
    }

    private var title: LocalizedStringKey {
        switch state {
        case .idle: "No Mac connected"
        case .connecting: "Verifying Mac"
        case .verified: "Secure transport connected"
        case .closed: "Connection closed"
        case .failed(let failure):
            switch failure {
            case .invalidEndpoint: "Invalid local address"
            case .serverIdentity: "Mac identity could not be verified"
            case .tls: "Secure connection failed"
            case .network: "Network connection failed"
            case .timedOut: "Connection timed out"
            case .unexpectedMessage: "Unexpected server message"
            }
        }
    }
}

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
            Button("Stop server", action: server.stop)
        case .failed(let failure):
            switch failure {
            case .noLocalAddress: Text("No local Wi-Fi address")
            case .identity: Text("Could not create the TLS identity")
            case .listener: Text("Could not start the WSS server")
            }
            Button("Start local WSS server", action: start)
        }
        Divider()
        Button("Quit tili Agent", action: quit)
            .keyboardShortcut("q")
    }
}

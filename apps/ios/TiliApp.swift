import SharedSwift
import SwiftUI

@main
struct TiliApp: App {
    @StateObject private var client = PinnedWSSClient()

    var body: some Scene {
        WindowGroup {
            ConnectionView(state: client.state, pairingProtocolVersion: PairingOffer.version,
                           disconnect: client.disconnect)
                #if DEBUG
                .task { runTransportCheck() }
                #endif
        }
    }

    #if DEBUG
    /// Supply only the public endpoint and pin for a development smoke test before QR scanning exists.
    private func runTransportCheck() {
        let arguments = ProcessInfo.processInfo.arguments
        guard client.state == .idle,
              let index = arguments.firstIndex(of: "--wss-check"),
              arguments.count > index + 3,
              let port = UInt16(arguments[index + 2]),
              let endpoint = try? LocalWSSEndpoint(host: arguments[index + 1], port: port,
                                                  certificateSHA256: arguments[index + 3]) else { return }
        client.connect(to: endpoint)
    }
    #endif
}

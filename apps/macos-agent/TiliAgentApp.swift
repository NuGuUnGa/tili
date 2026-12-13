import AppKit
import CoreWLAN
import SharedSwift
import SwiftUI

@main
struct TiliAgentApp: App {
    @StateObject private var server = LocalWSSServer()

    var body: some Scene {
        MenuBarExtra("tili Agent", systemImage: "desktopcomputer") {
            AgentMenu(server: server, pairingProtocolVersion: PairingOffer.version, start: start) {
                server.stop()
                NSApplication.shared.terminate(nil)
            }
        }
        .menuBarExtraStyle(.window)
    }

    private func start() {
        server.start(interfaceName: CWWiFiClient.shared().interface()?.interfaceName)
    }
}

import AppKit
import SharedSwift
import SwiftUI

@main
struct TiliAgentApp: App {
    var body: some Scene {
        MenuBarExtra("tili Agent", systemImage: "desktopcomputer") {
            AgentMenu(pairingProtocolVersion: PairingOffer.version) {
                NSApplication.shared.terminate(nil)
            }
        }
    }
}

import SwiftUI

struct AgentMenu: View {
    let pairingProtocolVersion: Int
    let quit: () -> Void

    var body: some View {
        Text("QR protocol v\(pairingProtocolVersion)")
        Divider()
        Button("Quit tili Agent", action: quit)
            .keyboardShortcut("q")
    }
}

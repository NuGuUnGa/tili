import SwiftUI

struct ConnectionView: View {
    let pairingProtocolVersion: Int

    var body: some View {
        ContentUnavailableView {
            Label("No Mac connected", systemImage: "desktopcomputer")
        } description: {
            Text("QR protocol v\(pairingProtocolVersion)")
        }
    }
}

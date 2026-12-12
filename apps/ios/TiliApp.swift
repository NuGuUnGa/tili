import SharedSwift
import SwiftUI

@main
struct TiliApp: App {
    var body: some Scene {
        WindowGroup {
            ConnectionView(pairingProtocolVersion: PairingOffer.version)
        }
    }
}

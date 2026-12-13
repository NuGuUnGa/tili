import Foundation

struct PairingRequest: Codable {
    private let type: String
    private let version: Int
    let offerID: UUID
    let secret: Data

    init(offer: PairingOffer) {
        type = "pair.request"
        version = PairingOffer.version
        offerID = offer.offerID
        secret = offer.secret
    }

    static func decode(_ data: Data) -> Self? {
        guard let request = try? JSONDecoder().decode(Self.self, from: data),
              request.type == "pair.request", request.version == PairingOffer.version,
              request.secret.count == 32 else { return nil }
        return request
    }
}

enum PairingResult: String, Codable {
    case accepted, rejected, expired
}

struct PairingReply: Encodable {
    private let type = "pair.result"
    private let version = PairingOffer.version
    let result: PairingResult

    // A separate decode view verifies the discriminator and version instead of ignoring fixed values.
    static func decode(_ data: Data) -> PairingResult? {
        struct WireReply: Decodable {
            let type: String
            let version: Int
            let result: PairingResult
        }
        guard let reply = try? JSONDecoder().decode(WireReply.self, from: data),
              reply.type == "pair.result", reply.version == PairingOffer.version else { return nil }
        return reply.result
    }
}

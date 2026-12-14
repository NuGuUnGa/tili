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
    case accepted, rejected, expired, storageUnavailable
}

struct PairingReply: Codable {
    let type: String
    let version: Int
    let result: PairingResult
    let credentials: SessionCredentials?

    init(result: PairingResult, credentials: SessionCredentials? = nil) {
        type = "pair.result"
        version = PairingOffer.version
        self.result = result
        self.credentials = credentials
    }

    static func decode(_ data: Data) -> Self? {
        guard data.count <= WSSParameters.messageLimit,
              let reply = try? JSONDecoder().decode(Self.self, from: data),
              reply.type == "pair.result", reply.version == PairingOffer.version else { return nil }
        guard reply.result == .accepted ? reply.credentials?.isValid == true : reply.credentials == nil else {
            return nil
        }
        return reply
    }
}

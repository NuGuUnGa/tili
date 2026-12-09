import Foundation
import Network

public enum PairingOfferError: Error, Equatable {
    case invalidSize
    case malformedPayload
    case unsupportedVersion
    case invalidEndpoint
    case invalidFingerprint
    case invalidSecret
    case invalidExpiry
}

public struct PairingOffer: Sendable, Equatable {
    public static let version = 1
    public static let maximumPayloadBytes = 512

    public let offerID: UUID
    public let host: String
    public let port: UInt16
    public let certificateSHA256: String
    public let expiresAt: Date
    public let secret: Data

    private struct Payload: Codable {
        let version: Int
        let offerID: UUID
        let host: String
        let port: UInt16
        let certificateSHA256: String
        let expiresAt: Int64
        let secret: String
    }

    init(
        offerID: UUID,
        host: String,
        port: UInt16,
        certificateSHA256: String,
        expirySeconds: Int64,
        secret: Data
    ) throws {
        guard let address = IPv4Address(host),
              let firstOctet = address.rawValue.first,
              firstOctet > 0, firstOctet < 224, firstOctet != 127,
              port > 0 else {
            throw PairingOfferError.invalidEndpoint
        }
        guard certificateSHA256.utf8.count == 64,
              certificateSHA256.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            throw PairingOfferError.invalidFingerprint
        }
        guard secret.count == 32 else { throw PairingOfferError.invalidSecret }
        guard (1...253_402_300_799).contains(expirySeconds) else {
            throw PairingOfferError.invalidExpiry
        }

        self.offerID = offerID
        self.host = host
        self.port = port
        self.certificateSHA256 = certificateSHA256
        self.expiresAt = Date(timeIntervalSince1970: TimeInterval(expirySeconds))
        self.secret = secret
    }

    public static func decodeQR(_ data: Data) throws -> Self {
        guard (1...maximumPayloadBytes).contains(data.count) else {
            throw PairingOfferError.invalidSize
        }
        guard let payload = try? JSONDecoder().decode(Payload.self, from: data) else {
            throw PairingOfferError.malformedPayload
        }
        guard payload.version == version else { throw PairingOfferError.unsupportedVersion }
        guard let secret = Data(base64Encoded: payload.secret),
              secret.base64EncodedString() == payload.secret else {
            throw PairingOfferError.invalidSecret
        }
        return try Self(
            offerID: payload.offerID,
            host: payload.host,
            port: payload.port,
            certificateSHA256: payload.certificateSHA256,
            expirySeconds: payload.expiresAt,
            secret: secret
        )
    }

    public func encodeQR() throws -> Data {
        try JSONEncoder().encode(Payload(
            version: Self.version,
            offerID: offerID,
            host: host,
            port: port,
            certificateSHA256: certificateSHA256,
            expiresAt: Int64(expiresAt.timeIntervalSince1970),
            secret: secret.base64EncodedString()
        ))
    }
}

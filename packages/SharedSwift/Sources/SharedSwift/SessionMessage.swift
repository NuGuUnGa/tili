import Foundation
import Security

struct SessionCredentials: Codable {
    let deviceID: UUID
    let token: Data

    var isValid: Bool { token.count == 32 }
}

struct SavedSession: Codable {
    let credentials: SessionCredentials
    let host: String
    let port: UInt16
    let fingerprint: String

    init(credentials: SessionCredentials, endpoint: LocalWSSEndpoint) {
        self.credentials = credentials
        host = endpoint.host
        port = endpoint.port
        fingerprint = endpoint.certificateSHA256
    }

    func endpoint() throws -> LocalWSSEndpoint {
        guard credentials.isValid else { throw SessionStorageError(status: errSecDecode) }
        return try LocalWSSEndpoint(host: host, port: port, certificateSHA256: fingerprint)
    }
}

struct SessionMessage: Codable {
    enum Kind: String, Codable {
        case authenticate = "session.auth"
        case authResult = "session.auth.result"
        case snapshot = "session.snapshot"
        case snapshotResult = "session.snapshot.result"
        case revoke = "session.revoke"
        case revokeResult = "session.revoke.result"
    }

    enum Result: String, Codable {
        case accepted, rejected, revoked, storageUnavailable
    }

    let type: Kind
    let version: Int
    let credentials: SessionCredentials?
    let result: Result?

    init(_ type: Kind, credentials: SessionCredentials? = nil, result: Result? = nil) {
        self.type = type
        version = PairingOffer.version
        self.credentials = credentials
        self.result = result
    }

    static func decode(_ data: Data) -> Self? {
        guard data.count <= WSSParameters.messageLimit,
              let value = try? JSONDecoder().decode(Self.self, from: data),
              value.version == PairingOffer.version else { return nil }
        switch value.type {
        case .authenticate:
            guard value.credentials?.isValid == true, value.result == nil else { return nil }
        case .snapshot, .revoke:
            guard value.credentials == nil, value.result == nil else { return nil }
        case .authResult:
            guard value.credentials == nil, value.result != nil else { return nil }
        case .snapshotResult:
            guard value.credentials == nil, value.result == .accepted else { return nil }
        case .revokeResult:
            guard value.credentials == nil,
                  value.result == .revoked || value.result == .storageUnavailable else { return nil }
        }
        return value
    }
}

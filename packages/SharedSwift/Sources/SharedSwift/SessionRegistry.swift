import CryptoKit
import Foundation
import Security

/// Agent-side single-device registration. All transitions serialize with the WSS server.
@MainActor
final class SessionRegistry {
    enum Status: String, Codable {
        case pending, active, revoked
    }

    private struct Record: Codable {
        let deviceID: UUID
        let key: Data?
        let verifier: Data?
        var status: Status
    }

    private let storage: any SessionStorage
    private var blocked = false

    init(storage: any SessionStorage) { self.storage = storage }

    func status() throws -> Status? { try record()?.status }

    func issue() throws -> SessionCredentials {
        guard !blocked else { throw SessionStorageError(status: errSecNotAvailable) }
        _ = try record() // Error/corruption is not equivalent to an empty store.
        let credentials = SessionCredentials(deviceID: UUID(), token: try randomBytes())
        let key = try randomBytes()
        let mac = HMAC<SHA256>.authenticationCode(for: credentials.token, using: SymmetricKey(data: key))
        try save(Record(deviceID: credentials.deviceID, key: key, verifier: Data(mac), status: .pending))
        return credentials
    }

    func authenticate(_ credentials: SessionCredentials, pendingID: UUID?) throws -> SessionMessage.Result {
        guard !blocked else { return .storageUnavailable }
        guard credentials.isValid, var record = try record(), record.deviceID == credentials.deviceID else {
            return .rejected
        }
        if record.status == .revoked { return .revoked }
        guard let key = record.key, let verifier = record.verifier,
              HMAC<SHA256>.isValidAuthenticationCode(verifier, authenticating: credentials.token,
                                                    using: SymmetricKey(data: key)) else { return .rejected }
        if record.status == .pending {
            guard pendingID == record.deviceID else { return .rejected }
            record.status = .active
            try save(record)
        }
        return .accepted
    }

    func discardPending(_ deviceID: UUID) throws {
        guard let record = try record(), record.deviceID == deviceID, record.status == .pending else { return }
        try revoke()
    }

    func revoke() throws {
        blocked = true
        if let existing = try record() {
            try save(Record(deviceID: existing.deviceID, key: nil, verifier: nil, status: .revoked))
        }
        blocked = false
    }

    private func record() throws -> Record? {
        guard let data = try storage.read() else { return nil }
        let record = try JSONDecoder().decode(Record.self, from: data)
        guard record.status == .revoked
            ? record.key == nil && record.verifier == nil
            : record.key?.count == 32 && record.verifier?.count == 32 else {
            throw SessionStorageError(status: errSecDecode)
        }
        return record
    }

    private func save(_ record: Record) throws {
        try storage.write(JSONEncoder().encode(record))
    }

    private func randomBytes() throws -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else { throw SessionStorageError(status: status) }
        return Data(bytes)
    }
}

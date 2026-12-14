import Foundation
import Testing
@testable import SharedSwift

@MainActor
final class MemorySessionStorage: SessionStorage {
    var data: Data?
    var failRead = false
    var failWrite = false
    var failRemove = false

    init(data: Data? = nil) { self.data = data }

    func read() throws -> Data? {
        guard !failRead else { throw SessionStorageError(status: -1) }
        return data
    }

    func write(_ data: Data) throws {
        guard !failWrite else { throw SessionStorageError(status: -1) }
        self.data = data
    }

    func remove() throws {
        guard !failRemove else { throw SessionStorageError(status: -1) }
        data = nil
    }
}

@MainActor
struct SessionTests {
    @Test func verifiesTokenAndIdentityWithoutStoringRawToken() throws {
        let storage = MemorySessionStorage()
        let registry = SessionRegistry(storage: storage)
        let credentials = try registry.issue()
        let wrong = SessionCredentials(deviceID: credentials.deviceID, token: Data(repeating: 0, count: 32))
        let unknown = SessionCredentials(deviceID: UUID(), token: credentials.token)
        let persisted = try #require(storage.data)
        let rawTokenStored = persisted.range(of: Data(credentials.token.base64EncodedString().utf8)) != nil
        #expect(!rawTokenStored)
        #expect(try registry.authenticate(credentials, pendingID: nil) == .rejected)
        #expect(try registry.authenticate(wrong, pendingID: credentials.deviceID) == .rejected)
        #expect(try registry.authenticate(unknown, pendingID: credentials.deviceID) == .rejected)
        #expect(try registry.authenticate(credentials, pendingID: credentials.deviceID) == .accepted)
        let restarted = SessionRegistry(storage: storage)
        #expect(try restarted.authenticate(credentials, pendingID: nil) == .accepted)
        try restarted.revoke()
        #expect(try SessionRegistry(storage: storage).authenticate(credentials, pendingID: nil) == .revoked)
    }

    @Test func corruptedRegistrationAndFailedRevokeFailClosed() throws {
        let storage = MemorySessionStorage()
        let registry = SessionRegistry(storage: storage)
        let credentials = try registry.issue()
        #expect(try registry.authenticate(credentials, pendingID: credentials.deviceID) == .accepted)
        storage.failWrite = true
        #expect(throws: SessionStorageError.self) { try registry.revoke() }
        #expect(try registry.authenticate(credentials, pendingID: nil) == .storageUnavailable)
        storage.failWrite = false
        try registry.revoke()
        storage.data = Data([0xff])
        #expect(throws: (any Error).self) {
            _ = try SessionRegistry(storage: storage).authenticate(credentials, pendingID: nil)
        }
    }

    @Test func rejectsMissingTokenAndUnsupportedCommands() {
        let invalid = [
            #"{"type":"session.auth","version":1}"#,
            #"{"type":"session.snapshot","version":2}"#,
            #"{"type":"action.execute","version":1}"#,
            #"{"type":"system.snapshot","version":1}"#,
            #"{"type":"session.revoke","version":1,"result":"accepted"}"#,
        ]
        for value in invalid {
            let rejected = SessionMessage.decode(Data(value.utf8)) == nil
            #expect(rejected)
        }
    }

    @Test func failedLocalRemovalDoesNotReconnectDuringThisRun() throws {
        let store = MemorySessionStorage()
        let credentials = SessionCredentials(deviceID: UUID(), token: Data(repeating: 1, count: 32))
        let endpoint = try LocalWSSEndpoint(host: "192.168.0.2", port: 443,
                                            certificateSHA256: String(repeating: "a", count: 64))
        try store.write(JSONEncoder().encode(SavedSession(credentials: credentials, endpoint: endpoint)))
        let client = PinnedWSSClient(storage: store)
        client.restoreSession()
        client.disconnect()
        store.failRemove = true
        client.forgetRegistration()
        #expect(client.state == .failed(.storage))
        client.restoreSession()
        #expect(client.state == .failed(.storage))
        store.failRemove = false
        client.forgetRegistration()
        #expect(client.state == .removedUnconfirmed)
        #expect(store.data == nil)
    }
}

#if os(iOS)
@MainActor
struct MobileKeychainTests {
    @Test func writesAndRestoresDeviceOnlyRegistration() throws {
        let service = "com.nuguunga.tili.tests." + UUID().uuidString
        let keychain = SessionKeychain(service: service)
        defer { try? keychain.remove() }
        let payload = Data([1, 2, 3]) // Non-secret test data in a uniquely scoped item.
        try keychain.write(payload)
        let newInstance = SessionKeychain(service: service)
        let restored = try newInstance.read()
        #expect(restored == payload)
        try newInstance.remove()
        #expect(try keychain.read() == nil)
    }
}
#endif

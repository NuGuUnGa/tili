import Foundation
import Security

@MainActor
protocol SessionStorage {
    func read() throws -> Data?
    func write(_ data: Data) throws
    func remove() throws
}

struct SessionStorageError: Error {
    let status: OSStatus
}

struct SessionKeychain: SessionStorage {
    let service: String

    private var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "registration-v1",
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
        ]
    }

    func read() throws -> Data? {
        var search = query
        search[kSecReturnData as String] = true
        search[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(search as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw SessionStorageError(status: status) }
        guard let data = item as? Data else { throw SessionStorageError(status: errSecDecode) }
        return data
    }

    func write(_ data: Data) throws {
        let values = [
            kSecValueData as String: data as Any,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let update = SecItemUpdate(query as CFDictionary, values as CFDictionary)
        if update == errSecSuccess { return }
        guard update == errSecItemNotFound else { throw SessionStorageError(status: update) }
        let attributes = query.merging(values) { _, value in value }
        let add = SecItemAdd(attributes as CFDictionary, nil)
        guard add == errSecSuccess else { throw SessionStorageError(status: add) }
    }

    func remove() throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SessionStorageError(status: status)
        }
    }
}

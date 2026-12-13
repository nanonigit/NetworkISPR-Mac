import CryptoKit
import Foundation
import Security

protocol FlowPayloadKeyStoring: Sendable {
    func createKey(id: UUID) throws -> SymmetricKey
    func loadKey(id: UUID) throws -> SymmetricKey
    func deleteKey(id: UUID) throws
}

struct KeychainFlowPayloadKeyStore: FlowPayloadKeyStoring {
    let accessGroup: String

    init(accessGroup: String) throws {
        guard !accessGroup.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw FlowDatabaseError.payloadProtection("A signed keychain access group is required.")
        }
        self.accessGroup = accessGroup
    }

    func createKey(id: UUID) throws -> SymmetricKey {
        let key = SymmetricKey(size: .bits256)
        var attributes = query(id: id)
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        attributes[kSecValueData as String] = key.withUnsafeBytes { Data($0) }
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw FlowDatabaseError.payloadProtection("Keychain could not store the database key (\(status)).")
        }
        return key
    }

    func loadKey(id: UUID) throws -> SymmetricKey {
        var attributes = query(id: id)
        attributes[kSecReturnData as String] = true
        attributes[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(attributes as CFDictionary, &result)
        guard status == errSecSuccess else {
            throw FlowDatabaseError.payloadProtection("Keychain could not load the database key (\(status)).")
        }
        guard let data = result as? Data, data.count == 32 else {
            throw FlowDatabaseError.payloadProtection("The stored database key is invalid.")
        }
        return SymmetricKey(data: data)
    }

    func deleteKey(id: UUID) throws {
        let status = SecItemDelete(query(id: id) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw FlowDatabaseError.payloadProtection("Keychain could not remove the unpublished database key (\(status)).")
        }
    }

    private func query(id: UUID) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.nanonigit.NetworkISPRMac.flow-payload",
            kSecAttrAccount as String: id.uuidString,
            kSecAttrAccessGroup as String: accessGroup,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false
        ]
    }
}

/// Owns the key created by one staged copy until the file is published.
final class StagedFlowPayloadKeyStore: FlowPayloadKeyStoring, @unchecked Sendable {
    private let backingStore: any FlowPayloadKeyStoring
    private let lock = NSLock()
    private var createdKeyID: UUID?

    init(backingStore: any FlowPayloadKeyStoring) {
        self.backingStore = backingStore
    }

    func createKey(id: UUID) throws -> SymmetricKey {
        try lock.withLock {
            guard createdKeyID == nil else {
                throw FlowDatabaseError.payloadProtection("The staged copy already has a key.")
            }
            let key = try backingStore.createKey(id: id)
            createdKeyID = id
            return key
        }
    }

    func loadKey(id: UUID) throws -> SymmetricKey {
        try backingStore.loadKey(id: id)
    }

    func deleteKey(id: UUID) throws {
        try lock.withLock {
            guard createdKeyID == id else { return }
            try backingStore.deleteKey(id: id)
            createdKeyID = nil
        }
    }

    func rollback() throws {
        if let id = lock.withLock({ createdKeyID }) {
            try deleteKey(id: id)
        }
    }
}

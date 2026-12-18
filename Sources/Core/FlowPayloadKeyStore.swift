import CryptoKit
import Foundation
import Security

protocol FlowPayloadKeyStoring: Sendable {
    func createKey(id: UUID) throws -> SymmetricKey
    func loadKey(id: UUID) throws -> SymmetricKey
    func deleteKey(id: UUID) throws
}

struct KeychainFlowPayloadKeyStore: FlowPayloadKeyStoring {
    private let accessGroup: String?

    static let personal = KeychainFlowPayloadKeyStore()
    private init() { accessGroup = nil }

    init(accessGroup: String) throws {
        guard !accessGroup.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw FlowDatabaseError.payloadProtection("A signed keychain access group is required.")
        }
        self.accessGroup = accessGroup
    }

    func createKey(id: UUID) throws -> SymmetricKey {
        let key = SymmetricKey(size: .bits256)
        var attributes = query(id: id)
        if accessGroup != nil {
            attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        } else {
            // Preflight the user's file-based store before SecItemAdd can offer to reset it.
            var keychain: SecKeychain?
            guard SecKeychainCopyDomainDefault(.user, &keychain) == errSecSuccess, let keychain else {
                throw FlowDatabaseError.payloadProtection(Localization.current.text(
                    "No default user keychain is available. The encrypted copy was cancelled. No keychain reset is needed."
                ))
            }
            attributes[kSecUseKeychain as String] = keychain
        }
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

    func query(id: UUID) -> [String: Any] {
        guard let accessGroup else {
            // Use macOS file-based Keychain ACLs. Never retry a failed shared-group lookup here.
            return [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: RuntimeStorage.keychainService("com.nanonigit.NetworkISPRMac.personal.flow-payload"),
                kSecAttrAccount as String: id.uuidString,
                kSecUseDataProtectionKeychain as String: false
            ]
        }
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: RuntimeStorage.keychainService("com.nanonigit.NetworkISPRMac.flow-payload"),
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

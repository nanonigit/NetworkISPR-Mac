import CryptoKit
import Foundation
import Security

protocol FlowPayloadKeyStoring: Sendable {
    func createKey(id: UUID) throws -> SymmetricKey
    func loadKey(id: UUID) throws -> SymmetricKey
}

struct KeychainFlowPayloadKeyStore: FlowPayloadKeyStoring {
    let accessGroup: String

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

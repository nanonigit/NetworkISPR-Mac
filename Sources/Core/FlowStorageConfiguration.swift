import Foundation

/// Shared launch configuration for the native app and the MCP executable.
public struct FlowStorageConfiguration: Sendable {
    public let databaseURL: URL
    public let keychainAccessGroup: String?

    public init(environment: [String: String] = ProcessInfo.processInfo.environment) throws {
        if let path = environment["NETWORKISPR_FLOW_DB"] {
            guard !path.isEmpty else {
                throw FlowDatabaseError.openFailed("NETWORKISPR_FLOW_DB cannot be empty.")
            }
            databaseURL = URL(fileURLWithPath: path)
        } else {
            databaseURL = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("NetworkISPR Mac/flows.sqlite")
        }
        if let group = environment["NETWORKISPR_FLOW_KEYCHAIN_GROUP"] {
            guard !group.isEmpty, !group.contains(where: { $0.isWhitespace }) else {
                throw FlowDatabaseError.payloadProtection("NETWORKISPR_FLOW_KEYCHAIN_GROUP is invalid.")
            }
            keychainAccessGroup = group
        } else {
            keychainAccessGroup = nil
        }
    }

    public func open(securityPolicy: SecurityPolicyEngine) throws -> FlowDatabase {
        if let keychainAccessGroup {
            return try FlowDatabase.openWithManagedPayloadKey(
                fileURL: databaseURL, accessGroup: keychainAccessGroup, securityPolicy: securityPolicy
            )
        }
        return try FlowDatabase(fileURL: databaseURL, securityPolicy: securityPolicy)
    }
}

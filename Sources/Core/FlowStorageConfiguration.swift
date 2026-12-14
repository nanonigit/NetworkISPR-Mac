import Foundation

/// Shared launch configuration for the native app and the MCP executable.
public struct FlowStorageConfiguration: Sendable {
    public let databaseURL: URL
    public let keychainAccessGroup: String?
    public let retentionDays: Int
    public let hasDatabasePathOverride: Bool
    private let usesSavedSelection: Bool

    public init(environment: [String: String] = ProcessInfo.processInfo.environment, selectedEncryptedPath: String? = nil) throws {
        usesSavedSelection = environment["NETWORKISPR_FLOW_DB"] == nil && selectedEncryptedPath != nil
        hasDatabasePathOverride = environment["NETWORKISPR_FLOW_DB"] != nil
        if let path = environment["NETWORKISPR_FLOW_DB"] {
            guard !path.isEmpty else {
                throw FlowDatabaseError.openFailed("NETWORKISPR_FLOW_DB cannot be empty.")
            }
            databaseURL = URL(fileURLWithPath: path)
        } else if let selectedEncryptedPath {
            guard SecurityPolicySnapshot.isValidFlowDatabasePath(selectedEncryptedPath) else {
                throw FlowDatabaseError.openFailed("The saved flow database path is invalid.")
            }
            databaseURL = URL(fileURLWithPath: selectedEncryptedPath)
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
            guard !usesSavedSelection else {
                throw FlowDatabaseError.payloadProtection("The selected encrypted database requires a signed Keychain access group.")
            }
            keychainAccessGroup = nil
        }
        if let rawDays = environment["NETWORKISPR_FLOW_RETENTION_DAYS"] {
            guard let days = Int(rawDays), days > 0 else {
                throw FlowDatabaseError.openFailed("NETWORKISPR_FLOW_RETENTION_DAYS must be a positive whole number.")
            }
            retentionDays = days
        } else {
            retentionDays = FlowDatabase.defaultRetentionDays
        }
    }

    public static func load(
        securityPolicy: SecurityPolicyEngine, environment: [String: String] = ProcessInfo.processInfo.environment
    ) async throws -> Self {
        if environment["NETWORKISPR_FLOW_DB"] != nil { return try Self(environment: environment) }
        let snapshot = await securityPolicy.snapshot()
        guard snapshot.configurationIssue == nil else { throw SecurityPolicyError.configurationUnreadable }
        return try Self(environment: environment, selectedEncryptedPath: snapshot.encryptedFlowDatabasePath)
    }

    public func saveEncryptedDatabaseSelection(at url: URL?, securityPolicy: SecurityPolicyEngine) async throws {
        guard !hasDatabasePathOverride else {
            throw FlowDatabaseError.openFailed("NETWORKISPR_FLOW_DB overrides saved database selections.")
        }
        guard url?.isFileURL != false else {
            throw FlowDatabaseError.openFailed("Choose a local database file.")
        }
        try await securityPolicy.setEncryptedFlowDatabasePath(url?.path) {
            guard let url else { return }
            guard let keychainAccessGroup else {
                throw FlowDatabaseError.payloadProtection("The selected encrypted database requires a signed Keychain access group.")
            }
            _ = try FlowDatabase.openWithManagedPayloadKey(
                fileURL: url, accessGroup: keychainAccessGroup, retentionDays: retentionDays,
                createIfMissing: false, securityPolicy: securityPolicy
            )
        }
    }

    public func open(securityPolicy: SecurityPolicyEngine, createIfMissing: Bool = true) throws -> FlowDatabase {
        if let keychainAccessGroup {
            return try FlowDatabase.openWithManagedPayloadKey(
                fileURL: databaseURL, accessGroup: keychainAccessGroup, retentionDays: retentionDays,
                createIfMissing: createIfMissing && !usesSavedSelection, securityPolicy: securityPolicy
            )
        }
        return try FlowDatabase(fileURL: databaseURL, retentionDays: retentionDays,
                                createIfMissing: createIfMissing, securityPolicy: securityPolicy)
    }

    public func copyPlaintextToEncrypted(at destination: URL, securityPolicy: SecurityPolicyEngine) async throws -> Int {
        guard let keychainAccessGroup else {
            throw FlowDatabaseError.payloadProtection("Set NETWORKISPR_FLOW_KEYCHAIN_GROUP to the signed access group.")
        }
        return try await FlowDatabase.copyPlaintextToManagedDatabase(
            from: databaseURL, to: destination, accessGroup: keychainAccessGroup, securityPolicy: securityPolicy
        )
    }
}

import Foundation

/// Shared launch configuration for the native app and the MCP executable.
public struct FlowStorageConfiguration: Sendable {
    public let databaseURL: URL
    public let keychainAccessGroup: String?
    public let retentionDays: Int
    public let hasDatabasePathOverride: Bool
    private let usesSavedSelection: Bool
    private let keyStore: (any FlowPayloadKeyStoring)?
    public var supportsEncryption: Bool { keyStore != nil }
    public var usesPersonalKeychain: Bool { supportsEncryption && keychainAccessGroup == nil }

    private static var personalStore: KeychainFlowPayloadKeyStore? {
        #if DEBUG && (!NETWORKISPR_PROTECTED_POLICY || NETWORKISPR_PERSONAL_PINNED)
        if Bundle.main.object(forInfoDictionaryKey: "NetworkISPRPersonal") as? Bool == true {
            return .personal
        }
        #endif
        return nil
    }

    public init(environment: [String: String] = ProcessInfo.processInfo.environment, selectedEncryptedPath: String? = nil) throws {
        try self.init(environment: environment, selectedEncryptedPath: selectedEncryptedPath, personalStore: Self.personalStore)
    }

    init(environment: [String: String], selectedEncryptedPath: String?, personalStore: (any FlowPayloadKeyStoring)?) throws {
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
            databaseURL = RuntimeStorage.root
                .appendingPathComponent("flows.sqlite")
        }
        try Self.checkDestination(databaseURL)
        if let group = environment["NETWORKISPR_FLOW_KEYCHAIN_GROUP"] {
            guard !group.isEmpty, !group.contains(where: { $0.isWhitespace }) else {
                throw FlowDatabaseError.payloadProtection("NETWORKISPR_FLOW_KEYCHAIN_GROUP is invalid.")
            }
            keychainAccessGroup = group
            keyStore = try KeychainFlowPayloadKeyStore(accessGroup: group)
        } else {
            keyStore = personalStore
            guard !usesSavedSelection || personalStore != nil else {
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

    private static func checkDestination(_ url: URL) throws {
        #if NETWORKISPR_VERIFICATION
        try RuntimeStorage.validate(root: RuntimeStorage.root, normal: RuntimeStorage.normalRoot,
                                    environment: ProcessInfo.processInfo.environment)
        guard url.standardizedFileURL.resolvingSymlinksInPath().path.hasPrefix(
            RuntimeStorage.root.resolvingSymlinksInPath().path + "/") else {
            throw FlowDatabaseError.openFailed("Choose a database inside verification storage.")
        }
        #endif
    }

    public static func load(
        securityPolicy: SecurityPolicyEngine, environment: [String: String] = ProcessInfo.processInfo.environment
    ) async throws -> Self {
        // A database override selects a file, but cannot replace the policy authority.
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
        if let url { try Self.checkDestination(url) }
        try await securityPolicy.setEncryptedFlowDatabasePath(url?.path) {
            guard let url else { return }
            guard let keyStore else {
                throw FlowDatabaseError.payloadProtection("The selected encrypted database requires a signed Keychain access group.")
            }
            _ = try FlowDatabase(
                fileURL: url, retentionDays: retentionDays, keyStore: keyStore, requireManagedProtection: true,
                createIfMissing: false, securityPolicy: securityPolicy
            )
        }
    }

    public func open(securityPolicy: SecurityPolicyEngine, createIfMissing: Bool = true) throws -> FlowDatabase {
        if let keyStore, usesSavedSelection || keychainAccessGroup != nil {
            return try FlowDatabase(
                fileURL: databaseURL, retentionDays: retentionDays, keyStore: keyStore, requireManagedProtection: true,
                createIfMissing: createIfMissing && !usesSavedSelection, securityPolicy: securityPolicy
            )
        }
        return try FlowDatabase(fileURL: databaseURL, retentionDays: retentionDays,
                                createIfMissing: createIfMissing, securityPolicy: securityPolicy)
    }

    public func copyToEncrypted(at destination: URL, securityPolicy: SecurityPolicyEngine) async throws -> Int {
        guard let keyStore else {
            throw FlowDatabaseError.payloadProtection("Set NETWORKISPR_FLOW_KEYCHAIN_GROUP to the signed access group.")
        }
        try Self.checkDestination(destination)
        return try await FlowDatabase.copyToManagedDatabase(
            from: databaseURL, to: destination, keyStore: keyStore,
            requireEncryptedSource: usesSavedSelection, securityPolicy: securityPolicy
        )
    }
}

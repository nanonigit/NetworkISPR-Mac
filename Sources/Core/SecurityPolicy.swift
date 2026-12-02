import Foundation
import Security
import Darwin

public enum SecurityProfile: String, Codable, CaseIterable, Identifiable, Sendable {
    case secure
    case testing
    case custom

    public var id: String { rawValue }
}

public enum SecurityDisposition: String, Codable, CaseIterable, Identifiable, Sendable {
    case allow
    case ask
    case deny

    public var id: String { rawValue }
}

public enum SecurityOperation: String, Codable, CaseIterable, Identifiable, Sendable {
    case authenticateAndAuthorize
    case selectNetworkInterface
    case networkConfiguration
    case networkSharing
    case installPrivilegedHelper
    case packetCapture
    case trafficAnalysis
    case tlsDecryption
    case manageCertificates
    case exportTrafficData
    case deleteTrafficData
    case manageAuditLog
    case generateTestEvidence
    case networkIsolation
    case cloudAITransmission
    case localLLMUse
    case mcpServerAccess
    case externalMCPCall
    case activeScan
    case approveOperation
    case automaticStopAndRecovery

    public var id: String { rawValue }
}

public struct SecurityPolicyApproval: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let operation: SecurityOperation
    public let scope: String
    public let createdAt: Date
    public let expiresAt: Date
    public let oneShot: Bool

    public init(
        id: String = UUID().uuidString,
        operation: SecurityOperation,
        scope: String,
        createdAt: Date,
        expiresAt: Date,
        oneShot: Bool
    ) {
        self.id = id
        self.operation = operation
        self.scope = scope
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.oneShot = oneShot
    }
}

public struct SecurityPolicySnapshot: Codable, Sendable, Equatable {
    public let schemaVersion: Int
    public var activeProfile: SecurityProfile
    public var profileRules: [SecurityProfile: [SecurityOperation: SecurityDisposition]]
    public var approvals: [SecurityPolicyApproval]
    public let configurationIssue: String?

    public init(
        activeProfile: SecurityProfile = .secure,
        profileRules: [SecurityProfile: [SecurityOperation: SecurityDisposition]] = Self.defaultRules,
        approvals: [SecurityPolicyApproval] = [],
        configurationIssue: String? = nil
    ) {
        self.schemaVersion = 1
        self.activeProfile = activeProfile
        self.profileRules = profileRules
        self.approvals = approvals
        self.configurationIssue = configurationIssue
    }

    public func disposition(for operation: SecurityOperation, in profile: SecurityProfile? = nil) -> SecurityDisposition {
        profileRules[profile ?? activeProfile]?[operation] ?? .ask
    }

    public static var defaultRules: [SecurityProfile: [SecurityOperation: SecurityDisposition]] {
        var secure = Dictionary(
            uniqueKeysWithValues: SecurityOperation.allCases.map { ($0, SecurityDisposition.ask) }
        )
        for operation in [
            SecurityOperation.selectNetworkInterface,
            .packetCapture,
            .trafficAnalysis,
            .mcpServerAccess,
            .manageAuditLog,
            .localLLMUse,
            .automaticStopAndRecovery
        ] {
            secure[operation] = .allow
        }
        secure[.activeScan] = .deny
        secure[.generateTestEvidence] = .deny

        var testing = Dictionary(
            uniqueKeysWithValues: SecurityOperation.allCases.map { ($0, SecurityDisposition.allow) }
        )
        testing[.authenticateAndAuthorize] = .ask
        testing[.networkConfiguration] = .ask
        testing[.installPrivilegedHelper] = .ask
        testing[.manageCertificates] = .ask
        testing[.cloudAITransmission] = .ask
        testing[.externalMCPCall] = .ask
        testing[.activeScan] = .ask
        testing[.approveOperation] = .ask
        testing[.automaticStopAndRecovery] = .allow

        return [
            .secure: secure,
            .testing: testing,
            .custom: secure
        ]
    }
}

public enum SecurityPolicyDecision: Sendable, Equatable {
    case allowedByPolicy
    case allowedByApproval(approvalID: String)
    case approvalRequired
    case denied
}

public enum SecurityPolicyError: Error, LocalizedError, Sendable, Equatable {
    case administratorAuthorizationRequired
    case approvalRequired(operation: SecurityOperation, scope: String)
    case operationDenied(operation: SecurityOperation, scope: String)
    case invalidApprovalScope
    case invalidApprovalExpiry
    case approvalOnlyForAskPolicy
    case configurationUnreadable
    case persistenceFailed(String)

    public var errorDescription: String? {
        switch self {
        case .administratorAuthorizationRequired:
            return "Administrator authorization is required to change security policy."
        case .approvalRequired(let operation, let scope):
            return "Approval is required for \(operation.rawValue) on \(scope)."
        case .operationDenied(let operation, let scope):
            return "Security policy denied \(operation.rawValue) on \(scope)."
        case .invalidApprovalScope:
            return "The approval scope must contain 1 to 512 characters."
        case .invalidApprovalExpiry:
            return "The approval expiry must be later than the current time."
        case .approvalOnlyForAskPolicy:
            return "An approval can only be created for an Ask policy."
        case .configurationUnreadable:
            return "The security policy file is unreadable. The policy was not changed."
        case .persistenceFailed(let reason):
            return "The security policy could not be saved: \(reason)"
        }
    }
}

protocol SecurityPolicyAdminAuthorizing: Sendable {
    func authorizePolicyChange() async -> Bool
}

/// Requests an administrator right through macOS Authorization Services at the point of a policy edit.
struct MacOSAdministratorAuthorizer: SecurityPolicyAdminAuthorizing {
    init() {}

    public func authorizePolicyChange() async -> Bool {
        await Task.detached(priority: .userInitiated) {
            var authorization: AuthorizationRef?
            guard AuthorizationCreate(nil, nil, [], &authorization) == errAuthorizationSuccess,
                  let authorization else {
                return false
            }
            defer { AuthorizationFree(authorization, [.destroyRights]) }

            let rightName = "system.privilege.admin"
            return rightName.withCString { name in
                var item = AuthorizationItem(
                    name: name,
                    valueLength: 0,
                    value: nil,
                    flags: 0
                )
                return withUnsafeMutablePointer(to: &item) { itemPointer in
                    var rights = AuthorizationRights(count: 1, items: itemPointer)
                    return AuthorizationCopyRights(
                        authorization,
                        &rights,
                        nil,
                        [.interactionAllowed, .extendRights],
                        nil
                    ) == errAuthorizationSuccess
                }
            }
        }.value
    }
}

public actor SecurityPolicyEngine {
    private static let maximumPolicyFileBytes = 1_048_576
    private var state: SecurityPolicySnapshot
    private let fileURL: URL?
    private let administratorAuthorizer: any SecurityPolicyAdminAuthorizing
    private var configurationUnreadable: Bool
    private var policyFileWasPresent: Bool

    public static var defaultFileURL: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("NetworkISPR Mac/Security/policy.json")
    }

    public init(fileURL: URL?) {
        self.init(fileURL: fileURL, administratorAuthorizer: MacOSAdministratorAuthorizer())
    }

    init(fileURL: URL?, administratorAuthorizer: any SecurityPolicyAdminAuthorizing) {
        self.fileURL = fileURL
        self.administratorAuthorizer = administratorAuthorizer
        let hasPolicyFile = fileURL.map { FileManager.default.fileExists(atPath: $0.path) } ?? false
        policyFileWasPresent = hasPolicyFile
        if let fileURL, hasPolicyFile {
            do {
                state = try Self.loadPolicy(from: fileURL)
                configurationUnreadable = false
            } catch {
                state = SecurityPolicySnapshot(configurationIssue: "Policy file is oversized, unsupported, or invalid.")
                configurationUnreadable = true
            }
        } else {
            state = SecurityPolicySnapshot()
            configurationUnreadable = false
        }
    }

    public func snapshot() -> SecurityPolicySnapshot {
        do {
            return try withLockedState { state }
        } catch {
            return SecurityPolicySnapshot(configurationIssue: "Policy file could not be read.")
        }
    }

    public func evaluate(
        _ operation: SecurityOperation,
        scope: String,
        now: Date = Date()
    ) throws -> SecurityPolicyDecision {
        try evaluate(operation, scope: scope, now: now, operationApproved: false)
    }

    func evaluate(
        _ operation: SecurityOperation,
        scope: String,
        now: Date,
        operationApproved: Bool
    ) throws -> SecurityPolicyDecision {
        let normalizedScope = scope.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalizedScope.isEmpty, normalizedScope.count <= 512 else { return .denied }
        return try withLockedState {
            if configurationUnreadable {
                return operation == .automaticStopAndRecovery ? .allowedByPolicy : .denied
            }
            switch state.disposition(for: operation) {
            case .allow:
                return .allowedByPolicy
            case .deny:
                return .denied
            case .ask:
                guard let approvalIndex = state.approvals.firstIndex(where: {
                    $0.operation == operation &&
                    $0.expiresAt > now &&
                    ($0.scope == normalizedScope || $0.scope == "*")
                }) else {
                    return operationApproved ? .allowedByApproval(approvalID: "operation-approval") : .approvalRequired
                }
                let approval = state.approvals[approvalIndex]
                guard approval.oneShot else {
                    return .allowedByApproval(approvalID: approval.id)
                }
                var updated = state
                updated.approvals.remove(at: approvalIndex)
                try persist(updated)
                state = updated
                return .allowedByApproval(approvalID: approval.id)
            }
        }
    }

    public func require(_ operation: SecurityOperation, scope: String, now: Date = Date()) throws {
        try require(operation, scope: scope, now: now, operationApproved: false)
    }

    func require(
        _ operation: SecurityOperation,
        scope: String,
        now: Date,
        operationApproved: Bool
    ) throws {
        switch try evaluate(operation, scope: scope, now: now, operationApproved: operationApproved) {
        case .allowedByPolicy, .allowedByApproval:
            return
        case .approvalRequired:
            throw SecurityPolicyError.approvalRequired(operation: operation, scope: scope)
        case .denied:
            throw SecurityPolicyError.operationDenied(operation: operation, scope: scope)
        }
    }

    public func setActiveProfile(_ profile: SecurityProfile) async throws {
        try await authorizePolicyChange()
        try withLockedState {
            try ensureConfigurationWritable()
            var updated = state
            updated.activeProfile = profile
            try persist(updated)
            state = updated
        }
    }

    public func setDisposition(
        _ disposition: SecurityDisposition,
        for operation: SecurityOperation,
        in profile: SecurityProfile
    ) async throws {
        try await authorizePolicyChange()
        try withLockedState {
            try ensureConfigurationWritable()
            var updated = state
            var rules = updated.profileRules[profile] ?? SecurityPolicySnapshot.defaultRules[profile] ?? [:]
            rules[operation] = disposition
            updated.profileRules[profile] = rules
            try persist(updated)
            state = updated
        }
    }

    @discardableResult
    public func grantApproval(
        for operation: SecurityOperation,
        scope: String,
        expiresAt: Date,
        oneShot: Bool = false,
        now: Date = Date()
    ) async throws -> SecurityPolicyApproval {
        try await authorizePolicyChange()
        let normalizedScope = scope.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalizedScope.isEmpty, normalizedScope.count <= 512 else {
            throw SecurityPolicyError.invalidApprovalScope
        }
        guard expiresAt > now else {
            throw SecurityPolicyError.invalidApprovalExpiry
        }
        return try withLockedState {
            try ensureConfigurationWritable()
            guard state.disposition(for: operation) == .ask else {
                throw SecurityPolicyError.approvalOnlyForAskPolicy
            }
            let approval = SecurityPolicyApproval(
                operation: operation,
                scope: normalizedScope,
                createdAt: now,
                expiresAt: expiresAt,
                oneShot: oneShot
            )
            var updated = state
            updated.approvals.removeAll { $0.operation == operation && $0.scope == normalizedScope }
            updated.approvals.append(approval)
            try persist(updated)
            state = updated
            return approval
        }
    }

    public func revokeApproval(id: String) async throws {
        try await authorizePolicyChange()
        try withLockedState {
            try ensureConfigurationWritable()
            var updated = state
            updated.approvals.removeAll { $0.id == id }
            try persist(updated)
            state = updated
        }
    }

    private func authorizePolicyChange() async throws {
        guard await administratorAuthorizer.authorizePolicyChange() else {
            throw SecurityPolicyError.administratorAuthorizationRequired
        }
    }

    private func ensureConfigurationWritable() throws {
        guard !configurationUnreadable else {
            throw SecurityPolicyError.configurationUnreadable
        }
    }

    private func withLockedState<T>(_ body: () throws -> T) throws -> T {
        guard let fileURL else { return try body() }
        do {
            let directory = fileURL.deletingLastPathComponent()
            try FileManager.default.createDirectory(
                at: directory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            try FileManager.default.setAttributes(
                [.posixPermissions: 0o700],
                ofItemAtPath: directory.path
            )
            let lockURL = fileURL.appendingPathExtension("lock")
            let descriptor = open(lockURL.path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, mode_t(0o600))
            guard descriptor >= 0 else { throw SecurityPolicyError.configurationUnreadable }
            defer { _ = close(descriptor) }
            guard fchmod(descriptor, mode_t(0o600)) == 0,
                  flock(descriptor, LOCK_EX) == 0 else {
                throw SecurityPolicyError.configurationUnreadable
            }
            defer { _ = flock(descriptor, LOCK_UN) }

            refreshFromDisk()
            return try body()
        } catch let error as SecurityPolicyError {
            throw error
        } catch {
            throw SecurityPolicyError.configurationUnreadable
        }
    }

    private func refreshFromDisk() {
        guard let fileURL else { return }
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            if policyFileWasPresent {
                state = SecurityPolicySnapshot(configurationIssue: "Policy file disappeared after initialization.")
                configurationUnreadable = true
            } else {
                state = SecurityPolicySnapshot()
                configurationUnreadable = false
            }
            return
        }
        policyFileWasPresent = true
        do {
            state = try Self.loadPolicy(from: fileURL)
            configurationUnreadable = false
        } catch {
            state = SecurityPolicySnapshot(configurationIssue: "Policy file is oversized, unsupported, or invalid.")
            configurationUnreadable = true
        }
    }

    private func persist(_ snapshot: SecurityPolicySnapshot) throws {
        guard let fileURL else { return }
        do {
            let directory = fileURL.deletingLastPathComponent()
            try FileManager.default.createDirectory(
                at: directory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            try FileManager.default.setAttributes(
                [.posixPermissions: 0o700],
                ofItemAtPath: directory.path
            )
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            let data = try encoder.encode(snapshot)
            guard data.count <= Self.maximumPolicyFileBytes else {
                throw SecurityPolicyError.persistenceFailed("Policy file exceeds the 1 MiB safety limit.")
            }
            try data.write(to: fileURL, options: .atomic)
            try FileManager.default.setAttributes(
                [.posixPermissions: 0o600],
                ofItemAtPath: fileURL.path
            )
            policyFileWasPresent = true
        } catch {
            throw SecurityPolicyError.persistenceFailed(error.localizedDescription)
        }
    }

    private static func loadPolicy(from fileURL: URL) throws -> SecurityPolicySnapshot {
        let attributes = try FileManager.default.attributesOfItem(atPath: fileURL.path)
        guard let size = attributes[.size] as? NSNumber,
              size.intValue <= maximumPolicyFileBytes else {
            throw SecurityPolicyError.configurationUnreadable
        }
        let loaded = try JSONDecoder().decode(SecurityPolicySnapshot.self, from: Data(contentsOf: fileURL))
        guard loaded.schemaVersion == 1 else {
            throw SecurityPolicyError.configurationUnreadable
        }
        return loaded
    }
}

import Foundation
import Security
import Darwin
import CryptoKit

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
    case usePrivilegedHelper
    case packetCapture
    case trafficAnalysis
    case tlsDecryption
    case manageCertificates
    case configureFlowStorage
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

    public var localizedTitleKey: String {
        switch self {
        case .authenticateAndAuthorize: return "Authentication and authorization"
        case .selectNetworkInterface: return "Select network interface"
        case .networkConfiguration: return "Change network configuration"
        case .networkSharing: return "Start or maintain network sharing"
        case .installPrivilegedHelper: return "Install privileged helper"
        case .usePrivilegedHelper: return "Use registered privileged helper"
        case .packetCapture: return "Capture packets"
        case .trafficAnalysis: return "Analyze traffic"
        case .tlsDecryption: return "Decrypt TLS traffic"
        case .manageCertificates: return "Manage certificates"
        case .configureFlowStorage: return "Configure encrypted flow storage"
        case .exportTrafficData: return "Export traffic data"
        case .deleteTrafficData: return "Delete traffic data"
        case .manageAuditLog: return "Manage audit log"
        case .generateTestEvidence: return "Generate test evidence"
        case .networkIsolation: return "Network isolation"
        case .cloudAITransmission: return "Send data to cloud AI"
        case .localLLMUse: return "Use local language model"
        case .mcpServerAccess: return "MCP server access"
        case .externalMCPCall: return "Call external MCP tools"
        case .activeScan: return "Active scanning"
        case .approveOperation: return "Approve an operation"
        case .automaticStopAndRecovery: return "Automatic stop and recovery"
        }
    }
}

struct SecurityPolicyRequirement: Sendable {
    let operation: SecurityOperation
    let scope: String

    init(_ operation: SecurityOperation, scope: String) {
        self.operation = operation
        self.scope = scope
    }
}

enum RunningPolicyDenial: Sendable {
    case unreadable, denied
}

public enum SecurityPolicyAuditKind: String, Codable, Sendable, Equatable {
    case operationEvaluated
    case profileChanged
    case ruleChanged
    case approvalGranted
    case approvalRevoked
    case auditLoggingChanged
    case auditLogCleared
}

public enum SecurityPolicyAuditOutcome: String, Codable, Sendable, Equatable {
    case allowed
    case approvalRequired
    case denied
}

private enum SecurityPolicyScopeNormalizer {
    static func normalize(_ scope: String) -> String {
        if let components = URLComponents(string: scope),
           let scheme = components.scheme,
           let host = components.host {
            let port = components.port.map { ":\($0)" } ?? ""
            return "\(scheme.lowercased())://\(host.lowercased())\(port)"
        }

        let authority = scope.hasPrefix("//") ? scope : "//\(scope)"
        if let components = URLComponents(string: authority), let host = components.host {
            let port = components.port.map { ":\($0)" } ?? ""
            return "\(host.lowercased())\(port)"
        }

        let withoutQueryOrFragment = scope.prefix { $0 != "?" && $0 != "#" }
        let safe = String(withoutQueryOrFragment).replacingOccurrences(
            of: #"(?i)(api[-_]?key|token|password|secret|authorization|cookie)\s*[:=]\s*([^&\s]+)"#,
            with: "$1=[REDACTED]",
            options: .regularExpression
        )
        let redactedCredentials = safe.replacingOccurrences(
            of: #"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/-]+=*"#,
            with: "[REDACTED]",
            options: .regularExpression
        )
        if redactedCredentials != scope {
            return "opaque:\(fingerprint(scope))"
        }
        if redactedCredentials.count >= 32,
           redactedCredentials.range(of: #"^[A-Za-z0-9_+/=-]+$"#, options: .regularExpression) != nil {
            return "opaque:\(fingerprint(scope))"
        }
        return String(redactedCredentials.prefix(512))
    }

    private static func fingerprint(_ scope: String) -> String {
        SHA256.hash(data: Data(scope.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
    }
}

/// Metadata-only record. It deliberately has no field for packet, request, credential, or key contents.
public struct SecurityPolicyAuditEvent: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let timestamp: Date
    public let kind: SecurityPolicyAuditKind
    public let operation: SecurityOperation?
    public let scope: String?
    public let profile: SecurityProfile
    public let disposition: SecurityDisposition?
    public let outcome: SecurityPolicyAuditOutcome?
    public let approvalID: String?
    public let approvalExpiresAt: Date?
    public let approvalOneShot: Bool?
    public let auditLoggingEnabled: Bool?

    public init(
        id: String = UUID().uuidString,
        timestamp: Date,
        kind: SecurityPolicyAuditKind,
        operation: SecurityOperation? = nil,
        scope: String? = nil,
        profile: SecurityProfile,
        disposition: SecurityDisposition? = nil,
        outcome: SecurityPolicyAuditOutcome? = nil,
        approvalID: String? = nil,
        approvalExpiresAt: Date? = nil,
        approvalOneShot: Bool? = nil,
        auditLoggingEnabled: Bool? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.kind = kind
        self.operation = operation
        self.scope = scope
        self.profile = profile
        self.disposition = disposition
        self.outcome = outcome
        self.approvalID = approvalID
        self.approvalExpiresAt = approvalExpiresAt
        self.approvalOneShot = approvalOneShot
        self.auditLoggingEnabled = auditLoggingEnabled
    }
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
    static let currentSchemaVersion = 3

    public let schemaVersion: Int
    public var activeProfile: SecurityProfile
    public var profileRules: [SecurityProfile: [SecurityOperation: SecurityDisposition]]
    public var approvals: [SecurityPolicyApproval]
    public var auditLoggingEnabled: Bool
    public fileprivate(set) var externalMCPServers: [ExternalMCPServerConfig] = []
    public fileprivate(set) var mcpToolPolicy: MCPPolicyConfig?
    public fileprivate(set) var mcpAuditRetentionDays: Int?
    public fileprivate(set) var encryptedFlowDatabasePath: String?
    fileprivate var mcpAuditRetentionLastRun: Date?
    public var auditEvents: [SecurityPolicyAuditEvent]
    public let configurationIssue: String?

    public init(
        activeProfile: SecurityProfile = .secure,
        profileRules: [SecurityProfile: [SecurityOperation: SecurityDisposition]] = Self.defaultRules,
        approvals: [SecurityPolicyApproval] = [],
        auditLoggingEnabled: Bool = true,
        auditEvents: [SecurityPolicyAuditEvent] = [],
        configurationIssue: String? = nil
    ) {
        self.schemaVersion = Self.currentSchemaVersion
        self.activeProfile = activeProfile
        self.profileRules = profileRules
        self.approvals = approvals
        self.auditLoggingEnabled = auditLoggingEnabled
        self.auditEvents = auditEvents
        self.configurationIssue = configurationIssue
    }

    private enum CodingKeys: String, CodingKey {
        case schemaVersion
        case activeProfile
        case profileRules
        case approvals
        case auditLoggingEnabled
        case externalMCPServers
        case mcpToolPolicy
        case mcpAuditRetentionDays
        case encryptedFlowDatabasePath
        case mcpAuditRetentionLastRun
        case auditEvents
        case configurationIssue
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let storedVersion = try container.decodeIfPresent(Int.self, forKey: .schemaVersion) ?? 1
        guard (1...Self.currentSchemaVersion).contains(storedVersion) else {
            throw DecodingError.dataCorruptedError(
                forKey: .schemaVersion,
                in: container,
                debugDescription: "Unsupported security policy schema version."
            )
        }
        schemaVersion = Self.currentSchemaVersion
        activeProfile = try container.decodeIfPresent(SecurityProfile.self, forKey: .activeProfile) ?? .secure
        profileRules = try container.decodeIfPresent(
            [SecurityProfile: [SecurityOperation: SecurityDisposition]].self,
            forKey: .profileRules
        ) ?? Self.defaultRules
        let decodedApprovals = try container.decodeIfPresent(
            [SecurityPolicyApproval].self,
            forKey: .approvals
        ) ?? []
        approvals = decodedApprovals.map { approval in
            SecurityPolicyApproval(
                id: approval.id,
                operation: approval.operation,
                scope: SecurityPolicyScopeNormalizer.normalize(
                    approval.scope.trimmingCharacters(in: .whitespacesAndNewlines)
                ),
                createdAt: approval.createdAt,
                expiresAt: approval.expiresAt,
                oneShot: approval.oneShot
            )
        }
        auditLoggingEnabled = try container.decodeIfPresent(Bool.self, forKey: .auditLoggingEnabled) ?? true
        mcpAuditRetentionDays = try container.decodeIfPresent(Int.self, forKey: .mcpAuditRetentionDays)
        if let days = mcpAuditRetentionDays, !(1...3650).contains(days) {
            throw DecodingError.dataCorruptedError(forKey: .mcpAuditRetentionDays, in: container,
                                                   debugDescription: "Invalid MCP audit retention period.")
        }
        externalMCPServers = try container.decodeIfPresent([ExternalMCPServerConfig].self, forKey: .externalMCPServers) ?? []
        guard Set(externalMCPServers.map(\.id)).count == externalMCPServers.count,
              externalMCPServers.allSatisfy({ $0.isValidRegistration }) else {
            throw DecodingError.dataCorruptedError(forKey: .externalMCPServers, in: container,
                                                   debugDescription: "Invalid external MCP registration.")
        }
        mcpToolPolicy = try container.decodeIfPresent(MCPPolicyConfig.self, forKey: .mcpToolPolicy)
        if let limit = mcpToolPolicy?.defaultBodyMaxBytes, !(256...32_768).contains(limit) {
            throw DecodingError.dataCorruptedError(forKey: .mcpToolPolicy, in: container,
                                                   debugDescription: "Invalid MCP body limit.")
        }
        mcpAuditRetentionLastRun = try container.decodeIfPresent(Date.self, forKey: .mcpAuditRetentionLastRun)
        encryptedFlowDatabasePath = try container.decodeIfPresent(String.self, forKey: .encryptedFlowDatabasePath)
        if let path = encryptedFlowDatabasePath, !Self.isValidFlowDatabasePath(path) {
            throw DecodingError.dataCorruptedError(forKey: .encryptedFlowDatabasePath, in: container,
                                                   debugDescription: "Invalid encrypted flow database path.")
        }
        auditEvents = try container.decodeIfPresent([SecurityPolicyAuditEvent].self, forKey: .auditEvents) ?? []
        configurationIssue = try container.decodeIfPresent(String.self, forKey: .configurationIssue)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(schemaVersion, forKey: .schemaVersion)
        try container.encode(activeProfile, forKey: .activeProfile)
        try container.encode(profileRules, forKey: .profileRules)
        try container.encode(approvals, forKey: .approvals)
        try container.encode(auditLoggingEnabled, forKey: .auditLoggingEnabled)
        try container.encode(externalMCPServers, forKey: .externalMCPServers)
        try container.encodeIfPresent(mcpToolPolicy, forKey: .mcpToolPolicy)
        try container.encodeIfPresent(mcpAuditRetentionDays, forKey: .mcpAuditRetentionDays)
        try container.encodeIfPresent(mcpAuditRetentionLastRun, forKey: .mcpAuditRetentionLastRun)
        try container.encodeIfPresent(encryptedFlowDatabasePath, forKey: .encryptedFlowDatabasePath)
        try container.encode(auditEvents, forKey: .auditEvents)
        try container.encodeIfPresent(configurationIssue, forKey: .configurationIssue)
    }

    public func disposition(for operation: SecurityOperation, in profile: SecurityProfile? = nil) -> SecurityDisposition {
        profileRules[profile ?? activeProfile]?[operation] ?? .ask
    }

    static func isValidFlowDatabasePath(_ path: String) -> Bool {
        path.hasPrefix("/") && path != "/" && !path.utf8.contains(0)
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
        testing[.usePrivilegedHelper] = .ask
        testing[.manageCertificates] = .ask
        testing[.configureFlowStorage] = .ask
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

private struct PendingSecurityPolicyEvaluation {
    let operation: SecurityOperation
    let scope: String
    let profile: SecurityProfile
    let disposition: SecurityDisposition
    let decision: SecurityPolicyDecision
    let approval: SecurityPolicyApproval?
}

public enum SecurityPolicyError: Error, LocalizedError, Sendable, Equatable {
    case administratorAuthorizationRequired
    case approvalRequired(operation: SecurityOperation, scope: String)
    case operationDenied(operation: SecurityOperation, scope: String)
    case invalidApprovalScope
    case invalidApprovalExpiry
    case approvalOnlyForAskPolicy
    case approvalNotFound
    case configurationUnreadable
    case persistenceFailed(String)

    public var errorDescription: String? {
        localizedErrorDescription(using: .current)
    }

    public func localizedErrorDescription(using localization: Localization) -> String {
        switch self {
        case .administratorAuthorizationRequired:
            return localization.text("Administrator authorization is required to change security policy.")
        case .approvalRequired(.usePrivilegedHelper, let scope):
            return localization.format("Approve use of the registered privileged helper for %@ in Security Settings.", scope)
        case .operationDenied(.usePrivilegedHelper, let scope):
            return localization.format("Security Settings deny use of the registered privileged helper for %@.", scope)
        case .approvalRequired(_, let scope):
            return localization.format("Security policy approval is required for this operation on %@.", scope)
        case .operationDenied(_, let scope):
            return localization.format("The security policy denied this operation on %@.", scope)
        case .invalidApprovalScope:
            return "The approval scope must contain 1 to 512 characters."
        case .invalidApprovalExpiry:
            return "The approval expiry must be later than the current time."
        case .approvalOnlyForAskPolicy:
            return "An approval can only be created for an Ask policy."
        case .approvalNotFound:
            return "The approval no longer exists. Refresh the security settings and try again."
        case .configurationUnreadable:
            return localization.text("Security policy could not be read.")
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
            (try? PolicyAdminRight.acquire()) != nil
        }.value
    }
}

extension SecurityPolicySnapshot {
    // Runtime writes can consume single-use grants and append evaluation records only.
    func permitsRuntimeUpdate(_ next: Self) -> Bool {
        var candidate = self
        let retained = Set(next.approvals.map(\.id))
        candidate.approvals.removeAll { $0.oneShot && !retained.contains($0.id) }
        if next.mcpAuditRetentionLastRun != mcpAuditRetentionLastRun {
            guard auditLoggingEnabled, mcpAuditRetentionDays != nil, disposition(for: .manageAuditLog) == .allow,
                  let date = next.mcpAuditRetentionLastRun, abs(date.timeIntervalSinceNow) < 60 else { return false }
            candidate.mcpAuditRetentionLastRun = date
        }
        if next.auditEvents != auditEvents {
            guard auditLoggingEnabled, next.auditEvents.count <= 512 else { return false }
            let known = Set(auditEvents.map(\.id))
            let additions = next.auditEvents.filter { !known.contains($0.id) }
            guard !additions.isEmpty, additions.allSatisfy({
                $0.kind == .operationEvaluated && $0.profile == activeProfile
            }) else { return false }
            candidate.auditEvents = Array((auditEvents + additions).suffix(512))
        }
        return candidate == next
    }
}

public actor SecurityPolicyEngine {
    public static let authorityUnavailable = "Protected policy unavailable"
    private static let maximumPolicyFileBytes = 1_048_576
    private var state: SecurityPolicySnapshot
    private let channel: (any PolicyChannel)?
    private var revision: Data?
    private let fileURL: URL?
    private let administratorAuthorizer: any SecurityPolicyAdminAuthorizing
    private var configurationUnreadable: Bool
    private var policyFileWasPresent: Bool

    public static var defaultFileURL: URL {
        RuntimeStorage.root
            .appendingPathComponent("Security/policy.json")
    }

    public init(fileURL: URL?) {
        #if DEBUG && !NETWORKISPR_PROTECTED_POLICY
        self.init(fileURL: fileURL, administratorAuthorizer: MacOSAdministratorAuthorizer())
        #else
        self.init(fileURL: fileURL, administratorAuthorizer: MacOSAdministratorAuthorizer(),
                  channel: SignedPolicyChannel())
        #endif
    }

    init(fileURL: URL?, administratorAuthorizer: any SecurityPolicyAdminAuthorizing,
         channel: (any PolicyChannel)? = nil) {
        self.channel = channel
        self.fileURL = fileURL
        self.administratorAuthorizer = administratorAuthorizer
        do {
            let loaded = try (channel == nil ? fileURL : nil).flatMap { try Self.loadPolicy(from: $0) }
            state = loaded ?? SecurityPolicySnapshot()
            configurationUnreadable = false
            policyFileWasPresent = loaded != nil
        } catch {
            state = SecurityPolicySnapshot(configurationIssue: "Policy file is oversized, unsupported, or invalid.")
            configurationUnreadable = true
            policyFileWasPresent = true
        }
    }

    public func snapshot() -> SecurityPolicySnapshot {
        do {
            return try withLockedState { state }
        } catch {
            return SecurityPolicySnapshot(configurationIssue: channel == nil ? "Policy file could not be read." : Self.authorityUnavailable)
        }
    }

    func runningDenial(for operations: [SecurityOperation]) -> RunningPolicyDenial? {
        let current = snapshot()
        if current.configurationIssue != nil { return .unreadable }
        return operations.contains { current.disposition(for: $0) == .deny } ? .denied : nil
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
        operationApproved: Bool,
        approvalID: String? = nil,
        deferAllowedDecision: Bool = false
    ) throws -> SecurityPolicyDecision {
        let trimmedScope = scope.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedScope.isEmpty, trimmedScope.count <= 512 else {
            return operation == .automaticStopAndRecovery ? .allowedByPolicy : .denied
        }
        let normalizedScope = SecurityPolicyScopeNormalizer.normalize(trimmedScope)
        guard !normalizedScope.isEmpty else {
            return operation == .automaticStopAndRecovery ? .allowedByPolicy : .denied
        }
        do {
            return try withLockedState {
                if configurationUnreadable {
                    return operation == .automaticStopAndRecovery ? .allowedByPolicy : .denied
                }
                let profile = state.activeProfile
                let disposition = state.disposition(for: operation)
                var updated = state
                let decision: SecurityPolicyDecision
                var decisionApprovalExpiresAt: Date?
                var decisionApprovalOneShot: Bool?
                switch disposition {
                case .allow:
                    decision = .allowedByPolicy
                case .deny:
                    decision = .denied
                case .ask:
                    guard let approvalIndex = updated.approvals.firstIndex(where: {
                        $0.operation == operation &&
                        $0.expiresAt > now &&
                        ($0.scope == normalizedScope || $0.scope == "*")
                    }) else {
                        if operationApproved, let approvalID {
                            decision = .allowedByApproval(approvalID: approvalID)
                        } else {
                            decision = .approvalRequired
                        }
                        break
                    }
                    let approval = updated.approvals[approvalIndex]
                    decisionApprovalExpiresAt = approval.expiresAt
                    decisionApprovalOneShot = approval.oneShot
                    guard approval.oneShot else {
                        decision = .allowedByApproval(approvalID: approval.id)
                        break
                    }
                    updated.approvals.remove(at: approvalIndex)
                    decision = .allowedByApproval(approvalID: approval.id)
                }

                // During preflight persist refusals only. Consume approval after OS authentication.
                if deferAllowedDecision {
                    switch decision {
                    case .allowedByPolicy, .allowedByApproval: return decision
                    case .approvalRequired, .denied: break
                    }
                }

                if updated.auditLoggingEnabled {
                    let outcome: SecurityPolicyAuditOutcome
                    let recordedApprovalID: String?
                    switch decision {
                    case .allowedByPolicy:
                        outcome = .allowed
                        recordedApprovalID = nil
                    case .allowedByApproval(let id):
                        outcome = .allowed
                        recordedApprovalID = id
                    case .approvalRequired:
                        outcome = .approvalRequired
                        recordedApprovalID = nil
                    case .denied:
                        outcome = .denied
                        recordedApprovalID = nil
                    }
                    Self.appendAuditEvent(
                        SecurityPolicyAuditEvent(
                            timestamp: now,
                            kind: .operationEvaluated,
                            operation: operation,
                            scope: normalizedScope,
                            profile: profile,
                            disposition: disposition,
                            outcome: outcome,
                            approvalID: recordedApprovalID,
                            approvalExpiresAt: decisionApprovalExpiresAt,
                            approvalOneShot: decisionApprovalOneShot
                        ),
                        to: &updated
                    )
                }

                if updated != state {
                    do {
                        try persist(updated)
                        state = updated
                    } catch {
                        // A logging failure must never prevent the user from stopping or recovering the network.
                        if operation != .automaticStopAndRecovery {
                            throw error
                        }
                    }
                }
                return decision
            }
        } catch {
            // Network stop/recovery must remain available when the policy or audit store cannot be read.
            if operation == .automaticStopAndRecovery {
                return .allowedByPolicy
            }
            throw error
        }
    }

    public func require(_ operation: SecurityOperation, scope: String, now: Date = Date()) throws {
        try require(operation, scope: scope, now: now, operationApproved: false)
    }

    func require(
        _ operation: SecurityOperation,
        scope: String,
        now: Date,
        operationApproved: Bool,
        approvalID: String? = nil
    ) throws {
        switch try evaluate(
            operation,
            scope: scope,
            now: now,
            operationApproved: operationApproved,
            approvalID: approvalID
        ) {
        case .allowedByPolicy, .allowedByApproval:
            return
        case .approvalRequired:
            throw SecurityPolicyError.approvalRequired(
                operation: operation,
                scope: SecurityPolicyScopeNormalizer.normalize(scope.trimmingCharacters(in: .whitespacesAndNewlines))
            )
        case .denied:
            throw SecurityPolicyError.operationDenied(
                operation: operation,
                scope: SecurityPolicyScopeNormalizer.normalize(scope.trimmingCharacters(in: .whitespacesAndNewlines))
            )
        }
    }

    public func setActiveProfile(_ profile: SecurityProfile) async throws {
        let right = try await authorizePolicyChange()
        try withLockedState {
            try ensureConfigurationWritable()
            var updated = state
            updated.activeProfile = profile
            Self.appendAuditEvent(
                SecurityPolicyAuditEvent(timestamp: Date(), kind: .profileChanged, profile: profile),
                to: &updated
            )
            try persist(updated, right: right)
            state = updated
        }
    }

    public func setDisposition(
        _ disposition: SecurityDisposition,
        for operation: SecurityOperation,
        in profile: SecurityProfile
    ) async throws {
        let right = try await authorizePolicyChange()
        try withLockedState {
            try ensureConfigurationWritable()
            var updated = state
            var rules = updated.profileRules[profile] ?? SecurityPolicySnapshot.defaultRules[profile] ?? [:]
            rules[operation] = disposition
            updated.profileRules[profile] = rules
            Self.appendAuditEvent(
                SecurityPolicyAuditEvent(
                    timestamp: Date(),
                    kind: .ruleChanged,
                    operation: operation,
                    profile: profile,
                    disposition: disposition
                ),
                to: &updated
            )
            try persist(updated, right: right)
            state = updated
        }
    }

    /// Evaluates prerequisites as one unit so a failed start does not consume only part of a one-shot approval set.
    func requireAll(_ requirements: [SecurityPolicyRequirement], now: Date = Date(),
                    explicitCloudApprovalID: String? = nil) throws {
        try evaluateAll(requirements, now: now, explicitCloudApprovalID: explicitCloudApprovalID, preflight: false)
    }

    func preflightAll(_ requirements: [SecurityPolicyRequirement]) throws {
        try evaluateAll(requirements, now: Date(), explicitCloudApprovalID: nil, preflight: true)
    }

    /// Background sharing checks must not spend approvals reserved for explicit actions.
    func authorizeSharingObservation(_ requirements: [SecurityPolicyRequirement]) throws -> Bool {
        do {
            try evaluateAll(requirements, now: Date(), explicitCloudApprovalID: nil,
                            preflight: false, reusableOnly: true)
            return true
        } catch SecurityPolicyError.approvalRequired { return false }
          catch SecurityPolicyError.operationDenied { return false }
    }

    private func evaluateAll(_ requirements: [SecurityPolicyRequirement], now: Date,
                             explicitCloudApprovalID: String?, preflight: Bool, reusableOnly: Bool = false) throws {
        var normalized: [(requirement: SecurityPolicyRequirement, scope: String)] = []
        var scopeByOperation: [SecurityOperation: String] = [:]
        for requirement in requirements {
            let trimmedScope = requirement.scope.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedScope.isEmpty, trimmedScope.count <= 512 else {
                if requirement.operation == .automaticStopAndRecovery { continue }
                throw SecurityPolicyError.operationDenied(operation: requirement.operation, scope: "")
            }
            let scope = SecurityPolicyScopeNormalizer.normalize(trimmedScope)
            guard !scope.isEmpty else {
                if requirement.operation == .automaticStopAndRecovery { continue }
                throw SecurityPolicyError.operationDenied(operation: requirement.operation, scope: "")
            }
            if let existingScope = scopeByOperation[requirement.operation] {
                guard existingScope == scope else {
                    throw SecurityPolicyError.operationDenied(operation: requirement.operation, scope: scope)
                }
                continue
            }
            scopeByOperation[requirement.operation] = scope
            normalized.append((requirement, scope))
        }
        guard !normalized.isEmpty else { return }
        let onlySafeStopRequirements = normalized.allSatisfy { $0.requirement.operation == .automaticStopAndRecovery }

        let evaluations: [PendingSecurityPolicyEvaluation]
        do {
            evaluations = try withLockedState {
                let profile = state.activeProfile
                guard !configurationUnreadable else {
                    return normalized.map { item in
                        let disposition = state.disposition(for: item.requirement.operation)
                        return PendingSecurityPolicyEvaluation(
                            operation: item.requirement.operation,
                            scope: item.scope,
                            profile: profile,
                            disposition: disposition,
                            decision: item.requirement.operation == .automaticStopAndRecovery ? .allowedByPolicy : .denied,
                            approval: nil
                        )
                    }
                }

                var results: [PendingSecurityPolicyEvaluation] = []
                for item in normalized {
                    let operation = item.requirement.operation
                    let disposition = state.disposition(for: operation)
                    let approval = disposition == .ask
                        ? state.approvals.first(where: {
                            (!reusableOnly || !$0.oneShot) && $0.operation == operation && $0.expiresAt > now && ($0.scope == item.scope || $0.scope == "*")
                        })
                        : nil
                    let decision: SecurityPolicyDecision
                    switch disposition {
                    case .allow:
                        decision = .allowedByPolicy
                    case .deny:
                        decision = .denied
                    case .ask:
                        if let approval {
                            decision = .allowedByApproval(approvalID: approval.id)
                        } else if operation == .cloudAITransmission, let explicitCloudApprovalID {
                            decision = .allowedByApproval(approvalID: explicitCloudApprovalID)
                        } else {
                            decision = .approvalRequired
                        }
                    }
                    results.append(PendingSecurityPolicyEvaluation(
                        operation: operation,
                        scope: item.scope,
                        profile: profile,
                        disposition: disposition,
                        decision: decision,
                        approval: approval
                    ))
                }

                let blocked = results.contains { result in
                    switch result.decision {
                    case .approvalRequired, .denied: true
                    case .allowedByPolicy, .allowedByApproval: false
                    }
                }
                // Refusals are audited immediately. A successful preflight reserves nothing.
                if preflight && !blocked { return results }
                var updated = state
                if !blocked {
                    let consumedIDs = Set(results.compactMap { result in
                        result.approval?.oneShot == true ? result.approval?.id : nil
                    })
                    updated.approvals.removeAll { consumedIDs.contains($0.id) }
                }
                if updated.auditLoggingEnabled {
                    for result in results {
                        let outcome: SecurityPolicyAuditOutcome
                        let approvalID: String?
                        switch result.decision {
                        case .allowedByPolicy:
                            outcome = .allowed
                            approvalID = nil
                        case .allowedByApproval(let id):
                            outcome = .allowed
                            approvalID = id
                        case .approvalRequired:
                            outcome = .approvalRequired
                            approvalID = nil
                        case .denied:
                            outcome = .denied
                            approvalID = nil
                        }
                        Self.appendAuditEvent(
                            SecurityPolicyAuditEvent(
                                timestamp: now,
                                kind: .operationEvaluated,
                                operation: result.operation,
                                scope: result.scope,
                                profile: result.profile,
                                disposition: result.disposition,
                                outcome: outcome,
                                approvalID: approvalID,
                                approvalExpiresAt: result.approval?.expiresAt,
                                approvalOneShot: result.approval?.oneShot
                            ),
                            to: &updated
                        )
                    }
                }
                if updated != state {
                    do {
                        try persist(updated)
                        state = updated
                    } catch {
                        if !onlySafeStopRequirements {
                            throw error
                        }
                    }
                }
                return results
            }
        } catch {
            if onlySafeStopRequirements { return }
            throw error
        }

        if let denied = evaluations.first(where: {
            if case .denied = $0.decision { return true }
            return false
        }) {
            throw SecurityPolicyError.operationDenied(operation: denied.operation, scope: denied.scope)
        }
        if let required = evaluations.first(where: {
            if case .approvalRequired = $0.decision { return true }
            return false
        }) {
            throw SecurityPolicyError.approvalRequired(operation: required.operation, scope: required.scope)
        }
    }

    public func changeExternalMCPServer(from previous: ExternalMCPServerConfig?, to next: ExternalMCPServerConfig?) async throws {
        let previous = try previous?.registration()
        let next = try next?.registration()
        guard let id = previous?.id ?? next?.id, next?.isValidRegistration != false,
              next == nil || next?.id == id else {
            throw ExternalMCPError.invalidRegistration
        }
        let right = try await authorizePolicyChange()
        try Task.checkCancellation()
        let saved = try withLockedState {
            try ensureConfigurationWritable()
            guard state.externalMCPServers.first(where: { $0.id == id }) == previous else {
                return false
            }
            var updated = state
            if let index = updated.externalMCPServers.firstIndex(where: { $0.id == id }) {
                if let next {
                    updated.externalMCPServers[index] = next
                } else {
                    updated.externalMCPServers.remove(at: index)
                }
            } else if let next {
                updated.externalMCPServers.append(next)
            }
            let action = next == nil ? "removed" : (next?.enabled == true ? "enabled" : "disabled")
            Self.appendAuditEvent(SecurityPolicyAuditEvent(
                timestamp: Date(), kind: .ruleChanged, operation: .externalMCPCall,
                scope: "MCP registration \(id) \(action)", profile: state.activeProfile
            ), to: &updated)
            try persist(updated, right: right)
            state = updated
            return true
        }
        guard saved else { throw ExternalMCPError.registrationChanged }
    }

    func updateMCPToolPolicy(defaults: MCPPolicyConfig, change: @Sendable (inout MCPPolicyConfig) -> Void) async throws {
        let right = try await authorizePolicyChange()
        try Task.checkCancellation()
        try withLockedState {
            try ensureConfigurationWritable()
            var updated = state
            var tools = state.mcpToolPolicy ?? defaults
            change(&tools)
            guard (256...32_768).contains(tools.defaultBodyMaxBytes) else {
                throw SecurityPolicyError.configurationUnreadable
            }
            updated.mcpToolPolicy = tools
            let scope = "MCP read=\(tools.allowReadOnlyTools) active=\(tools.allowActiveTools) bytes=\(tools.defaultBodyMaxBytes)"
            Self.appendAuditEvent(SecurityPolicyAuditEvent(
                timestamp: Date(), kind: .ruleChanged, operation: .mcpServerAccess, scope: scope, profile: state.activeProfile
            ), to: &updated)
            try persist(updated, right: right)
            state = updated
        }
    }

    func authorizeMCPApproval() async throws {
        try withLockedState { try ensureApprovalChangesAllowed() }
        try await authorizePolicyChange()
        try Task.checkCancellation()
        try withLockedState { try ensureApprovalChangesAllowed() }
    }

    private func ensureApprovalChangesAllowed() throws {
        try ensureConfigurationWritable()
        // The administrator's explicit grant satisfies Ask without a recursive approval.
        guard state.disposition(for: .approveOperation) != .deny else {
            throw SecurityPolicyError.operationDenied(operation: .approveOperation, scope: "approveOperation")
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
        try withLockedState { try ensureApprovalChangesAllowed() }
        let right = try await authorizePolicyChange()
        let trimmedScope = scope.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedScope.isEmpty, trimmedScope.count <= 512 else {
            throw SecurityPolicyError.invalidApprovalScope
        }
        let normalizedScope = SecurityPolicyScopeNormalizer.normalize(trimmedScope)
        guard !normalizedScope.isEmpty else {
            throw SecurityPolicyError.invalidApprovalScope
        }
        guard expiresAt > now else {
            throw SecurityPolicyError.invalidApprovalExpiry
        }
        return try withLockedState {
            try ensureApprovalChangesAllowed()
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
            Self.appendAuditEvent(
                SecurityPolicyAuditEvent(
                    timestamp: now,
                    kind: .approvalGranted,
                    operation: operation,
                    scope: normalizedScope,
                    profile: updated.activeProfile,
                    disposition: .ask,
                    approvalID: approval.id,
                    approvalExpiresAt: approval.expiresAt,
                    approvalOneShot: approval.oneShot
                ),
                to: &updated
            )
            try persist(updated, right: right)
            state = updated
            return approval
        }
    }

    @discardableResult
    public func updateApproval(
        id: String,
        for operation: SecurityOperation,
        scope: String,
        expiresAt: Date,
        oneShot: Bool,
        now: Date = Date()
    ) async throws -> SecurityPolicyApproval {
        try withLockedState { try ensureApprovalChangesAllowed() }
        let right = try await authorizePolicyChange()
        let trimmedScope = scope.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedScope.isEmpty, trimmedScope.count <= 512 else {
            throw SecurityPolicyError.invalidApprovalScope
        }
        let normalizedScope = SecurityPolicyScopeNormalizer.normalize(trimmedScope)
        guard !normalizedScope.isEmpty else {
            throw SecurityPolicyError.invalidApprovalScope
        }
        guard expiresAt > now else {
            throw SecurityPolicyError.invalidApprovalExpiry
        }
        return try withLockedState {
            try ensureApprovalChangesAllowed()
            guard let previous = state.approvals.first(where: { $0.id == id }) else {
                throw SecurityPolicyError.approvalNotFound
            }
            guard state.disposition(for: operation) == .ask else {
                throw SecurityPolicyError.approvalOnlyForAskPolicy
            }
            let approval = SecurityPolicyApproval(
                id: previous.id,
                operation: operation,
                scope: normalizedScope,
                createdAt: previous.createdAt,
                expiresAt: expiresAt,
                oneShot: oneShot
            )
            var updated = state
            let replacedApprovals = updated.approvals.filter {
                $0.id == id || ($0.operation == operation && $0.scope == normalizedScope)
            }
            updated.approvals.removeAll {
                $0.id == id || ($0.operation == operation && $0.scope == normalizedScope)
            }
            updated.approvals.append(approval)
            for replaced in replacedApprovals {
                Self.appendAuditEvent(
                    SecurityPolicyAuditEvent(
                        timestamp: now,
                        kind: .approvalRevoked,
                        operation: replaced.operation,
                        scope: replaced.scope,
                        profile: updated.activeProfile,
                        disposition: .ask,
                        approvalID: replaced.id,
                        approvalExpiresAt: replaced.expiresAt,
                        approvalOneShot: replaced.oneShot
                    ),
                    to: &updated
                )
            }
            Self.appendAuditEvent(
                SecurityPolicyAuditEvent(
                    timestamp: now,
                    kind: .approvalGranted,
                    operation: approval.operation,
                    scope: approval.scope,
                    profile: updated.activeProfile,
                    disposition: .ask,
                    approvalID: approval.id,
                    approvalExpiresAt: approval.expiresAt,
                    approvalOneShot: approval.oneShot
                ),
                to: &updated
            )
            try persist(updated, right: right)
            state = updated
            return approval
        }
    }

    public func revokeApproval(id: String) async throws {
        let right = try await authorizePolicyChange()
        try withLockedState {
            try ensureConfigurationWritable()
            var updated = state
            let revoked = updated.approvals.first { $0.id == id }
            updated.approvals.removeAll { $0.id == id }
            if let revoked {
                Self.appendAuditEvent(
                    SecurityPolicyAuditEvent(
                        timestamp: Date(),
                        kind: .approvalRevoked,
                        operation: revoked.operation,
                        scope: revoked.scope,
                        profile: updated.activeProfile,
                        disposition: .ask,
                        approvalID: revoked.id,
                        approvalExpiresAt: revoked.expiresAt,
                        approvalOneShot: revoked.oneShot
                    ),
                    to: &updated
                )
            }
            try persist(updated, right: right)
            state = updated
        }
    }

    private func ensureAuditChangeAllowed(scope: String) throws {
        try ensureConfigurationWritable()
        guard state.disposition(for: .manageAuditLog) != .deny else {
            throw SecurityPolicyError.operationDenied(operation: .manageAuditLog, scope: scope)
        }
    }

    func preflightHelperUpdate() throws {
        try preflightChange(.installPrivilegedHelper, scope: HelperRegistration.updateScope)
    }

    private func preflightChange(_ operation: SecurityOperation, scope: String) throws {
        switch try evaluate(operation, scope: scope, now: Date(), operationApproved: false,
                            deferAllowedDecision: true) {
        case .denied: throw SecurityPolicyError.operationDenied(operation: operation, scope: scope)
        case .approvalRequired: throw SecurityPolicyError.approvalRequired(operation: operation, scope: scope)
        case .allowedByPolicy, .allowedByApproval: break
        }
    }

    private func authorizeAuditChange(scope: String) async throws -> PolicyAdminRight? {
        try preflightChange(.manageAuditLog, scope: scope)
        let right = try await authorizePolicyChange()
        try Task.checkCancellation()
        try require(.manageAuditLog, scope: scope)
        return right
    }

    public func setAuditLoggingEnabled(_ enabled: Bool) async throws {
        let right = try await authorizeAuditChange(scope: "security policy audit")
        try withLockedState {
            try ensureAuditChangeAllowed(scope: "security policy audit")
            var updated = state
            updated.auditLoggingEnabled = enabled
            Self.appendAuditEvent(
                SecurityPolicyAuditEvent(
                    timestamp: Date(),
                    kind: .auditLoggingChanged,
                    profile: updated.activeProfile,
                    auditLoggingEnabled: enabled
                ),
                to: &updated
            )
            try persist(updated, right: right)
            state = updated
        }
    }

    func authorizeFlowRetentionConfiguration() async throws {
        try await authorizePolicyChange()
        try Task.checkCancellation()
        try require(.deleteTrafficData, scope: "HTTP flow retention configuration")
    }

    func setEncryptedFlowDatabasePath(_ path: String?, validate: @Sendable () throws -> Void) async throws {
        if let path, !SecurityPolicySnapshot.isValidFlowDatabasePath(path) { throw POSIXError(.EINVAL) }
        let right = try await authorizePolicyChange()
        try Task.checkCancellation()
        let scope = "encrypted flow database selection"
        try preflightChange(.configureFlowStorage, scope: scope)
        try validate()
        try Task.checkCancellation()
        // A Keychain prompt may outlive a grant or a change of profile.
        try require(.configureFlowStorage, scope: scope)
        try withLockedState {
            try ensureConfigurationWritable()
            guard state.disposition(for: .configureFlowStorage) != .deny else {
                throw SecurityPolicyError.operationDenied(operation: .configureFlowStorage, scope: scope)
            }
            var updated = state
            updated.encryptedFlowDatabasePath = path
            try persist(updated, right: right)
            state = updated
        }
    }

    func allowsAutomaticFlowRetention(now: Date) throws -> Bool {
        try withLockedState {
            try ensureConfigurationWritable()
            guard state.disposition(for: .deleteTrafficData) == .allow else { return false }
            if state.auditLoggingEnabled {
                var updated = state
                Self.appendAuditEvent(
                    SecurityPolicyAuditEvent(timestamp: now, kind: .operationEvaluated, operation: .deleteTrafficData,
                                             scope: "automatic HTTP flow retention", profile: updated.activeProfile,
                                             disposition: .allow, outcome: .allowed),
                    to: &updated
                )
                try persist(updated)
                state = updated
            }
            return true
        }
    }

    public func setMCPAuditRetentionDays(_ days: Int?) async throws {
        if let days, !(1...3650).contains(days) { throw POSIXError(.EINVAL) }
        let right = try await authorizeAuditChange(scope: "MCP audit retention configuration")
        try withLockedState {
            try ensureAuditChangeAllowed(scope: "MCP audit retention configuration")
            guard state.mcpAuditRetentionDays != days else { return }
            var updated = state
            updated.mcpAuditRetentionDays = days
            updated.mcpAuditRetentionLastRun = nil
            try persist(updated, right: right)
            state = updated
        }
    }

    /// Record the observed stop result after cleanup. This is not a grant or a policy decision.
    public enum StopPhase: String, Sendable {
        case requested, stopping, succeeded, partial, failed, unconfirmed, timeout
    }

    public func recordStop(id: UUID, phase: StopPhase, at date: Date,
                           targets: [String: StopPhase] = [:]) throws {
        let allowed = ["capture", "proxy", "ai", "scan", "batch", "faults", "uplink"]
        let results = allowed.compactMap { name in
            targets[name].map { "\(name)=\($0.rawValue)" }
        }
        let fields = ["emergency-stop", id.uuidString, phase.rawValue,
                      String(date.timeIntervalSince1970)] + results
        try recordRecoveryEvent(scope: fields.joined(separator: "."))
    }

    public func recordEmergencyStop(unconfirmed: Bool) throws {
        try recordRecoveryEvent(scope: unconfirmed ? "emergency-stop.unconfirmed" : "emergency-stop.requested")
    }

    func recordUSBRecovery(id: UUID, outcome: USBRecoveryOutcome) throws {
        try recordRecoveryEvent(scope: "usb-ipv4.\(outcome.rawValue).\(id.uuidString)")
    }

    private func recordRecoveryEvent(scope: String) throws {
        try withLockedState {
            try ensureConfigurationWritable()
            guard state.auditLoggingEnabled else { return }
            var updated = state
            Self.appendAuditEvent(SecurityPolicyAuditEvent(
                timestamp: Date(), kind: .operationEvaluated, operation: .automaticStopAndRecovery,
                scope: scope,
                profile: state.activeProfile
            ), to: &updated)
            try persist(updated)
            state = updated
        }
    }

    /// Record and maintain the audit file under the same lock used for policy edits across processes.
    func recordSupplementalAudit(
        now: Date,
        pruneBefore: (@Sendable (Date) throws -> Void)?,
        _ write: @Sendable () throws -> Void
    ) throws -> (recorded: Bool, retentionFailed: Bool?) {
        let result: Result<(Bool, Bool?), any Error> = try withLockedState {
            try ensureConfigurationWritable()
            guard state.auditLoggingEnabled else { return .success((false, nil)) }
            return Result {
                try write()
                return (true, runMCPAuditRetentionIfDue(now: now, pruneBefore: pruneBefore))
            }
        }
        return try result.get()
    }

    private func runMCPAuditRetentionIfDue(
        now: Date, pruneBefore: (@Sendable (Date) throws -> Void)?
    ) -> Bool? {
        guard let pruneBefore, let days = state.mcpAuditRetentionDays,
              state.disposition(for: .manageAuditLog) == .allow else { return nil }
        if let lastRun = state.mcpAuditRetentionLastRun, now.timeIntervalSince(lastRun) < 86_400 { return nil }
        var updated = state
        updated.mcpAuditRetentionLastRun = now
        do {
            try persist(updated)
            state = updated
            try pruneBefore(now.addingTimeInterval(-Double(days) * 86_400))
            return false
        } catch {
            return true
        }
    }

    public func clearAuditLog() async throws {
        let right = try await authorizeAuditChange(scope: "security policy audit")
        try withLockedState {
            try ensureAuditChangeAllowed(scope: "security policy audit")
            var updated = state
            updated.auditEvents.removeAll()
            Self.appendAuditEvent(
                SecurityPolicyAuditEvent(
                    timestamp: Date(),
                    kind: .auditLogCleared,
                    profile: updated.activeProfile
                ),
                to: &updated
            )
            try persist(updated, right: right)
            state = updated
        }
    }

    func manageMCPAuditLog<T: Sendable>(scope: String, _ update: @Sendable () throws -> T) async throws -> T {
        _ = try await authorizeAuditChange(scope: scope)
        let result: Result<T, any Error> = try withLockedState {
            try ensureAuditChangeAllowed(scope: scope)
            return Result { try update() }
        }
        return try result.get()
    }

    @discardableResult
    private func authorizePolicyChange() async throws -> PolicyAdminRight? {
        if channel != nil {
            return try await Task.detached(priority: .userInitiated) { try PolicyAdminRight.acquire() }.value
        }
        guard await administratorAuthorizer.authorizePolicyChange() else {
            throw SecurityPolicyError.administratorAuthorizationRequired
        }
        return nil
    }

    private func ensureConfigurationWritable() throws {
        guard !configurationUnreadable else {
            throw SecurityPolicyError.configurationUnreadable
        }
    }

    private func withLockedState<T>(_ body: () throws -> T) throws -> T {
        if let channel {
            do {
                let bytes = try channel.send(PolicyEnvelope(command: .read))
                state = try ProtectedPolicyStore.decode(bytes)
                revision = Data(SHA256.hash(data: bytes))
                configurationUnreadable = false
            } catch {
                revision = nil
                configurationUnreadable = true
                throw SecurityPolicyError.configurationUnreadable
            }
            return try body()
        }
        guard let fileURL else { return try body() }
        do {
            let directory = fileURL.deletingLastPathComponent()
            try FileManager.default.createDirectory(
                at: directory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            let directoryDescriptor = open(directory.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
            guard directoryDescriptor >= 0 else { throw SecurityPolicyError.configurationUnreadable }
            defer { _ = close(directoryDescriptor) }
            var directoryAttributes = stat()
            guard fstat(directoryDescriptor, &directoryAttributes) == 0,
                  directoryAttributes.st_uid == geteuid(), fchmod(directoryDescriptor, mode_t(0o700)) == 0 else {
                throw SecurityPolicyError.configurationUnreadable
            }
            let lockName = fileURL.appendingPathExtension("lock").lastPathComponent
            let descriptor = openat(directoryDescriptor, lockName,
                                    O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, mode_t(0o600))
            guard descriptor >= 0 else { throw SecurityPolicyError.configurationUnreadable }
            defer { _ = close(descriptor) }
            _ = try Self.regularOwnedFileAttributes(descriptor)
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
        do {
            if let loaded = try Self.loadPolicy(from: fileURL) {
                state = loaded
                configurationUnreadable = false
                policyFileWasPresent = true
            } else if policyFileWasPresent {
                state = SecurityPolicySnapshot(configurationIssue: "Policy file disappeared after initialization.")
                configurationUnreadable = true
            } else {
                state = SecurityPolicySnapshot()
                configurationUnreadable = false
            }
        } catch {
            state = SecurityPolicySnapshot(configurationIssue: "Policy file is oversized, unsupported, or invalid.")
            configurationUnreadable = true
            policyFileWasPresent = true
        }
    }

    private func persist(_ snapshot: SecurityPolicySnapshot, right: PolicyAdminRight? = nil) throws {
        if let channel {
            guard let revision else { throw SecurityPolicyError.configurationUnreadable }
            let data = try JSONEncoder().encode(snapshot)
            let request = PolicyEnvelope(command: .commit, revision: revision, payload: data, credential: try right?.export())
            try withExtendedLifetime(right) { _ = try channel.send(request) }
            self.revision = Data(SHA256.hash(data: data))
            return
        }
        guard let fileURL else { return }
        do {
            let directory = fileURL.deletingLastPathComponent()
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            let data = try encoder.encode(snapshot)
            guard data.count <= Self.maximumPolicyFileBytes else {
                throw SecurityPolicyError.persistenceFailed("Policy file exceeds the 1 MiB safety limit.")
            }
            var template = Array(directory.appendingPathComponent(".policy.XXXXXX").path.utf8CString)
            let descriptor = mkstemp(&template)
            guard descriptor >= 0 else { throw CocoaError(.fileWriteUnknown) }
            let temporaryPath = String(decoding: template.dropLast().map { UInt8(bitPattern: $0) }, as: UTF8.self)
            let stagedFile = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
            var published = false
            defer { if !published { _ = unlink(temporaryPath) } }
            guard fchmod(descriptor, 0o600) == 0 else { throw CocoaError(.fileWriteNoPermission) }
            try stagedFile.write(contentsOf: data)
            try stagedFile.synchronize()
            try stagedFile.close()
            guard rename(temporaryPath, fileURL.path) == 0 else { throw CocoaError(.fileWriteUnknown) }
            published = true
            policyFileWasPresent = true
        } catch {
            throw SecurityPolicyError.persistenceFailed(error.localizedDescription)
        }
    }

    private static func regularOwnedFileAttributes(_ descriptor: Int32) throws -> stat {
        var attributes = stat()
        guard fstat(descriptor, &attributes) == 0, attributes.st_mode & S_IFMT == S_IFREG,
              attributes.st_uid == geteuid(), attributes.st_nlink == 1 else {
            throw SecurityPolicyError.configurationUnreadable
        }
        return attributes
    }

    private static func loadPolicy(from fileURL: URL) throws -> SecurityPolicySnapshot? {
        guard let data = try legacyBytes(from: fileURL) else { return nil }
        return try ProtectedPolicyStore.decode(data)
    }

    static func legacyBytes(from fileURL: URL) throws -> Data? {
        let directory = open(fileURL.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        guard directory >= 0 else {
            if errno == ENOENT { return nil }
            throw SecurityPolicyError.configurationUnreadable
        }
        defer { _ = close(directory) }
        let descriptor = openat(directory, fileURL.lastPathComponent, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard descriptor >= 0 else {
            if errno == ENOENT { return nil }
            throw SecurityPolicyError.configurationUnreadable
        }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        let attributes = try regularOwnedFileAttributes(descriptor)
        guard attributes.st_size <= maximumPolicyFileBytes else {
            throw SecurityPolicyError.configurationUnreadable
        }
        var data = Data()
        while data.count <= maximumPolicyFileBytes,
              let chunk = try file.read(upToCount: min(65_536, maximumPolicyFileBytes + 1 - data.count)),
              !chunk.isEmpty {
            data.append(chunk)
        }
        guard data.count <= maximumPolicyFileBytes else { throw SecurityPolicyError.configurationUnreadable }
        return data
    }

    private static func appendAuditEvent(
        _ event: SecurityPolicyAuditEvent,
        to snapshot: inout SecurityPolicySnapshot
    ) {
        snapshot.auditEvents.append(event)
        if snapshot.auditEvents.count > 512 {
            snapshot.auditEvents.removeFirst(snapshot.auditEvents.count - 512)
        }
    }

}

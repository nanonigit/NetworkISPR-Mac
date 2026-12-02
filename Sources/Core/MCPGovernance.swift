import Foundation

public enum MCPToolCategory: String, Codable, Sendable, Equatable {
    case readOnlyMetadata = "read_only_metadata"
    case readOnlyBody = "read_only_body"
    case activeAction = "active_action"
}

public enum MCPAuditDecision: String, Codable, Sendable, Equatable {
    case allowed
    case denied
    case approvalRequired = "approval_required"
}

public enum MCPAuditDirection: String, Codable, Sendable, Equatable {
    case inboundServer = "inbound_server"
    case outboundClient = "outbound_client"
}

public struct MCPAuditEntry: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let timestamp: Date
    public let sessionID: String
    public let direction: MCPAuditDirection
    public let toolName: String
    public let category: MCPToolCategory
    public let referencedFlowIDs: [String]
    public let unmaskedFlowIDs: [String]
    public let decision: MCPAuditDecision
    public let detail: String

    public init(
        id: String = UUID().uuidString,
        timestamp: Date = Date(),
        sessionID: String,
        direction: MCPAuditDirection,
        toolName: String,
        category: MCPToolCategory,
        referencedFlowIDs: [String] = [],
        unmaskedFlowIDs: [String] = [],
        decision: MCPAuditDecision,
        detail: String
    ) {
        self.id = id
        self.timestamp = timestamp
        self.sessionID = sessionID
        self.direction = direction
        self.toolName = toolName
        self.category = category
        self.referencedFlowIDs = referencedFlowIDs
        self.unmaskedFlowIDs = unmaskedFlowIDs
        self.decision = decision
        self.detail = detail
    }
}

public struct ScopedUnmaskApproval: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let sessionID: String
    public let flowID: String
    public let oneShot: Bool
    public let expiresAt: Date

    public init(
        id: String = UUID().uuidString,
        sessionID: String,
        flowID: String,
        oneShot: Bool = true,
        expiresAt: Date
    ) {
        self.id = id
        self.sessionID = sessionID
        self.flowID = flowID
        self.oneShot = oneShot
        self.expiresAt = expiresAt
    }
}

public struct ActiveActionApproval: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let sessionID: String
    public let toolName: String
    public let targetSummary: String
    public let expiresAt: Date

    public init(
        id: String = UUID().uuidString,
        sessionID: String,
        toolName: String,
        targetSummary: String,
        expiresAt: Date
    ) {
        self.id = id
        self.sessionID = sessionID
        self.toolName = toolName
        self.targetSummary = targetSummary
        self.expiresAt = expiresAt
    }
}

public struct MCPPolicyConfig: Codable, Sendable, Equatable {
    public var allowReadOnlyTools: Bool
    public var allowActiveTools: Bool
    public var defaultBodyMaxBytes: Int

    public init(
        allowReadOnlyTools: Bool = true,
        allowActiveTools: Bool = false,
        defaultBodyMaxBytes: Int = 8_192
    ) {
        self.allowReadOnlyTools = allowReadOnlyTools
        self.allowActiveTools = allowActiveTools
        self.defaultBodyMaxBytes = max(256, min(defaultBodyMaxBytes, 32_768))
    }
}

public actor MCPGovernanceStore {
    public var policy: MCPPolicyConfig
    private var unmaskApprovals: [ScopedUnmaskApproval] = []
    private var activeApprovals: [ActiveActionApproval] = []
    private var auditEntries: [MCPAuditEntry] = []
    private let auditLogURL: URL?
    private let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        return e
    }()

    public init(policy: MCPPolicyConfig = MCPPolicyConfig(), auditLogURL: URL? = nil) {
        self.policy = policy
        self.auditLogURL = auditLogURL
        if let auditLogURL, let raw = try? String(contentsOf: auditLogURL, encoding: .utf8) {
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            self.auditEntries = raw.components(separatedBy: .newlines).compactMap { line in
                guard !line.isEmpty, let data = line.data(using: .utf8) else { return nil }
                return try? decoder.decode(MCPAuditEntry.self, from: data)
            }.reversed()
        }
    }

    public func updatePolicy(_ newPolicy: MCPPolicyConfig) {
        self.policy = newPolicy
    }

    public func currentPolicy() -> MCPPolicyConfig {
        policy
    }

    /// Grants unmask approval strictly scoped to a single (sessionID, flowID) with a bounded TTL.
    @discardableResult
    public func grantUnmaskApproval(
        sessionID: String,
        flowID: String,
        ttlSeconds: TimeInterval = 120,
        oneShot: Bool = true,
        now: Date = Date()
    ) -> ScopedUnmaskApproval {
        let clampedTTL = max(5, min(ttlSeconds, 600))
        let approval = ScopedUnmaskApproval(
            sessionID: sessionID,
            flowID: flowID,
            oneShot: oneShot,
            expiresAt: now.addingTimeInterval(clampedTTL)
        )
        unmaskApprovals.removeAll { $0.sessionID == sessionID && $0.flowID == flowID }
        unmaskApprovals.append(approval)
        return approval
    }

    public func consumeUnmaskApproval(sessionID: String, flowID: String, now: Date = Date()) -> Bool {
        unmaskApprovals.removeAll { $0.expiresAt <= now }
        guard let idx = unmaskApprovals.firstIndex(where: { $0.sessionID == sessionID && $0.flowID == flowID }) else {
            return false
        }
        let match = unmaskApprovals[idx]
        if match.oneShot {
            unmaskApprovals.remove(at: idx)
        }
        return true
    }

    @discardableResult
    public func grantActiveApproval(
        sessionID: String,
        toolName: String,
        targetSummary: String,
        ttlSeconds: TimeInterval = 120,
        now: Date = Date()
    ) -> ActiveActionApproval {
        let clampedTTL = max(5, min(ttlSeconds, 600))
        let approval = ActiveActionApproval(
            sessionID: sessionID,
            toolName: toolName,
            targetSummary: targetSummary,
            expiresAt: now.addingTimeInterval(clampedTTL)
        )
        activeApprovals.append(approval)
        return approval
    }

    public func consumeActiveApproval(sessionID: String, toolName: String, now: Date = Date()) -> Bool {
        consumeActiveApprovalRecord(sessionID: sessionID, toolName: toolName, now: now) != nil
    }

    public func consumeActiveApprovalRecord(
        sessionID: String,
        toolName: String,
        now: Date = Date()
    ) -> ActiveActionApproval? {
        activeApprovals.removeAll { $0.expiresAt <= now }
        guard let idx = activeApprovals.firstIndex(where: { $0.sessionID == sessionID && $0.toolName == toolName }) else {
            return nil
        }
        return activeApprovals.remove(at: idx)
    }

    public func activeUnmaskApprovals(now: Date = Date()) -> [ScopedUnmaskApproval] {
        unmaskApprovals.removeAll { $0.expiresAt <= now }
        return unmaskApprovals
    }

    public func revokeAllApprovals() {
        unmaskApprovals.removeAll()
        activeApprovals.removeAll()
    }

    public func recordAudit(_ entry: MCPAuditEntry) {
        auditEntries.insert(entry, at: 0)
        if auditEntries.count > 2_000 {
            auditEntries.removeLast(auditEntries.count - 2_000)
        }
        guard let auditLogURL, let data = try? encoder.encode(entry),
              var line = String(data: data, encoding: .utf8) else { return }
        line.append("\n")
        do {
            try FileManager.default.createDirectory(
                at: auditLogURL.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            if FileManager.default.fileExists(atPath: auditLogURL.path) {
                let handle = try FileHandle(forWritingTo: auditLogURL)
                defer { try? handle.close() }
                try handle.seekToEnd()
                try handle.write(contentsOf: Data(line.utf8))
            } else {
                try Data(line.utf8).write(to: auditLogURL, options: .atomic)
            }
        } catch {
            // Audit log write failure is non-fatal to in-memory record
        }
    }

    public func recentAuditEntries(limit: Int = 200) -> [MCPAuditEntry] {
        Array(auditEntries.prefix(max(1, limit)))
    }
}

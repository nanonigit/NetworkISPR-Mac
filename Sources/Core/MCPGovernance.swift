import Foundation
import Darwin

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
    private static let maxAuditEntries = 2_000
    private static let maxAuditReadBytes = 4 * 1024 * 1024
    private var auditEntries: [MCPAuditEntry] = []
    private let auditLogURL: URL?
    private let securityPolicy: SecurityPolicyEngine
    private let reportAuditFailure: @Sendable () -> Void
    public private(set) var auditWriteFailed = false
    private let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        return e
    }()

    public init(
        policy: MCPPolicyConfig = MCPPolicyConfig(),
        auditLogURL: URL? = nil,
        securityPolicy: SecurityPolicyEngine,
        reportAuditFailure: @escaping @Sendable () -> Void = {}
    ) {
        self.policy = policy
        self.auditLogURL = auditLogURL
        self.securityPolicy = securityPolicy
        self.reportAuditFailure = reportAuditFailure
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
        targetSummary: String? = nil,
        now: Date = Date()
    ) -> ActiveActionApproval? {
        activeApprovals.removeAll { $0.expiresAt <= now }
        guard let idx = activeApprovals.firstIndex(where: {
            $0.sessionID == sessionID && $0.toolName == toolName &&
                (targetSummary == nil || $0.targetSummary == targetSummary)
        }) else {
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

    public func recordAudit(_ entry: MCPAuditEntry) async {
        let didRecord: Bool
        do {
            let url = auditLogURL
            let payload = try encoder.encode(entry) + Data([0x0A])
            didRecord = try await securityPolicy.recordSupplementalAudit {
                if let url { try Self.appendAudit(payload, to: url) }
            }
        } catch {
            auditWriteFailed = true
            reportAuditFailure()
            return
        }
        guard didRecord else { return }
        auditWriteFailed = false
        guard auditLogURL == nil else { return }
        auditEntries.insert(entry, at: 0)
        if auditEntries.count > Self.maxAuditEntries {
            auditEntries.removeLast(auditEntries.count - Self.maxAuditEntries)
        }
    }

    private static func appendAudit(_ data: Data, to url: URL) throws {
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let descriptor = open(url.path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0o600)
        guard descriptor >= 0 else { throw CocoaError(.fileWriteUnknown) }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        _ = try auditFileAttributes(descriptor)
        guard fchmod(descriptor, 0o600) == 0,
              flock(descriptor, LOCK_EX | LOCK_NB) == 0 else {
            throw CocoaError(.fileWriteNoPermission)
        }
        try file.write(contentsOf: data)
        try file.close()
    }

    public func clearPersistedAuditHistory() async throws {
        guard let auditLogURL else { throw CocoaError(.fileNoSuchFile) }
        try await securityPolicy.clearMCPAuditLog {
            try Self.truncateAuditFile(at: auditLogURL)
        }
    }

    private static func truncateAuditFile(at url: URL) throws {
        let descriptor = open(url.path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard descriptor >= 0 else {
            if errno == ENOENT { return }
            throw CocoaError(.fileWriteUnknown)
        }
        defer { close(descriptor) }
        _ = try auditFileAttributes(descriptor)
        guard flock(descriptor, LOCK_EX | LOCK_NB) == 0 else { throw CocoaError(.fileWriteNoPermission) }
        guard ftruncate(descriptor, 0) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    }

    private static func auditFileAttributes(_ descriptor: Int32) throws -> stat {
        var attributes = stat()
        guard fstat(descriptor, &attributes) == 0,
              attributes.st_mode & S_IFMT == S_IFREG,
              attributes.st_uid == geteuid(), attributes.st_nlink == 1 else {
            throw CocoaError(.fileReadNoPermission)
        }
        return attributes
    }

    private static func readAuditTail(from url: URL, limit: Int) throws -> [MCPAuditEntry] {
        let descriptor = open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard descriptor >= 0 else {
            if errno == ENOENT { return [] }
            throw CocoaError(.fileReadUnknown)
        }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        defer { try? file.close() }
        let attributes = try auditFileAttributes(descriptor)
        // Snapshot the size of the append-only log so reading cannot contend with audit writers.
        // Include the preceding byte to distinguish a full record from a truncated first line.
        let byteCount = min(attributes.st_size, Int64(maxAuditReadBytes + 1))
        guard byteCount > 0 else { return [] }
        try file.seek(toOffset: UInt64(attributes.st_size - byteCount))
        let tail = try file.read(upToCount: Int(byteCount)) ?? Data()
        let lines = tail.split(separator: 0x0A, omittingEmptySubsequences: false)
        let completeLines = attributes.st_size > Int64(maxAuditReadBytes) ? lines.dropFirst() : lines[...]
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let entries = completeLines.reversed().lazy.compactMap { line in
            try? decoder.decode(MCPAuditEntry.self, from: Data(line))
        }
        return Array(entries.prefix(limit))
    }

    public func recentAuditEntries(limit: Int = 200) -> [MCPAuditEntry] {
        let count = min(Self.maxAuditEntries, max(1, limit))
        guard let auditLogURL else { return Array(auditEntries.prefix(count)) }
        return (try? Self.readAuditTail(from: auditLogURL, limit: count)) ?? []
    }
}

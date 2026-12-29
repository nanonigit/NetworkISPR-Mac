import CryptoKit
import Foundation

public struct ExternalMCPServerConfig: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public var name: String
    public var command: String
    public var arguments: [String]
    public var enabled: Bool
    public var allowedTools: [String]
    public var requireHumanApproval: Bool
    public var hasLaunchSettings: Bool?

    private(set) var argumentDigest: String?

    func registration() throws -> Self {
        guard !arguments.isEmpty else { return self }
        var copy = self
        let data = try JSONEncoder().encode(arguments)
        copy.argumentDigest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        copy.arguments = []
        return copy
    }

    // A saved digest alone cannot stand in for the actual launch arguments.
    func matchesRegistration(in snapshot: SecurityPolicySnapshot) throws -> Bool {
        guard snapshot.configurationIssue == nil, argumentDigest == nil || !arguments.isEmpty else { return false }
        return snapshot.externalMCPServers.contains(try registration())
    }

    func isRegistered(in snapshot: SecurityPolicySnapshot) -> Bool {
        guard snapshot.configurationIssue == nil, let saved = try? registration() else { return false }
        return snapshot.externalMCPServers.contains(saved)
    }

    var isValidRegistration: Bool {
        UUID(uuidString: id) != nil && arguments.isEmpty &&
        !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        command.hasPrefix("/") && !command.contains("\0") &&
        allowedTools.allSatisfy { !$0.isEmpty && $0 == $0.trimmingCharacters(in: .whitespacesAndNewlines) }
    }

    public init(
        id: String = UUID().uuidString,
        name: String,
        command: String,
        arguments: [String] = [],
        enabled: Bool = false,
        allowedTools: [String] = [],
        requireHumanApproval: Bool = true
    ) {
        self.id = id
        self.name = name
        self.command = command
        self.arguments = arguments
        self.enabled = enabled
        self.allowedTools = allowedTools
        self.requireHumanApproval = requireHumanApproval
    }
}

public enum ExternalMCPError: Error, LocalizedError, Sendable, Equatable {
    case invalidRegistration
    case registrationChanged
    case serverDisabled(String)
    case toolNotAllowed(server: String, tool: String)
    case approvalRequired(server: String, tool: String)
    case executionFailed(String)

    public var errorDescription: String? { localizedErrorDescription(using: .current) }

    func localizedErrorDescription(using localization: Localization) -> String? {
        switch self {
        case .invalidRegistration:
            return localization.text("Enter a server name and an absolute executable path without launch arguments.")
        case .registrationChanged:
            return localization.text("The MCP registration changed or was removed. Review the current settings.")
        case .serverDisabled(let name): return localization.format("External MCP server '%@' is disabled.", name)
        case .toolNotAllowed(let server, let tool): return localization.format("Tool '%@' is not in allowlist for server '%@'.", tool, server)
        case .approvalRequired(let server, let tool): return localization.format("Human approval is required before calling '%@.%@'.", server, tool)
        case .executionFailed(let detail): return localization.format("External MCP execution failed: %@", detail)
        }
    }
}

public protocol ExternalMCPTransport: Sendable {
    func callTool(server: ExternalMCPServerConfig, toolName: String, argumentsJSON: String) async throws -> String
}

public actor ExternalMCPClient {
    private let governance: MCPGovernanceStore
    private let transport: ExternalMCPTransport
    private let securityPolicy: SecurityPolicyEngine

    public init(
        governance: MCPGovernanceStore,
        transport: ExternalMCPTransport,
        securityPolicy: SecurityPolicyEngine
    ) {
        self.governance = governance
        self.transport = transport
        self.securityPolicy = securityPolicy
    }

    public init(governance: MCPGovernanceStore, securityPolicy: SecurityPolicyEngine, timeout: Duration = .seconds(20)) {
        self.governance = governance
        self.securityPolicy = securityPolicy
        self.transport = ExternalMCPStdio(timeout: timeout, securityPolicy: securityPolicy)
    }

    public func disconnect() async {
        await (transport as? ExternalMCPStdio)?.disconnect()
    }

    public func isConnected(to server: ExternalMCPServerConfig) async -> Bool {
        guard let stdio = transport as? ExternalMCPStdio else { return false }
        let snapshot = await securityPolicy.snapshot()
        guard server.isRegistered(in: snapshot),
              snapshot.disposition(for: .externalMCPCall) != .deny else {
            await stdio.disconnect()
            return false
        }
        return await stdio.isConnected(to: server)
    }

    public nonisolated static func connectionScope(_ server: ExternalMCPServerConfig) -> String {
        "MCP connection " + digest(Data((server.id + "\n" + server.command + "\n" + (server.argumentDigest ?? "")).utf8))
    }

    public func connect(server: ExternalMCPServerConfig, sessionID: String) async throws -> [ExternalMCPTool] {
        guard let stdio = transport as? ExternalMCPStdio else { throw ExternalMCPError.executionFailed("No stdio transport") }
        guard server.enabled, server.isRegistered(in: await securityPolicy.snapshot()) else {
            throw ExternalMCPError.registrationChanged
        }
        do {
            try await securityPolicy.require(.externalMCPCall, scope: Self.connectionScope(server))
            let settings = try MCPLaunchSettings.load(for: server)
            try Task.checkCancellation()
            var runtime = server
            runtime.arguments = settings.arguments
            let current = await securityPolicy.snapshot()
            guard current.disposition(for: .externalMCPCall) != .deny, try runtime.matchesRegistration(in: current) else {
                throw ExternalMCPError.registrationChanged
            }
            let tools = try await stdio.connect(server, settings: settings)
            guard await isConnected(to: server) else { throw ExternalMCPError.registrationChanged }
            await governance.recordAudit(MCPAuditEntry(timestamp: Date(), sessionID: sessionID, direction: .outboundClient,
                toolName: "tools/list", category: .readOnlyMetadata, decision: .allowed, detail: "Connected to " + server.id))
            return tools
        } catch {
            await governance.recordAudit(MCPAuditEntry(timestamp: Date(), sessionID: sessionID, direction: .outboundClient,
                toolName: "tools/list", category: .readOnlyMetadata, decision: .denied, detail: "Connection unsuccessful: " + server.id))
            throw error
        }
    }

    public func approveOnce(server: ExternalMCPServerConfig, tool: String?, arguments: String, sessionID: String) async throws {
        if let tool, server.requireHumanApproval {
            let grant = try await governance.grantActiveApproval(sessionID: sessionID,
                toolName: Self.approvalScope(server: server, toolName: tool),
                targetSummary: Self.approvalTarget(argumentsJSON: arguments))
            await governance.recordAudit(MCPAuditEntry(
                sessionID: sessionID, direction: .outboundClient,
                toolName: grant.toolName, category: .activeAction, decision: .allowed,
                detail: "One-shot approval granted: \(grant.id)"
            ))
        } else {
            let scope = try tool.map { try Self.approvalScope(server: server, toolName: $0) } ?? Self.connectionScope(server)
            try await securityPolicy.grantApproval(for: .externalMCPCall, scope: scope,
                                                   expiresAt: Date().addingTimeInterval(60), oneShot: true)
        }
    }

    /// Bind an administrator's scoped approval to this server registration and configured command.
    public nonisolated static func approvalScope(
        server: ExternalMCPServerConfig, toolName: String
    ) throws -> String {
        let identity = try JSONEncoder().encode([server.id, server.command, toolName] + server.arguments +
            (server.argumentDigest.map { [$0] } ?? []))
        return "external MCP " + digest(identity)
    }

    /// Bind a one-time operation approval to the exact arguments without recording them in the audit log.
    public nonisolated static func approvalTarget(argumentsJSON: String) throws -> String {
        let bytes = Data(argumentsJSON.utf8)
        guard (try? JSONSerialization.jsonObject(with: bytes)) is [String: Any] else {
            throw ExternalMCPError.executionFailed("Tool arguments must be a JSON object.")
        }
        return "arguments " + digest(bytes)
    }

    private nonisolated static func digest(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    public func callTool(
        server: ExternalMCPServerConfig,
        toolName: String,
        argumentsJSON: String,
        sessionID: String,
        now: Date = Date()
    ) async throws -> String {
        let snapshot = await securityPolicy.snapshot()
        let live = transport as? ExternalMCPStdio
        if let live, !(await live.isConnected(to: server)) { throw ExternalMCPError.executionFailed("Disconnected") }
        guard server.isRegistered(in: snapshot), live != nil || server.argumentDigest == nil else {
            await governance.recordAudit(MCPAuditEntry(
                timestamp: now, sessionID: sessionID, direction: .outboundClient,
                toolName: "external MCP", category: .activeAction, decision: .denied,
                detail: "Blocked: no matching administrator registration."
            ))
            throw ExternalMCPError.registrationChanged
        }
        guard server.enabled else {
            await governance.recordAudit(MCPAuditEntry(
                timestamp: now,
                sessionID: sessionID,
                direction: .outboundClient,
                toolName: "\(server.name).\(toolName)",
                category: .activeAction,
                decision: .denied,
                detail: "Blocked: external MCP server is disabled."
            ))
            throw ExternalMCPError.serverDisabled(server.name)
        }

        guard server.allowedTools.contains(toolName) else {
            await governance.recordAudit(MCPAuditEntry(
                timestamp: now,
                sessionID: sessionID,
                direction: .outboundClient,
                toolName: "\(server.name).\(toolName)",
                category: .activeAction,
                decision: .denied,
                detail: "Blocked: tool is not in server allowlist."
            ))
            throw ExternalMCPError.toolNotAllowed(server: server.name, tool: toolName)
        }

        let label = "\(server.name).\(toolName)"
        let scope = try Self.approvalScope(server: server, toolName: toolName)
        let target = try Self.approvalTarget(argumentsJSON: argumentsJSON)
        do {
            try await securityPolicy.require(.externalMCPCall, scope: scope, now: now)
        } catch SecurityPolicyError.approvalRequired {
            guard server.requireHumanApproval else {
                await governance.recordAudit(MCPAuditEntry(
                    timestamp: now,
                    sessionID: sessionID,
                    direction: .outboundClient,
                    toolName: label,
                    category: .activeAction,
                    decision: .approvalRequired,
                    detail: "Blocked: security policy requires an operation approval."
                ))
                throw ExternalMCPError.approvalRequired(server: server.name, tool: toolName)
            }
            let approval = await governance.consumeActiveApprovalRecord(
                sessionID: sessionID,
                toolName: scope,
                targetSummary: target,
                now: now
            )
            guard let approval else {
                await governance.recordAudit(MCPAuditEntry(
                    timestamp: now,
                    sessionID: sessionID,
                    direction: .outboundClient,
                    toolName: label,
                    category: .activeAction,
                    decision: .approvalRequired,
                    detail: "Blocked: explicit human approval required for external MCP call."
                ))
                throw ExternalMCPError.approvalRequired(server: server.name, tool: toolName)
            }
            do {
                try await securityPolicy.require(
                    .externalMCPCall,
                    scope: scope,
                    now: now,
                    operationApproved: true,
                    approvalID: approval.id
                )
            } catch {
                await governance.recordAudit(MCPAuditEntry(
                    timestamp: now,
                    sessionID: sessionID,
                    direction: .outboundClient,
                    toolName: label,
                    category: .activeAction,
                    decision: .denied,
                    detail: "Blocked by the shared security policy."
                ))
                throw error
            }
        } catch {
            await governance.recordAudit(MCPAuditEntry(
                timestamp: now,
                sessionID: sessionID,
                direction: .outboundClient,
                toolName: label,
                category: .activeAction,
                decision: .denied,
                detail: "Blocked by the shared security policy."
            ))
            throw error
        }

        let latest = await securityPolicy.snapshot()
        guard latest.disposition(for: .externalMCPCall) != .deny, server.isRegistered(in: latest) else {
            throw ExternalMCPError.registrationChanged
        }
        let output: String
        do {
            output = try await transport.callTool(server: server, toolName: toolName, argumentsJSON: argumentsJSON)
        } catch {
            await governance.recordAudit(MCPAuditEntry(
                timestamp: Date(), sessionID: sessionID, direction: .outboundClient,
                toolName: label, category: .activeAction, decision: .denied,
                detail: "External MCP call interrupted or failed."
            ))
            throw error
        }
        await governance.recordAudit(MCPAuditEntry(
            timestamp: now,
            sessionID: sessionID,
            direction: .outboundClient,
            toolName: "\(server.name).\(toolName)",
            category: .activeAction,
            decision: .allowed,
            detail: "External MCP call completed (\(output.utf8.count) B)."
        ))
        return output
    }
}

import Foundation
import NetworkISPRCore

@main
struct NetworkISPRMCPMain {
    static func main() async {
        let env = ProcessInfo.processInfo.environment
        let defaultAuditURL = ProxyCAManager.defaultConfigDirectory().appendingPathComponent("mcp_audit.jsonl")
        let auditPath = env["NETWORKISPR_MCP_AUDIT_LOG"] ?? defaultAuditURL.path
        let baselinesPath = ProxyCAManager.defaultConfigDirectory().appendingPathComponent("baselines.json")
        let sessionID = env["NETWORKISPR_MCP_SESSION"] ?? "stdio-\(ProcessInfo.processInfo.processIdentifier)"

        let stderrWrite: @Sendable (String) -> Void = { msg in
            FileHandle.standardError.write(Data(msg.utf8))
        }
        let stdoutWrite: @Sendable (String) -> Void = { msg in
            FileHandle.standardOutput.write(Data(msg.utf8))
        }

        do {
            let arguments = Array(CommandLine.arguments.dropFirst())
            if arguments == ["--help"] {
                stdoutWrite("Usage: NetworkISPRMCP [--retention-preview | --prune-expired | --copy-to-encrypted /absolute/destination.sqlite | --clear-mcp-audit --confirm | --prune-mcp-audit DAYS --confirm]\n")
                return
            }
            let securityPolicy = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)
            if arguments.first == "--clear-mcp-audit" {
                guard arguments == ["--clear-mcp-audit", "--confirm"], auditPath == defaultAuditURL.path else {
                    stderrWrite("[NetworkISPRMCP] Use --clear-mcp-audit --confirm with the default MCP audit log.\n")
                    Foundation.exit(2)
                }
                let governance = MCPGovernanceStore(auditLogURL: defaultAuditURL, securityPolicy: securityPolicy)
                try await governance.clearPersistedAuditHistory()
                stdoutWrite("MCP audit history cleared.\n")
                return
            }
            if arguments.first == "--prune-mcp-audit" {
                guard arguments.count == 3, let days = Int(arguments[1]), (1...3650).contains(days),
                      arguments[2] == "--confirm", auditPath == defaultAuditURL.path else {
                    stderrWrite("[NetworkISPRMCP] Use --prune-mcp-audit DAYS --confirm with the default log and DAYS from 1 to 3650.\n")
                    Foundation.exit(2)
                }
                let governance = MCPGovernanceStore(auditLogURL: defaultAuditURL, securityPolicy: securityPolicy)
                let removed = try await governance.pruneExpiredAuditHistory(retentionDays: days)
                stdoutWrite("Removed \(removed) expired MCP audit entries (retention: \(days) days).\n")
                return
            }
            let storage = try FlowStorageConfiguration(environment: env)
            if arguments == ["--retention-preview"] || arguments == ["--prune-expired"] {
                let db = try storage.open(securityPolicy: securityPolicy, createIfMissing: false)
                if arguments == ["--retention-preview"] {
                    let count = try await db.expiredFlowCount()
                    stdoutWrite("Expired flows: \(count) (retention: \(storage.retentionDays) days)\n")
                } else {
                    let count = try await db.pruneExpired()
                    stdoutWrite("Deleted expired flows: \(count) (retention: \(storage.retentionDays) days)\n")
                }
                return
            }
            if !arguments.isEmpty {
                guard arguments.count == 2, arguments[0] == "--copy-to-encrypted",
                      arguments[1].hasPrefix("/") else {
                    throw FlowDatabaseError.openFailed("Unknown command or invalid arguments. Use --help.")
                }
                guard let group = storage.keychainAccessGroup else {
                    throw FlowDatabaseError.payloadProtection("Set NETWORKISPR_FLOW_KEYCHAIN_GROUP to the signed access group.")
                }
                let source = try FlowDatabase(fileURL: storage.databaseURL, createIfMissing: false,
                                              securityPolicy: securityPolicy)
                let count = try await source.copyToManagedDatabase(
                    at: URL(fileURLWithPath: arguments[1]), accessGroup: group
                )
                stderrWrite("[NetworkISPRMCP] Copied \(count) flows to the encrypted database.\n")
                return
            }
            let db = try storage.open(securityPolicy: securityPolicy)
            let gov = MCPGovernanceStore(
                auditLogURL: URL(fileURLWithPath: auditPath),
                securityPolicy: securityPolicy,
                reportAuditFailure: { stderrWrite("[NetworkISPRMCP] Could not record the MCP audit log.\n") }
            )
            let server = MCPServer(
                database: db,
                governance: gov,
                baselineProvider: { DeviceBaselineEngine.loadProfiles(from: baselinesPath) },
                securityPolicy: securityPolicy
            )

            stderrWrite("[NetworkISPRMCP] ready (db=\(storage.databaseURL.path), session=\(sessionID))\n")
            while let line = Swift.readLine(strippingNewline: true) {
                if let response = await server.handleJSONRPCLine(
                    line,
                    sessionID: sessionID,
                    stderrLogger: stderrWrite
                ) {
                    stdoutWrite(response + "\n")
                }
            }
            stderrWrite("[NetworkISPRMCP] stdin EOF, shutting down.\n")
        } catch {
            stderrWrite("[NetworkISPRMCP] fatal startup error: \(error.localizedDescription)\n")
            Foundation.exit(1)
        }
    }
}

import Foundation
import NetworkISPRCore

@main
struct NetworkISPRMCPMain {
    private static func requestKey(_ value: Any?) -> Data? {
        guard let value, value is String || value is Int else { return nil }
        return try? JSONSerialization.data(withJSONObject: [value])
    }

    static func main() async {
        #if NETWORKISPR_UID_PROBE
        guard CommandLine.arguments.dropFirst().elementsEqual(["--check-uid-policy"]) else { exit(64) }
        do {
            try UIDPolicyProbe.run()
            print("Verified fixture read, control commit, denied profile change and unchanged readback.")
        } catch {
            FileHandle.standardError.write(Data("UID policy check inconclusive or failed: \(error)\n".utf8))
            exit(78)
        }
        #else
        RuntimeStorage.preflight()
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
                stdoutWrite("Usage: NetworkISPRMCP [--retention-preview | --prune-expired | --copy-to-encrypted /absolute/destination.sqlite | --clear-mcp-audit --confirm | --prune-mcp-audit DAYS --confirm | --mcp-audit-retention | --mcp-audit-retention (DAYS|off) --confirm]\n")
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
            if arguments.first == "--mcp-audit-retention" {
                if arguments.count == 1 {
                    let settings = await securityPolicy.snapshot()
                    guard settings.configurationIssue == nil else { throw SecurityPolicyError.configurationUnreadable }
                    stdoutWrite("Automatic MCP audit retention: \(settings.mcpAuditRetentionDays.map { "\($0) days" } ?? "off").\n")
                    return
                }
                guard arguments.count == 3, arguments[2] == "--confirm", auditPath == defaultAuditURL.path else {
                    stderrWrite("[NetworkISPRMCP] Use --mcp-audit-retention DAYS|off --confirm with the default log.\n")
                    Foundation.exit(2)
                }
                let days = Int(arguments[1])
                guard arguments[1] == "off" || days.map({ (1...3650).contains($0) }) == true else {
                    stderrWrite("[NetworkISPRMCP] Choose 1 to 3650 days or off.\n")
                    Foundation.exit(2)
                }
                try await securityPolicy.setMCPAuditRetentionDays(days)
                stdoutWrite("Automatic MCP audit retention: \(days.map { "\($0) days" } ?? "off").\n")
                return
            }
            let storage = try await FlowStorageConfiguration.load(securityPolicy: securityPolicy, environment: env)
            if arguments == ["--retention-preview"] || arguments == ["--prune-expired"] {
                let db = try storage.open(securityPolicy: securityPolicy, createIfMissing: false)
                if arguments == ["--retention-preview"] {
                    let preview = try await db.previewExpiredFlows()
                    stdoutWrite("Expired flows: \(preview.count) (retention: \(preview.retentionDays) days)\n")
                } else {
                    let days = try await db.flowRetentionSettings().days
                    let count = try await db.pruneExpired()
                    stdoutWrite("Deleted expired flows: \(count) (retention: \(days) days)\n")
                }
                return
            }
            if !arguments.isEmpty {
                guard arguments.count == 2, arguments[0] == "--copy-to-encrypted",
                      arguments[1].hasPrefix("/") else {
                    throw FlowDatabaseError.openFailed("Unknown command or invalid arguments. Use --help.")
                }
                let count = try await storage.copyToEncrypted(
                    at: URL(fileURLWithPath: arguments[1]), securityPolicy: securityPolicy
                )
                stderrWrite("[NetworkISPRMCP] Copied \(count) flows to the encrypted database.\n")
                return
            }
            let db = try storage.open(securityPolicy: securityPolicy)
            let gov = MCPGovernanceStore(
                auditLogURL: URL(fileURLWithPath: auditPath),
                securityPolicy: securityPolicy,
                automaticAuditRetention: auditPath == defaultAuditURL.path,
                reportAuditFailure: { stderrWrite("[NetworkISPRMCP] Could not record the MCP audit log.\n") },
                reportRetentionFailure: { stderrWrite("[NetworkISPRMCP] Could not apply the MCP audit retention period.\n") }
            )
            let server = MCPServer(
                database: db,
                reportURL: baselinesPath.deletingLastPathComponent().appendingPathComponent("Reports/latest.json"),
                governance: gov,
                baselineProvider: { DeviceBaselineEngine.loadProfiles(from: baselinesPath) },
                securityPolicy: securityPolicy
            )

            stderrWrite("[NetworkISPRMCP] ready (db=\(storage.databaseURL.path), session=\(sessionID))\n")
            // Preserve serial tool ordering, but keep reading cancellation notifications
            // while a call is in flight. Do not create an unbounded request queue.
            var pending: (id: Data, task: Task<Void, Never>)?
            while let line = Swift.readLine(strippingNewline: true) {
                let frame = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any]
                let method = frame?["method"] as? String
                if method == "notifications/cancelled", frame?["jsonrpc"] as? String == "2.0", frame?["id"] == nil {
                    if let params = frame?["params"] as? [String: Any],
                       let key = Self.requestKey(params["requestId"]), key == pending?.id {
                        pending?.task.cancel()
                    }
                    continue
                }
                await pending?.task.value
                pending = nil
                let respond: @Sendable () async -> Void = {
                    guard !Task.isCancelled else { return }
                    if let response = await server.handleJSONRPCLine(line, sessionID: sessionID,
                                                                      stderrLogger: stderrWrite),
                       !Task.isCancelled {
                        stdoutWrite(response + "\n")
                    }
                }
                if method == "tools/call", let key = Self.requestKey(frame?["id"]) {
                    pending = (key, Task.detached { await respond() })
                } else {
                    await respond()
                }
            }
            await pending?.task.value
            stderrWrite("[NetworkISPRMCP] stdin EOF, shutting down.\n")
        } catch {
            stderrWrite("[NetworkISPRMCP] fatal startup error: \(error.localizedDescription)\n")
            Foundation.exit(1)
        }
        #endif
    }
}

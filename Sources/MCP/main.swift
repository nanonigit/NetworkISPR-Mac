import Foundation
import NetworkISPRCore

@main
struct NetworkISPRMCPMain {
    static func main() async {
        let env = ProcessInfo.processInfo.environment
        let dbPath = env["NETWORKISPR_FLOW_DB"]
            ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("NetworkISPR Mac/flows.sqlite").path
        let auditPath = env["NETWORKISPR_MCP_AUDIT_LOG"]
            ?? ProxyCAManager.defaultConfigDirectory().appendingPathComponent("mcp_audit.jsonl").path
        let baselinesPath = ProxyCAManager.defaultConfigDirectory().appendingPathComponent("baselines.json")
        let sessionID = env["NETWORKISPR_MCP_SESSION"] ?? "stdio-\(ProcessInfo.processInfo.processIdentifier)"

        let stderrWrite: @Sendable (String) -> Void = { msg in
            FileHandle.standardError.write(Data(msg.utf8))
        }
        let stdoutWrite: @Sendable (String) -> Void = { msg in
            FileHandle.standardOutput.write(Data(msg.utf8))
        }

        do {
            let securityPolicy = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)
            let db = try FlowDatabase(fileURL: URL(fileURLWithPath: dbPath), securityPolicy: securityPolicy)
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

            stderrWrite("[NetworkISPRMCP] ready (db=\(dbPath), session=\(sessionID))\n")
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

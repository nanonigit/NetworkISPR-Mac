import Foundation
import NetworkISPRCore

#if NETWORKISPR_PROTECTED_POLICY && NETWORKISPR_PERSONAL_PINNED
private struct EmptySecrets: SecretStore {
    func save(secret: String, account: String) throws { throw Failure.invalid }
    func load(account: String) -> String? { nil }
    func delete(account: String) throws { throw Failure.invalid }
}
private enum Failure: Error { case invalid }

@main
struct RouteProbe {
    static func main() async {
        guard getuid() == geteuid(), geteuid() == uid_t.max - 1 else { exit(77) }
        do { try await verify() } catch { print("Inconclusive or failed"); exit(78) }
    }

    static func verify() async throws {
        let args = CommandLine.arguments
        guard args.count == 4, ["api", "ai"].contains(args[1]),
              let rule = SecurityDisposition(rawValue: args[2]),
              let port = UInt16(args[3]), port > 1024 else { throw Failure.invalid }
        let api = args[1] == "api"
        let op: SecurityOperation = api ? .trafficAnalysis : .localLLMUse
        let scope = api ? "fixture" : "127.0.0.1"
        let reader = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)
        let initial = await reader.snapshot()
        guard initial.configurationIssue == nil, initial.activeProfile == .secure,
              initial.auditEvents.isEmpty, initial.disposition(for: op) == rule,
              initial.disposition(for: .cloudAITransmission) == .deny,
              initial.approvals.count == (rule == .ask ? 1 : 0) else { throw Failure.invalid }
        if let grant = initial.approvals.first {
            guard grant.id == "G25-" + args[1], grant.oneShot, grant.scope == scope,
                  grant.operation == op else { throw Failure.invalid }
        }
        for attempt in 0..<(rule == .ask ? 2 : 1) {
            let allowed = rule != .deny && attempt == 0
            do {
                if api {
                    try await reader.require(op, scope: scope)
                } else {
                    let ai = AIClient(secretStore: EmptySecrets(), securityPolicy: reader)
                    let config = AIProviderConfig(kind: .ollama, baseURL: "http://127.0.0.1:\(port)", model: "qwen3:4b", maxRetries: 0)
                    let reply = try await ai.complete(systemPrompt: "", userPrompt: "/no_think Reply only OK", config: config)
                    guard !reply.text.isEmpty else { throw Failure.invalid }
                }
                guard allowed else { throw Failure.invalid }
            } catch SecurityPolicyError.operationDenied(let operation, let target) {
                guard rule == .deny, operation == op, target == scope else { throw Failure.invalid }
            } catch SecurityPolicyError.approvalRequired(let operation, let target) {
                guard attempt == 1, operation == op, target == scope else { throw Failure.invalid }
            }
            let after = await reader.snapshot()
            guard after.configurationIssue == nil, after.approvals.isEmpty,
                  after.auditEvents.count == attempt + 1, let event = after.auditEvents.last,
                  event.operation == op, event.scope == scope,
                  event.approvalID == (allowed ? initial.approvals.first?.id : nil),
                  event.outcome == (allowed ? .allowed : rule == .deny ? .denied : .approvalRequired)
            else { throw Failure.invalid }
        }
        print("Verified route, outcome, approval ID and audit")
    }
}
#endif

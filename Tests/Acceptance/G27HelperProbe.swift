#if DEBUG && NETWORKISPR_PERSONAL_PINNED && NETWORKISPR_PROTECTED_POLICY
import Foundation
@testable import NetworkISPRCore

// Acceptance-only executable. Never ship or link with the installed app.
@main
struct G27HelperProbe {
    enum Failure: Error { case invalidFixture, unexpectedStart }

    static func main() async {
        guard getuid() == geteuid(), geteuid() == uid_t.max - 1 else { exit(77) }
        do { try await verify() } catch { print("Inconclusive or failed"); exit(78) }
    }

    static func verify() async throws {
        let args = CommandLine.arguments
        guard args.count == 2, let rule = SecurityDisposition(rawValue: args[1]),
              rule == .deny || rule == .allow else { throw Failure.invalidFixture }
        let policy = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)
        let before = await policy.snapshot()
        guard before.configurationIssue == nil, before.activeProfile == .secure,
              before.auditEvents.isEmpty, before.approvals.isEmpty,
              CaptureService.operations(usesHelper: true).allSatisfy({
                  before.disposition(for: $0) == ($0 == .packetCapture ? rule : .allow)
              }) else { throw Failure.invalidFixture }
        let client = try HelperCaptureClient.connect()
        // Valid wire format but absent from the host. The control must stop before pcap opens.
        let name = "g27" + UUID().uuidString.prefix(8)
        guard if_nametoindex(name) == 0 else { throw Failure.invalidFixture }
        do {
            try await client.start(interface: name, authorized: true)
            await client.close()
            throw Failure.unexpectedStart
        } catch HelperCaptureError.permissionRequired where rule == .deny {
            print("Deny rejected before interface lookup")
        } catch HelperCaptureError.invalidInterface where rule == .allow {
            print("Allow reached interface validation")
        }
    }
}
#endif

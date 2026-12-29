// Isolated production transaction, file-backed substitute for SystemConfiguration.
import Foundation
@testable import NetworkISPRCore

guard KeychainSecretStore().service.contains(".Verification.") else { exit(2) }
let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: directory) }
let audit = directory.appendingPathComponent("policy.json")
let policy = SecurityPolicyEngine(fileURL: audit)
for stage in ["applying", "restoring"] {
    let target = directory.appendingPathComponent(stage)
    let journal = target.appendingPathExtension("json")
    try "Manual".write(to: target, atomically: true, encoding: .utf8)
    var writes = 0
    var events: [(UUID, USBRecoveryOutcome)] = []
    do {
        try SharingSetup.guardedDHCP(["ConfigMethod":"Manual"], service: "fixture", journal: journal, current: {
            if (try? USBChangeRecord.checked(at: journal))?.phase == stage {
                let writer = Process()
                writer.executableURL = URL(fileURLWithPath: "/bin/sh")
                writer.arguments = ["-c", "printf External > \"$1\"", "fixture", target.path]
                do { try writer.run(); writer.waitUntilExit() } catch { return nil }
            }
            guard let value = try? String(contentsOf: target, encoding: .utf8) else { return nil }
            return ("fixture", ["ConfigMethod": value])
        }, commit: { next in
            writes += 1
            guard let value = next["ConfigMethod"] as? String else { return false }
            do { try value.write(to: target, atomically: true, encoding: .utf8); return true }
            catch { return false }
        }, apply: { false }, outcome: { events.append(($0, $1)) })
        exit(3)
    } catch {
        guard let record = try USBChangeRecord.checked(at: journal), record.phase == "review",
              writes == (stage == "applying" ? 0 : 1),
              try String(contentsOf: target, encoding: .utf8) == "External",
              events.last?.1 == .conflict else { exit(4) }
        for (id, event) in events {
            guard id == record.id else { exit(5) }
            try await policy.recordUSBRecovery(id: id, outcome: event)
        }
        let persisted = await SecurityPolicyEngine(fileURL: audit).snapshot()
        let scopes = persisted.auditEvents.suffix(events.count).compactMap(\.scope)
        guard scopes == events.map({ "usb-ipv4.\($0.1.rawValue).\(record.id.uuidString)" }) else { exit(6) }
        print(stage, writes, record.phase, try String(contentsOf: target, encoding: .utf8), scopes)
    }
}

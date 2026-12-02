import XCTest
@testable import NetworkISPRCore

private struct FixedAdminAuthorizer: SecurityPolicyAdminAuthorizing {
    let grantsAuthorization: Bool

    func authorizePolicyChange() async -> Bool {
        grantsAuthorization
    }
}

final class SecurityPolicyTests: XCTestCase {
    func testSecureDefaultsAllowCaptureButAskBeforeHostNetworkChanges() async throws {
        let policy = SecurityPolicyEngine(
            fileURL: nil,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )

        let capture = try await policy.evaluate(.packetCapture, scope: "en7")
        let network = try await policy.evaluate(.networkConfiguration, scope: "Wi-Fi AP")

        XCTAssertEqual(capture, .allowedByPolicy)
        XCTAssertEqual(network, .approvalRequired)
    }

    func testPolicyChangesRequireAdministratorAuthorization() async throws {
        let policy = SecurityPolicyEngine(
            fileURL: nil,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: false)
        )

        do {
            try await policy.setActiveProfile(.testing)
            XCTFail("An unauthorised caller must not change the active profile.")
        } catch SecurityPolicyError.administratorAuthorizationRequired {
        }

        let snapshot = await policy.snapshot()
        XCTAssertEqual(snapshot.activeProfile, .secure)
    }

    func testAdminCanEditProfilesAndPersistPolicy() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let fileURL = directory.appendingPathComponent("policy.json")
        let authorizer = FixedAdminAuthorizer(grantsAuthorization: true)
        let policy = SecurityPolicyEngine(fileURL: fileURL, administratorAuthorizer: authorizer)

        try await policy.setActiveProfile(.custom)
        try await policy.setDisposition(.allow, for: .cloudAITransmission, in: .custom)

        let reopened = SecurityPolicyEngine(fileURL: fileURL, administratorAuthorizer: authorizer)
        let snapshot = await reopened.snapshot()
        XCTAssertEqual(snapshot.activeProfile, .custom)
        XCTAssertEqual(snapshot.disposition(for: .cloudAITransmission, in: .custom), .allow)
        let fileAttributes = try FileManager.default.attributesOfItem(atPath: fileURL.path)
        let directoryAttributes = try FileManager.default.attributesOfItem(atPath: directory.path)
        XCTAssertEqual((fileAttributes[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        XCTAssertEqual((directoryAttributes[.posixPermissions] as? NSNumber)?.intValue, 0o700)
    }

    func testScopedReusableApprovalAppliesOnlyToMatchingOperationAndScope() async throws {
        let policy = SecurityPolicyEngine(
            fileURL: nil,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )
        let expiry = Date(timeIntervalSince1970: 2_000_000_000)
        let now = Date(timeIntervalSince1970: 1_999_999_000)
        try await policy.setDisposition(.ask, for: .activeScan, in: .secure)
        try await policy.grantApproval(
            for: .activeScan,
            scope: "camera.local",
            expiresAt: expiry,
            oneShot: false
        )

        let firstUse = try await policy.evaluate(.activeScan, scope: "camera.local", now: now)
        let repeatedUse = try await policy.evaluate(.activeScan, scope: "camera.local", now: now)
        let otherScope = try await policy.evaluate(.activeScan, scope: "other.local", now: now)
        let expiredUse = try await policy.evaluate(.activeScan, scope: "camera.local", now: expiry)
        XCTAssertTrue(isAllowedByApproval(firstUse))
        XCTAssertTrue(isAllowedByApproval(repeatedUse))
        XCTAssertEqual(otherScope, .approvalRequired)
        XCTAssertEqual(expiredUse, .approvalRequired)
    }

    func testScopedApprovalCanBeReplacedAndRevoked() async throws {
        let policy = SecurityPolicyEngine(
            fileURL: nil,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )
        let now = Date(timeIntervalSince1970: 1_999_999_000)
        try await policy.setDisposition(.ask, for: .activeScan, in: .secure)
        let original = try await policy.grantApproval(
            for: .activeScan,
            scope: "camera.local",
            expiresAt: now.addingTimeInterval(60),
            now: now
        )
        let replacement = try await policy.grantApproval(
            for: .activeScan,
            scope: "camera.local",
            expiresAt: now.addingTimeInterval(120),
            now: now
        )

        let afterReplacement = await policy.snapshot()
        XCTAssertEqual(afterReplacement.approvals, [replacement])
        XCTAssertNotEqual(original.id, replacement.id)
        let approved = try await policy.evaluate(.activeScan, scope: "camera.local", now: now)
        XCTAssertEqual(approved, .allowedByApproval(approvalID: replacement.id))

        try await policy.revokeApproval(id: replacement.id)
        let afterRevocation = try await policy.evaluate(.activeScan, scope: "camera.local", now: now)
        XCTAssertEqual(afterRevocation, .approvalRequired)
    }

    func testOneShotApprovalCannotBeReplayed() async throws {
        let policy = SecurityPolicyEngine(
            fileURL: nil,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )
        let now = Date(timeIntervalSince1970: 1_999_999_000)
        try await policy.setDisposition(.ask, for: .externalMCPCall, in: .secure)
        try await policy.grantApproval(
            for: .externalMCPCall,
            scope: "codex.read_file",
            expiresAt: now.addingTimeInterval(30),
            oneShot: true
        )

        let firstUse = try await policy.evaluate(.externalMCPCall, scope: "codex.read_file", now: now)
        let replay = try await policy.evaluate(.externalMCPCall, scope: "codex.read_file", now: now)
        XCTAssertTrue(isAllowedByApproval(firstUse))
        XCTAssertEqual(replay, .approvalRequired)
    }

    func testOneShotApprovalCannotBeReplayedAcrossEngineInstances() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let fileURL = directory.appendingPathComponent("policy.json")
        let authorizer = FixedAdminAuthorizer(grantsAuthorization: true)
        let firstEngine = SecurityPolicyEngine(fileURL: fileURL, administratorAuthorizer: authorizer)
        let secondEngine = SecurityPolicyEngine(fileURL: fileURL, administratorAuthorizer: authorizer)
        let now = Date(timeIntervalSince1970: 1_999_999_000)

        try await firstEngine.setDisposition(.ask, for: .externalMCPCall, in: .secure)
        try await firstEngine.grantApproval(
            for: .externalMCPCall,
            scope: "codex.read_file",
            expiresAt: now.addingTimeInterval(30),
            oneShot: true,
            now: now
        )

        let firstUse = try await secondEngine.evaluate(.externalMCPCall, scope: "codex.read_file", now: now)
        let replay = try await firstEngine.evaluate(.externalMCPCall, scope: "codex.read_file", now: now)
        XCTAssertTrue(isAllowedByApproval(firstUse))
        XCTAssertEqual(replay, .approvalRequired)
    }

    func testCorruptPolicyFailsClosedForStartsButKeepsStopAvailable() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let fileURL = directory.appendingPathComponent("policy.json")
        let corrupt = Data("not valid policy".utf8)
        try corrupt.write(to: fileURL)

        let policy = SecurityPolicyEngine(
            fileURL: fileURL,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )

        let decision = try await policy.evaluate(.networkConfiguration, scope: "Wi-Fi AP")
        XCTAssertEqual(decision, .denied)
        let stopDecision = try await policy.evaluate(.automaticStopAndRecovery, scope: "capture")
        XCTAssertEqual(stopDecision, .allowedByPolicy)
        XCTAssertEqual(try Data(contentsOf: fileURL), corrupt)
    }

    func testOversizedPolicyFailsClosedBeforeDecoding() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let fileURL = directory.appendingPathComponent("policy.json")
        try Data(repeating: 0x20, count: 1_048_577).write(to: fileURL)

        let policy = SecurityPolicyEngine(
            fileURL: fileURL,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )

        let decision = try await policy.evaluate(.networkConfiguration, scope: "Wi-Fi AP")
        XCTAssertEqual(decision, .denied)
        XCTAssertEqual(try Data(contentsOf: fileURL).count, 1_048_577)
    }

    private func isAllowedByApproval(_ decision: SecurityPolicyDecision) -> Bool {
        if case .allowedByApproval = decision { return true }
        return false
    }
}

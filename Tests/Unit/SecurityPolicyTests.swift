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
        XCTAssertTrue(try fileURL.resourceValues(forKeys: [.isReadableKey]).isReadable ?? false)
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
        XCTAssertEqual(firstUse, .allowedByApproval)
        XCTAssertEqual(repeatedUse, .allowedByApproval)
        XCTAssertEqual(otherScope, .approvalRequired)
        XCTAssertEqual(expiredUse, .approvalRequired)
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
        XCTAssertEqual(firstUse, .allowedByApproval)
        XCTAssertEqual(replay, .approvalRequired)
    }

    func testCorruptPolicyFailsClosedWithoutOverwritingTheFile() async throws {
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
        XCTAssertEqual(try Data(contentsOf: fileURL), corrupt)
    }
}

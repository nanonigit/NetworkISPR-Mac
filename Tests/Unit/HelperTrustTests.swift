import XCTest
import Security
@testable import NetworkISPRCore

final class HelperTrustTests: XCTestCase {
    func testHelperUpdateChecksPolicyAndPreservesGrantOnCancelledAuthentication() async throws {
        struct Admin: SecurityPolicyAdminAuthorizing {
            func authorizePolicyChange() async -> Bool { true }
        }
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: Admin())
        let scope = HelperRegistration.updateScope
        for rule in [SecurityDisposition.deny, .ask] {
            try await policy.setDisposition(rule, for: .installPrivilegedHelper, in: .secure)
            do {
                try await HelperRegistration.prepareUpdate(using: policy, check: {}, authenticate: {
                    XCTFail("Must not prompt before approval")
                }, unregister: { XCTFail("Must not unregister") })
                XCTFail("Missing refusal")
            } catch let error as SecurityPolicyError {
                XCTAssertEqual(error, rule == .deny ? .operationDenied(operation: .installPrivilegedHelper, scope: scope)
                                                     : .approvalRequired(operation: .installPrivilegedHelper, scope: scope))
            }
        }
        let grant = try await policy.grantApproval(for: .installPrivilegedHelper, scope: scope,
                                                   expiresAt: Date().addingTimeInterval(60), oneShot: true)
        do {
            try await HelperRegistration.prepareUpdate(using: policy, check: {}, authenticate: {
                throw SecurityPolicyError.administratorAuthorizationRequired
            }, unregister: { XCTFail("Cancelled authentication") })
            XCTFail("Missing authentication failure")
        } catch SecurityPolicyError.administratorAuthorizationRequired {}
        let before = await policy.snapshot()
        XCTAssertEqual(before.approvals.map(\.id), [grant.id])
        enum Probe: Error { case unregister }
        do {
            try await HelperRegistration.prepareUpdate(using: policy, check: {}, authenticate: {},
                                                       unregister: { throw Probe.unregister })
            XCTFail("Expected the unregistration error to propagate")
        } catch Probe.unregister {}
        let after = await policy.snapshot()
        XCTAssertTrue(after.approvals.isEmpty)
    }

    func testRegistrationRequiresSignedPackageAndPolicyBeforeOSCall() async throws {
        struct Admin: SecurityPolicyAdminAuthorizing {
            func authorizePolicyChange() async -> Bool { true }
        }
        enum Probe: Error { case reachedRegistration }
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: Admin())
        XCTAssertThrowsError(try HelperRegistration.verifyPackage())
        for disposition in [SecurityDisposition.deny, .ask, .allow] {
            try await policy.setDisposition(disposition, for: .installPrivilegedHelper, in: .secure)
            do {
                _ = try await HelperRegistration.perform(using: policy, check: {}, status: { .notRegistered }) {
                    throw Probe.reachedRegistration
                }
                XCTFail("Unexpected registration result")
            } catch SecurityPolicyError.operationDenied(.installPrivilegedHelper, _) {
                XCTAssertEqual(disposition, .deny)
            } catch SecurityPolicyError.approvalRequired(.installPrivilegedHelper, _) {
                XCTAssertEqual(disposition, .ask)
            } catch Probe.reachedRegistration {
                XCTAssertEqual(disposition, .allow)
            }
        }
        try await policy.setDisposition(.ask, for: .installPrivilegedHelper, in: .secure)
        try await policy.grantApproval(for: .installPrivilegedHelper, scope: HelperRegistration.scope,
                                       expiresAt: Date().addingTimeInterval(60), oneShot: true)
        for status in [HelperRegistrationStatus.enabled, .requiresApproval, .notFound, .unknown] {
            let result = try await HelperRegistration.perform(using: policy, check: {}, status: { status }) {
                XCTFail("Registration must not be repeated")
            }
            XCTAssertEqual(result, status)
        }
        do {
            _ = try await HelperRegistration.perform(using: policy, check: {}, status: { .notRegistered }) {
                throw Probe.reachedRegistration
            }
            XCTFail("Expected registration probe")
        } catch Probe.reachedRegistration {}
        let snapshot = await policy.snapshot()
        XCTAssertTrue(snapshot.approvals.isEmpty)
    }

    func testCurrentTestProcessCannotBootstrapEitherApplicationRole() {
        XCTAssertThrowsError(try HelperTrustConfiguration.currentApp())
        XCTAssertThrowsError(try HelperTrustConfiguration.currentHelper())
    }

    func testRequirementsUseFixedSeparateIdentifiersAndAppleAnchor() throws {
        let trust = try HelperTrustConfiguration(teamIdentifier: "AB123CD456")
        XCTAssertTrue(trust.clientRequirement.contains("anchor apple generic"))
        XCTAssertTrue(trust.clientRequirement.contains("identifier \"com.nanonigit.NetworkISPRMac\""))
        XCTAssertTrue(trust.helperRequirement.contains("identifier \"com.nanonigit.NetworkISPRMac.Helper\""))
        XCTAssertTrue(trust.helperRequirement.contains("certificate leaf[subject.OU] = \"AB123CD456\""))
        XCTAssertNotEqual(trust.clientRequirement, trust.helperRequirement)
        for text in [trust.clientRequirement, trust.helperRequirement] {
            var requirement: SecRequirement?
            XCTAssertEqual(SecRequirementCreateWithString(text as CFString, [], &requirement), errSecSuccess)
            XCTAssertNotNil(requirement)
        }
    }

    func testRejectsInvalidAndInjectedTeamIdentifiers() {
        for team in ["", "ABC", "ABCDEFGHIJK", "ab123cd456", "ＡＢ１２３ＣＤ４５６", "AB123CD45\"", "AB123CD45\n", "\" or true"] {
            XCTAssertThrowsError(try HelperTrustConfiguration(teamIdentifier: team), team)
        }
    }

    func testUnrelatedAppleExecutableCannotMeetEitherPeerRequirement() throws {
        let trust = try HelperTrustConfiguration(teamIdentifier: "AB123CD456")
        let binary = URL(fileURLWithPath: "/usr/bin/true")
        XCTAssertThrowsError(try trust.verifyClient(at: binary))
        XCTAssertThrowsError(try trust.verifyHelper(at: binary))
    }

    func testMissingAndInvalidExecutableFailClosed() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let trust = try HelperTrustConfiguration(teamIdentifier: "AB123CD456")
        XCTAssertThrowsError(try CodeSignatureIdentity.inspect(at: directory.appendingPathComponent("missing")))
        let invalid = directory.appendingPathComponent("invalid")
        try Data("not executable code".utf8).write(to: invalid)
        XCTAssertThrowsError(try trust.verifyHelper(at: invalid))
    }

    func testAdHocSignatureCannotBootstrapTrustEvenWithCorrectIdentifier() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let copy = directory.appendingPathComponent("fixture")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: copy)
        let sign = Process()
        sign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        sign.arguments = ["--force", "--sign", "-", "--identifier", "com.nanonigit.NetworkISPRMac", copy.path]
        sign.standardOutput = FileHandle.nullDevice
        sign.standardError = FileHandle.nullDevice
        try sign.run()
        sign.waitUntilExit()
        XCTAssertEqual(sign.terminationStatus, 0)
        let identity = try CodeSignatureIdentity.inspect(at: copy)
        XCTAssertTrue(identity.isAdHoc)
        XCTAssertEqual(identity.identifier, "com.nanonigit.NetworkISPRMac")
        XCTAssertThrowsError(try HelperTrustConfiguration.forCurrentApp(at: copy))
        let configuredTrust = try HelperTrustConfiguration(teamIdentifier: "AB123CD456")
        XCTAssertThrowsError(try configuredTrust.verifyClient(at: copy))
    }
}

extension HelperTrustTests {
    func testPersonalPinsRequireProtectedFileAndDistinctHashes() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("pins.json")
        let a = String(repeating: "a", count: 40)
        let b = String(repeating: "b", count: 40)
        let c = String(repeating: "c", count: 40)
        try JSONEncoder().encode(PersonalPolicyPins(app: a, mcp: b, helper: c)).write(to: file)
        XCTAssertEqual(chmod(file.path, 0o644), 0)
        let trust = try HelperTrustConfiguration(pins: .read(at: file, owner: geteuid()))
        XCTAssertTrue(trust.clientRequirement.contains(a))
        XCTAssertThrowsError(try HelperTrustConfiguration(pins: .init(app: a, mcp: a, helper: c)))
        XCTAssertThrowsError(try HelperTrustConfiguration(pins: .init(app: a, mcp: b, helper: "bad")))
        XCTAssertThrowsError(try PersonalPolicyPins.read(at: file, owner: uid_t.max))
        let link = dir.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        XCTAssertThrowsError(try PersonalPolicyPins.read(at: link, owner: geteuid()))
        XCTAssertEqual(chmod(file.path, 0o666), 0)
        XCTAssertThrowsError(try PersonalPolicyPins.read(at: file, owner: geteuid()))
    }

    func testPersonalProtectedBundleMatchesOnlyPinnedPeers() throws {
        guard let path = ProcessInfo.processInfo.environment["NETWORKISPR_TEST_PINNED_BUILD"] else {
            throw XCTSkip("Build --personal-protected and supply the output directory")
        }
        let dir = URL(fileURLWithPath: path)
        let pins = try PersonalPolicyPins.read(at: dir.appendingPathComponent("pins.json"), owner: geteuid())
        let trust = try HelperTrustConfiguration(pins: pins)
        let app = dir.appendingPathComponent("NetworkISPR Mac.app")
        let mcp = app.appendingPathComponent("Contents/Helpers/NetworkISPRMCP.app")
        let helper = app.appendingPathComponent("Contents/Library/LaunchServices/NetworkISPRHelper")
        try trust.verifyClient(at: app)
        try trust.verifyMCP(at: mcp)
        try trust.verifyHelper(at: helper)
        XCTAssertThrowsError(try trust.verifyClient(at: mcp))
        XCTAssertThrowsError(try trust.verifyHelper(at: app))
        let stale = try HelperTrustConfiguration(pins: .init(app: pins.helper, mcp: pins.mcp, helper: pins.app))
        XCTAssertThrowsError(try stale.verifyClient(at: app))
        XCTAssertThrowsError(try stale.verifyHelper(at: helper))
    }
}

extension HelperTrustTests {
    func testFirstRegistrationRejectsDeniedChangedOrRegisteredSource() throws {
        let original = try JSONEncoder().encode(SecurityPolicySnapshot())
        var blocked = SecurityPolicySnapshot()
        blocked.profileRules[.secure]?[.installPrivilegedHelper] = .deny
        let denied = try JSONEncoder().encode(blocked)
        var requests = 0
        func attempt(_ data: Data, _ latest: Data, _ status: HelperRegistrationStatus) throws {
            try HelperRegistration.bootstrap(source: data, reread: { latest }, verify: {}, status: { status }) {
                requests += 1
            }
        }
        XCTAssertThrowsError(try attempt(denied, denied, .notRegistered))
        XCTAssertThrowsError(try attempt(original, denied, .notRegistered))
        XCTAssertThrowsError(try attempt(original, original, .enabled))
        XCTAssertEqual(requests, 0)
        XCTAssertThrowsError(try attempt(original, original, .requiresApproval))
        XCTAssertThrowsError(try attempt(original, original, .unknown))
        XCTAssertThrowsError(try attempt(denied, denied, .notFound))
        try attempt(original, original, .notRegistered)
        try attempt(original, original, .notFound)
        XCTAssertEqual(requests, 2)
    }
}

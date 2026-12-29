import XCTest
@testable import NetworkISPRCore

private struct FixedAdminAuthorizer: SecurityPolicyAdminAuthorizing {
    let grantsAuthorization: Bool

    func authorizePolicyChange() async -> Bool {
        grantsAuthorization
    }
}

final class SecurityPolicyTests: XCTestCase {
    func testAuditAuthenticationFailurePreservesOneShotApproval() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("policy.json")
        let admin = SecurityPolicyEngine(fileURL: file, administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true))
        try await admin.setDisposition(.ask, for: .manageAuditLog, in: .secure)
        let approval = try await admin.grantApproval(for: .manageAuditLog, scope: "security policy audit",
                                                     expiresAt: Date().addingTimeInterval(60), oneShot: true)
        let rejected = SecurityPolicyEngine(fileURL: file, administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: false))
        for clear in [false, true] {
            do {
                if clear { try await rejected.clearAuditLog() }
                else { try await rejected.setAuditLoggingEnabled(false) }
                XCTFail("Authentication is required")
            } catch let error as SecurityPolicyError {
                XCTAssertEqual(error, .administratorAuthorizationRequired)
            }
            let saved = await admin.snapshot()
            XCTAssertEqual(saved.approvals.map(\.id), [approval.id])
            XCTAssertTrue(saved.auditLoggingEnabled)
        }
    }

    func testAuditClearRechecksDenyAfterAuthentication() async throws {
        struct ChangingAuthorizer: SecurityPolicyAdminAuthorizing {
            let admin: SecurityPolicyEngine
            func authorizePolicyChange() async -> Bool {
                do {
                    try await admin.setDisposition(.deny, for: .manageAuditLog, in: .secure)
                    return true
                } catch { return false }
            }
        }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("policy.json")
        let admin = SecurityPolicyEngine(fileURL: file, administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true))
        try await admin.setDisposition(.allow, for: .manageAuditLog, in: .secure)
        let api = SecurityPolicyEngine(fileURL: file, administratorAuthorizer: ChangingAuthorizer(admin: admin))
        do {
            try await api.clearAuditLog()
            XCTFail("Deny must prevent deletion")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .operationDenied(operation: .manageAuditLog, scope: "security policy audit"))
        }
        let saved = await admin.snapshot()
        XCTAssertFalse(saved.auditEvents.contains { $0.kind == .auditLogCleared })
    }

    func testCapturePolicyErrorsUseTheSelectedLanguage() {
        let approval = SecurityPolicyError.approvalRequired(operation: .deleteTrafficData, scope: "en7")
        let denied = SecurityPolicyError.operationDenied(operation: .deleteTrafficData, scope: "en7")

        XCTAssertEqual(
            approval.localizedErrorDescription(using: Localization(language: .english)),
            "Security policy approval is required for this operation on en7."
        )
        XCTAssertEqual(
            approval.localizedErrorDescription(using: Localization(language: .japanese)),
            "この操作（対象: en7）にはセキュリティポリシーの承認が必要です。"
        )
        XCTAssertEqual(
            denied.localizedErrorDescription(using: Localization(language: .english)),
            "The security policy denied this operation on en7."
        )
        XCTAssertEqual(
            denied.localizedErrorDescription(using: Localization(language: .japanese)),
            "対象「en7」への操作はセキュリティポリシーにより拒否されました。"
        )
    }

    func testSecureDefaultsAllowCaptureButAskBeforeHostNetworkChanges() async throws {
        let policy = SecurityPolicyEngine(
            fileURL: nil,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )

        let capture = try await policy.evaluate(.packetCapture, scope: "en7")
        let analysis = try await policy.evaluate(.trafficAnalysis, scope: "traffic rule configuration")
        let network = try await policy.evaluate(.networkConfiguration, scope: "Wi-Fi AP")

        XCTAssertEqual(capture, .allowedByPolicy)
        XCTAssertEqual(analysis, .allowedByPolicy)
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

    func testEncryptedSelectionHonorsDenialDuringKeychainValidation() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let url = folder.appendingPathComponent("policy.json")
        let policy = SecurityPolicyEngine(fileURL: url, administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true))
        try await policy.setDisposition(.allow, for: .configureFlowStorage, in: .secure)
        let original = folder.appendingPathComponent("original.sqlite").path
        try await policy.setEncryptedFlowDatabasePath(original) {}
        do {
            try await policy.setEncryptedFlowDatabasePath(folder.appendingPathComponent("new.sqlite").path) {
                var latest = try JSONDecoder().decode(SecurityPolicySnapshot.self, from: Data(contentsOf: url))
                latest.profileRules[.secure]?[.configureFlowStorage] = .deny
                try JSONEncoder().encode(latest).write(to: url)
            }
            XCTFail("Selection changed after permission was revoked")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .operationDenied(operation: .configureFlowStorage, scope: "encrypted flow database selection"))
        }
        let saved = await policy.snapshot()
        XCTAssertEqual(saved.encryptedFlowDatabasePath, original)
        XCTAssertEqual(saved.disposition(for: .configureFlowStorage), .deny)
    }

    func testEncryptedDatabaseSelectionRequiresAdminAndPersistsOnlyAfterValidation() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let policyURL = directory.appendingPathComponent("policy.json")
        let denied = SecurityPolicyEngine(fileURL: policyURL, administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: false))
        let selectedPath = directory.appendingPathComponent("protected.sqlite").path
        do {
            try await denied.setEncryptedFlowDatabasePath(selectedPath) { XCTFail("Denied change validated a file.") }
            XCTFail("A regular user must not change the selected database.")
        } catch SecurityPolicyError.administratorAuthorizationRequired {}

        let admin = FixedAdminAuthorizer(grantsAuthorization: true)
        let policy = SecurityPolicyEngine(fileURL: policyURL, administratorAuthorizer: admin)
        do {
            try await policy.setEncryptedFlowDatabasePath(selectedPath) { XCTFail("Unapproved change validated a file.") }
            XCTFail("Secure Mode must ask before changing storage.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .configureFlowStorage, scope: "encrypted flow database selection"))
        }
        try await policy.setDisposition(.allow, for: .configureFlowStorage, in: .secure)
        try await policy.setEncryptedFlowDatabasePath(selectedPath) {}
        do {
            try await policy.setEncryptedFlowDatabasePath(selectedPath + ".wrong") { throw POSIXError(.EINVAL) }
            XCTFail("Invalid selection must keep the previous database.")
        } catch is POSIXError {}

        let reopened = SecurityPolicyEngine(fileURL: policyURL, administratorAuthorizer: admin)
        let saved = await reopened.snapshot()
        XCTAssertEqual(saved.encryptedFlowDatabasePath, selectedPath)
        XCTAssertEqual(saved.auditEvents.last?.scope, "encrypted flow database selection")
        try await reopened.setEncryptedFlowDatabasePath(nil) {}
        let cleared = await policy.snapshot()
        XCTAssertNil(cleared.encryptedFlowDatabasePath)
    }

    func testNetworkRuleChangesStayWithinEachProfileAfterReload() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("policy.json")
        let writer = SecurityPolicyEngine(
            fileURL: url, administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )
        try await writer.setDisposition(.deny, for: .networkConfiguration, in: .secure)
        try await writer.setDisposition(.allow, for: .networkConfiguration, in: .testing)
        try await writer.setDisposition(.ask, for: .networkConfiguration, in: .custom)

        let cases: [(SecurityProfile, SecurityPolicyDecision)] = [
            (.testing, .allowedByPolicy), (.custom, .approvalRequired), (.secure, .denied)
        ]
        for (profile, expected) in cases {
            try await writer.setActiveProfile(profile)
            let reader = SecurityPolicyEngine(fileURL: url)
            let decision = try await reader.evaluate(.networkConfiguration, scope: "proxy regular 127.0.0.1:8080")
            XCTAssertEqual(decision, expected)
            let snapshot = await reader.snapshot()
            XCTAssertEqual(snapshot.activeProfile, profile)
            XCTAssertEqual(snapshot.auditEvents.last { $0.kind == .profileChanged }?.profile, profile)
        }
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

    func testGroupedRequirementsDoNotConsumeSingleUseApprovalUntilAllAreAllowed() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true))
        let scope = "127.0.0.1:8080"
        let expiry = Date().addingTimeInterval(60)
        try await policy.setDisposition(.ask, for: .tlsDecryption, in: .secure)
        try await policy.setDisposition(.ask, for: .networkSharing, in: .secure)
        let tlsApproval = try await policy.grantApproval(
            for: .tlsDecryption,
            scope: scope,
            expiresAt: expiry,
            oneShot: true
        )

        do {
            try await policy.requireAll([
                SecurityPolicyRequirement(.tlsDecryption, scope: scope),
                SecurityPolicyRequirement(.networkSharing, scope: scope)
            ])
            XCTFail("A group must stop while any operation still requires approval.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .networkSharing, scope: scope))
        }
        let afterBlockedGroup = await policy.snapshot()
        XCTAssertTrue(afterBlockedGroup.approvals.contains { $0.id == tlsApproval.id })

        let sharingApproval = try await policy.grantApproval(
            for: .networkSharing,
            scope: scope,
            expiresAt: expiry,
            oneShot: true
        )
        try await policy.requireAll([
            SecurityPolicyRequirement(.tlsDecryption, scope: scope),
            SecurityPolicyRequirement(.networkSharing, scope: scope)
        ])

        let snapshot = await policy.snapshot()
        XCTAssertFalse(snapshot.approvals.contains { $0.id == tlsApproval.id || $0.id == sharingApproval.id })
        let finalDecisions = snapshot.auditEvents.suffix(2)
        XCTAssertEqual(finalDecisions.map(\.operation), [.tlsDecryption, .networkSharing])
        XCTAssertEqual(finalDecisions.map(\.approvalID), [tlsApproval.id, sharingApproval.id])
        XCTAssertTrue(finalDecisions.allSatisfy { $0.outcome == .allowed })
        do {
            try await policy.requireAll([SecurityPolicyRequirement(.tlsDecryption, scope: scope)])
            XCTFail("Consumed grant accepted")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .tlsDecryption, scope: scope))
        }
        print("A03-14 held", afterBlockedGroup.approvals.count, "decisions", finalDecisions.count, "remaining", snapshot.approvals.count)
    }

    func testWallClockApprovalAndConsumption() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true))
        let scope = "uat-a1"
        try await policy.setDisposition(.ask, for: .externalMCPCall, in: .secure)
        let item = SecurityPolicyRequirement(.externalMCPCall, scope: scope)
        let expiry = Date().addingTimeInterval(2)
        try await policy.grantApproval(for: .externalMCPCall, scope: scope, expiresAt: expiry)
        try await policy.requireAll([item])
        try await Task.sleep(for: .milliseconds(2200))
        XCTAssertGreaterThan(Date(), expiry)
        do { try await policy.requireAll([item]); XCTFail("Expired grant reused") }
        catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .externalMCPCall, scope: scope))
        }
        print("A03-09 allowed then refused after expiry by", Date().timeIntervalSince(expiry))
    }

    func testGroupedRequirementsDenyConflictingScopesForOneOperation() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true))
        do {
            try await policy.requireAll([
                SecurityPolicyRequirement(.packetCapture, scope: "en7"),
                SecurityPolicyRequirement(.packetCapture, scope: "en8")
            ])
            XCTFail("Conflicting scopes for the same grouped operation must fail closed.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .operationDenied(operation: .packetCapture, scope: "en8"))
        }
    }

    func testApprovalRechecksDenyAfterAdministratorPrompt() async throws {
        struct ChangingAuthorizer: SecurityPolicyAdminAuthorizing {
            let settings: SecurityPolicyEngine

            func authorizePolicyChange() async -> Bool {
                do {
                    try await settings.setDisposition(.deny, for: .approveOperation, in: .secure)
                    return true
                } catch {
                    return false
                }
            }
        }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("policy.json")
        let settings = SecurityPolicyEngine(fileURL: file, administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true))
        let api = SecurityPolicyEngine(fileURL: file, administratorAuthorizer: ChangingAuthorizer(settings: settings))
        do {
            try await api.grantApproval(for: .manageCertificates, scope: "original", expiresAt: Date().addingTimeInterval(600))
            XCTFail("A concurrent Deny must prevent saving the grant")
        } catch {
            XCTAssertEqual(error as? SecurityPolicyError, .operationDenied(operation: .approveOperation, scope: "approveOperation"))
        }
        let snapshot = await settings.snapshot()
        XCTAssertTrue(snapshot.approvals.isEmpty)
    }

    func testApprovalDenyBlocksGrantsAndEditsAcrossEnginesButPermitsRevocation() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("policy.json")
        let admin = FixedAdminAuthorizer(grantsAuthorization: true)
        let settings = SecurityPolicyEngine(fileURL: file, administratorAuthorizer: admin)
        let api = SecurityPolicyEngine(fileURL: file, administratorAuthorizer: admin)
        let expiry = Date().addingTimeInterval(600)
        let original = try await api.grantApproval(for: .manageCertificates, scope: "original", expiresAt: expiry)
        try await settings.setDisposition(.deny, for: .approveOperation, in: .secure)
        let denied = SecurityPolicyError.operationDenied(operation: .approveOperation, scope: "approveOperation")
        do {
            try await api.grantApproval(for: .manageCertificates, scope: "another", expiresAt: expiry)
            XCTFail("Grant succeeded despite Deny")
        } catch {
            XCTAssertEqual(error as? SecurityPolicyError, denied)
        }
        do {
            try await api.updateApproval(id: original.id, for: .manageCertificates, scope: "edited", expiresAt: expiry, oneShot: false)
            XCTFail("Edit succeeded despite Deny")
        } catch {
            XCTAssertEqual(error as? SecurityPolicyError, denied)
        }
        let snapshot = await settings.snapshot()
        XCTAssertEqual(snapshot.approvals, [original])
        try await api.revokeApproval(id: original.id)
        let revoked = await api.snapshot()
        XCTAssertTrue(revoked.approvals.isEmpty)
        try await settings.setDisposition(.allow, for: .approveOperation, in: .secure)
        try await api.grantApproval(for: .manageCertificates, scope: "another", expiresAt: expiry)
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

    func testAdminCanEditExistingApprovalWithoutAnUnapprovedGap() async throws {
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

        let edited = try await policy.updateApproval(
            id: original.id,
            for: .cloudAITransmission,
            scope: "sensor.local",
            expiresAt: now.addingTimeInterval(120),
            oneShot: true,
            now: now
        )

        XCTAssertEqual(edited.id, original.id)
        XCTAssertEqual(edited.createdAt, original.createdAt)
        XCTAssertEqual(edited.operation, .cloudAITransmission)
        XCTAssertEqual(edited.scope, "sensor.local")
        XCTAssertEqual(edited.expiresAt, now.addingTimeInterval(120))
        XCTAssertTrue(edited.oneShot)
        let snapshot = await policy.snapshot()
        let oldScopeDecision = try await policy.evaluate(.activeScan, scope: "camera.local", now: now)
        let editedScopeDecision = try await policy.evaluate(.cloudAITransmission, scope: "sensor.local", now: now)
        XCTAssertEqual(snapshot.approvals, [edited])
        XCTAssertEqual(oldScopeDecision, .approvalRequired)
        XCTAssertEqual(editedScopeDecision, .allowedByApproval(approvalID: edited.id))

        let approvalRevocation = try XCTUnwrap(snapshot.auditEvents.first {
            $0.kind == .approvalRevoked && $0.approvalID == original.id
        })
        let approvalGrant = try XCTUnwrap(snapshot.auditEvents.last {
            $0.kind == .approvalGranted && $0.approvalID == edited.id
        })
        XCTAssertEqual(approvalRevocation.approvalExpiresAt, original.expiresAt)
        XCTAssertEqual(approvalRevocation.approvalOneShot, original.oneShot)
        XCTAssertEqual(approvalGrant.approvalExpiresAt, edited.expiresAt)
        XCTAssertEqual(approvalGrant.approvalOneShot, edited.oneShot)

        let editEvents = await policy.snapshot().auditEvents.filter {
            $0.approvalID == edited.id && [.approvalGranted, .approvalRevoked].contains($0.kind)
        }
        XCTAssertEqual(Array(editEvents.suffix(2)).map(\.kind), [.approvalRevoked, .approvalGranted])
    }

    func testEditingApprovalRequiresAdministratorAuthorization() async throws {
        let policy = SecurityPolicyEngine(
            fileURL: nil,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: false)
        )
        do {
            try await policy.updateApproval(
                id: "existing-approval-id",
                for: .activeScan,
                scope: "sensor.local",
                expiresAt: Date(timeIntervalSince1970: 2_000_000_100),
                oneShot: true
            )
            XCTFail("An unauthorised caller must not edit an approval.")
        } catch SecurityPolicyError.administratorAuthorizationRequired {
        }
    }

    func testOneShotApprovalCannotBeReplayed() async throws {
        let policy = SecurityPolicyEngine(
            fileURL: nil,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )
        let now = Date(timeIntervalSince1970: 1_999_999_000)
        try await policy.setDisposition(.ask, for: .externalMCPCall, in: .secure)
        let approval = try await policy.grantApproval(
            for: .externalMCPCall,
            scope: "codex.read_file",
            expiresAt: now.addingTimeInterval(30),
            oneShot: true
        )

        let firstUse = try await policy.evaluate(.externalMCPCall, scope: "codex.read_file", now: now)
        let replay = try await policy.evaluate(.externalMCPCall, scope: "codex.read_file", now: now)
        XCTAssertTrue(isAllowedByApproval(firstUse))
        XCTAssertEqual(replay, .approvalRequired)
        let snapshot = await policy.snapshot()
        let approvalUseEvent = try XCTUnwrap(snapshot.auditEvents.first {
            $0.kind == .operationEvaluated && $0.approvalID == approval.id
        })
        XCTAssertEqual(approvalUseEvent.approvalExpiresAt, now.addingTimeInterval(30))
        XCTAssertEqual(approvalUseEvent.approvalOneShot, true)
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

    func testOperationAuditContainsDecisionScopeAndApprovalIDWithoutURLSecrets() async throws {
        let policy = SecurityPolicyEngine(
            fileURL: nil,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )
        let approvalID = "human-approval-42"
        try await policy.setDisposition(.ask, for: .activeScan, in: .secure)
        let decision = try await policy.evaluate(
            .activeScan,
            scope: "https://alice:password@example.test/private?token=secret#fragment",
            now: Date(timeIntervalSince1970: 2_000_000_000),
            operationApproved: true,
            approvalID: approvalID
        )
        XCTAssertEqual(decision, .allowedByApproval(approvalID: approvalID))

        let snapshot = await policy.snapshot()
        let event = try XCTUnwrap(snapshot.auditEvents.last)
        XCTAssertEqual(event.kind, .operationEvaluated)
        XCTAssertEqual(event.operation, .activeScan)
        XCTAssertEqual(event.scope, "https://example.test")
        XCTAssertEqual(event.profile, .secure)
        XCTAssertEqual(event.disposition, .ask)
        XCTAssertEqual(event.outcome, .allowed)
        XCTAssertEqual(event.approvalID, approvalID)
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(snapshot), as: UTF8.self).contains("secret"))
    }

    func testApprovalScopePersistenceOmitsCredentialsPathAndQuery() async throws {
        let policy = SecurityPolicyEngine(
            fileURL: nil,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )
        try await policy.setDisposition(.ask, for: .activeScan, in: .secure)
        let approval = try await policy.grantApproval(
            for: .activeScan,
            scope: "https://alice:password@example.test/private?token=secret",
            expiresAt: Date().addingTimeInterval(60)
        )

        XCTAssertEqual(approval.scope, "https://example.test")
        let encoded = String(decoding: try JSONEncoder().encode(await policy.snapshot()), as: UTF8.self)
        XCTAssertFalse(encoded.contains("password"))
        XCTAssertFalse(encoded.contains("secret"))

        let bareAuthority = try await policy.grantApproval(
            for: .activeScan,
            scope: "alice:password@example.test/private?token=secret",
            expiresAt: Date().addingTimeInterval(60)
        )
        XCTAssertEqual(bareAuthority.scope, "example.test")

        let bearerScope = try await policy.grantApproval(
            for: .activeScan,
            scope: "Bearer secret999",
            expiresAt: Date().addingTimeInterval(60)
        )
        let otherBearerScope = try await policy.grantApproval(
            for: .activeScan,
            scope: "Bearer secret998",
            expiresAt: Date().addingTimeInterval(60)
        )
        XCTAssertTrue(bearerScope.scope.hasPrefix("opaque:"))
        XCTAssertFalse(bearerScope.scope.contains("secret999"))
        XCTAssertNotEqual(bearerScope.scope, otherBearerScope.scope)
    }

    func testApprovedOperationAuditUsesTheActualApprovalIdentifier() async throws {
        let policy = SecurityPolicyEngine(
            fileURL: nil,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )
        let now = Date(timeIntervalSince1970: 2_000_000_000)
        try await policy.setDisposition(.ask, for: .activeScan, in: .secure)
        let approval = try await policy.grantApproval(
            for: .activeScan,
            scope: "camera.local",
            expiresAt: now.addingTimeInterval(60),
            oneShot: true,
            now: now
        )

        let decision = try await policy.evaluate(.activeScan, scope: "camera.local", now: now)
        XCTAssertEqual(decision, .allowedByApproval(approvalID: approval.id))
        let snapshot = await policy.snapshot()
        let event = try XCTUnwrap(snapshot.auditEvents.last)
        XCTAssertEqual(event.approvalID, approval.id)
        XCTAssertEqual(event.outcome, .allowed)
    }

    func testAuditRecordsAllowedApprovalRequiredAndDeniedResults() async throws {
        let policy = SecurityPolicyEngine(
            fileURL: nil,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )
        try await policy.setDisposition(.allow, for: .activeScan, in: .secure)
        _ = try await policy.evaluate(.activeScan, scope: "allowed.example")
        try await policy.setDisposition(.ask, for: .activeScan, in: .secure)
        _ = try await policy.evaluate(.activeScan, scope: "approval.example")
        try await policy.setDisposition(.deny, for: .activeScan, in: .secure)
        _ = try await policy.evaluate(.activeScan, scope: "denied.example")

        let events = await policy.snapshot().auditEvents.filter {
            $0.kind == .operationEvaluated && $0.operation == .activeScan
        }
        XCTAssertEqual(events.map(\.outcome), [.allowed, .approvalRequired, .denied])
    }

    func testAdminCanDisableAndReenableOperationAuditLogging() async throws {
        let policy = SecurityPolicyEngine(
            fileURL: nil,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )
        try await policy.setAuditLoggingEnabled(false)
        let disabledSnapshot = await policy.snapshot()
        XCTAssertFalse(disabledSnapshot.auditLoggingEnabled)
        XCTAssertTrue(disabledSnapshot.auditEvents.contains {
            $0.kind == .auditLoggingChanged && $0.auditLoggingEnabled == false
        })
        let eventCountWhileDisabled = disabledSnapshot.auditEvents.count

        _ = try await policy.evaluate(.packetCapture, scope: "en7")
        let stillDisabled = await policy.snapshot()
        XCTAssertEqual(stillDisabled.auditEvents.count, eventCountWhileDisabled)

        try await policy.setAuditLoggingEnabled(true)
        let reenabled = await policy.snapshot()
        XCTAssertTrue(reenabled.auditLoggingEnabled)
        XCTAssertTrue(reenabled.auditEvents.contains {
            $0.kind == .auditLoggingChanged && $0.auditLoggingEnabled == true
        })
        _ = try await policy.evaluate(.packetCapture, scope: "en7")
        let afterReenable = await policy.snapshot()
        XCTAssertTrue(afterReenable.auditEvents.contains {
            $0.kind == .operationEvaluated && $0.operation == .packetCapture
        })
    }

    func testClearingAuditLogRetainsADeletionRecord() async throws {
        let policy = SecurityPolicyEngine(
            fileURL: nil,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )
        try await policy.setActiveProfile(.testing)
        try await policy.clearAuditLog()

        let events = await policy.snapshot().auditEvents
        XCTAssertEqual(events.count, 1)
        XCTAssertEqual(events[0].kind, .auditLogCleared)
    }

    func testLegacyPolicyFileMigratesToAuditSchemaWithoutLosingProfile() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let fileURL = directory.appendingPathComponent("policy.json")
        let rawApprovalScope = "https://alice:password@example.test/private?token=secret"
        let legacyApproval = SecurityPolicyApproval(
            id: "legacy-approval",
            operation: .activeScan,
            scope: rawApprovalScope,
            createdAt: Date(timeIntervalSince1970: 1_999_999_000),
            expiresAt: Date(timeIntervalSince1970: 2_000_000_000),
            oneShot: false
        )
        let encodedSnapshot = try JSONEncoder().encode(
            SecurityPolicySnapshot(activeProfile: .testing, approvals: [legacyApproval])
        )
        var legacyObject = try XCTUnwrap(JSONSerialization.jsonObject(with: encodedSnapshot) as? [String: Any])
        legacyObject["schemaVersion"] = 1
        legacyObject.removeValue(forKey: "auditLoggingEnabled")
        legacyObject.removeValue(forKey: "auditEvents")
        try JSONSerialization.data(withJSONObject: legacyObject).write(to: fileURL)

        let policy = SecurityPolicyEngine(
            fileURL: fileURL,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )
        try await policy.setActiveProfile(.secure)

        let migrated = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: fileURL)) as? [String: Any])
        let current = await policy.snapshot()
        XCTAssertEqual(migrated["schemaVersion"] as? Int, SecurityPolicySnapshot.currentSchemaVersion)
        XCTAssertEqual(current.activeProfile, .secure)
        XCTAssertEqual(current.approvals.first?.scope, "https://example.test")
        XCTAssertNotNil(migrated["auditEvents"])
        XCTAssertEqual(migrated["auditLoggingEnabled"] as? Bool, true)
        XCTAssertFalse(String(decoding: try Data(contentsOf: fileURL), as: UTF8.self).contains("secret"))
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

    func testLinkedPolicyFilesAreRejectedAndPreserved() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let policyURL = directory.appendingPathComponent("policy.json")
        let original = directory.appendingPathComponent("fixture.json")
        let data = try JSONEncoder().encode(SecurityPolicySnapshot(activeProfile: .testing))
        try data.write(to: original)
        let authorizer = FixedAdminAuthorizer(grantsAuthorization: true)

        try FileManager.default.createSymbolicLink(at: policyURL, withDestinationURL: original)
        let linked = SecurityPolicyEngine(fileURL: policyURL, administratorAuthorizer: authorizer)
        let denied = try await linked.evaluate(.packetCapture, scope: "lo0")
        XCTAssertEqual(denied, .denied)
        try await linked.require(.automaticStopAndRecovery, scope: "capture")
        try FileManager.default.removeItem(at: policyURL)

        try FileManager.default.linkItem(at: original, to: policyURL)
        do {
            try await linked.setActiveProfile(.secure)
            XCTFail("A linked policy file must not be replaced.")
        } catch SecurityPolicyError.configurationUnreadable {}
        XCTAssertEqual(try Data(contentsOf: policyURL), data)
        XCTAssertEqual(try Data(contentsOf: original), data)
    }

    func testLinkedPolicyLockDoesNotChangeTheTargetPermissions() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let policyURL = directory.appendingPathComponent("policy.json")
        let unrelated = directory.appendingPathComponent("fixture.txt")
        try Data("fixture".utf8).write(to: unrelated)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: unrelated.path)
        try FileManager.default.linkItem(at: unrelated, to: policyURL.appendingPathExtension("lock"))

        let policy = SecurityPolicyEngine(fileURL: policyURL, administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true))
        do {
            try await policy.require(.packetCapture, scope: "lo0")
            XCTFail("A linked lock must stop regular operations.")
        } catch SecurityPolicyError.configurationUnreadable {}
        try await policy.require(.automaticStopAndRecovery, scope: "capture")
        let attributes = try FileManager.default.attributesOfItem(atPath: unrelated.path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o644)
        XCTAssertFalse(FileManager.default.fileExists(atPath: policyURL.path))
    }

    func testSafeStopRemainsAvailableWhenPolicyStoreCannotBeOpened() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        let policyDirectory = root.appendingPathComponent("Security", isDirectory: true)
        try FileManager.default.createDirectory(at: policyDirectory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let fileURL = policyDirectory.appendingPathComponent("policy.json")
        let policy = SecurityPolicyEngine(
            fileURL: fileURL,
            administratorAuthorizer: FixedAdminAuthorizer(grantsAuthorization: true)
        )

        try FileManager.default.removeItem(at: policyDirectory)
        try Data("blocked directory".utf8).write(to: policyDirectory)

        let stop = try await policy.evaluate(.automaticStopAndRecovery, scope: "capture")
        XCTAssertEqual(stop, .allowedByPolicy)
        do {
            _ = try await policy.evaluate(.packetCapture, scope: "en7")
            XCTFail("A regular operation must fail closed if the policy store cannot be opened.")
        } catch SecurityPolicyError.configurationUnreadable {
        }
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

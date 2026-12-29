import XCTest
@testable import NetworkISPRCore

private struct CaptureServicePolicyAuthorizer: SecurityPolicyAdminAuthorizing {
    func authorizePolicyChange() async -> Bool { true }
}

private actor RoutingBackend: CaptureBackend {
    var starts = 0
    var stops = 0
    var running = false
    var storageLimitMode = PCAPStorageLimitMode.stopAtLimit
    let failure: Bool
    let gate: HelperRPCReply?
    let entered: XCTestExpectation?
    let finishAfterStop: Bool
    init(failure: Bool = false, gate: HelperRPCReply? = nil, entered: XCTestExpectation? = nil, finishAfterStop: Bool = false) {
        self.failure = failure; self.gate = gate; self.entered = entered; self.finishAfterStop = finishAfterStop
    }
    func start(interface: String, directory: URL, authorized: Bool, clientIPv4: String?) async throws {
        starts += 1
        entered?.fulfill()
        if failure { throw HelperClientError.invalidReply }
        if let gate { _ = try await gate.value() }
        running = true
    }
    func stop() async throws { stops += 1; running = false; if finishAfterStop { gate?.resolve(.success(Data())) } else { gate?.resolve(.failure(CancellationError())) } }
    func status() -> CaptureStatus {
        var value = CaptureStatus(); value.isRunning = running; value.packetCount = 42
        return value
    }
    func setStorageLimitMode(_ mode: PCAPStorageLimitMode) { storageLimitMode = mode }
}

final class CaptureServiceTests: XCTestCase {
    private let directory = FileManager.default.temporaryDirectory
    func testEmergencyStopResultsAreAuditedWithoutGrantingAccess() async throws {
        let folder = directory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let url = folder.appendingPathComponent("test.json")
        let policy = SecurityPolicyEngine(fileURL: url, administratorAuthorizer: CaptureServicePolicyAuthorizer())
        let before = await policy.snapshot()
        try await policy.recordEmergencyStop(unconfirmed: true)
        try await policy.recordEmergencyStop(unconfirmed: false)
        let after = await SecurityPolicyEngine(fileURL: url).snapshot()
        XCTAssertEqual(after.auditEvents.suffix(2).compactMap(\.scope), ["emergency-stop.unconfirmed", "emergency-stop.requested"])
        XCTAssertEqual(before.approvals, after.approvals)
        XCTAssertEqual(before.profileRules, after.profileRules)
        let request = UUID()
        for phase in [SecurityPolicyEngine.StopPhase.requested, .stopping, .partial] {
            try await policy.recordStop(id: request, phase: phase, at: Date(),
                targets: phase == .partial ? ["proxy": .succeeded, "capture": .failed, "invalid": .timeout] : [:])
        }
        let saved = await SecurityPolicyEngine(fileURL: url).snapshot()
        let scopes = saved.auditEvents.suffix(3).compactMap(\.scope)
        XCTAssertEqual(scopes.count, 3)
        for (scope, phase) in zip(scopes, ["requested", "stopping", "partial"]) {
            XCTAssertTrue(scope.hasPrefix("emergency-stop.\(request.uuidString).\(phase)."))
        }
        XCTAssertTrue(scopes.last?.hasSuffix("capture=failed.proxy=succeeded") == true)
        print("A04-10 persisted phases", scopes.count, "restricted target names")
        try await policy.setDisposition(.allow, for: .manageAuditLog, in: .secure)
        try await policy.setAuditLoggingEnabled(false)
        let count = await policy.snapshot().auditEvents.count
        try await policy.recordEmergencyStop(unconfirmed: true)
        let disabled = await policy.snapshot()
        XCTAssertEqual(disabled.auditEvents.count, count)
    }

    func testLateStartCompletionCannotReopenCaptureAfterStop() async throws {
        let entered = expectation(description: "slow local start")
        let backend = RoutingBackend(gate: HelperRPCReply(), entered: entered, finishAfterStop: true)
        let service = CaptureService(local: backend, helper: RoutingBackend(), registration: { .notRegistered },
                                     securityPolicy: SecurityPolicyEngine(fileURL: nil))
        let destination = directory
        let start = Task { try await service.start(interface: "lo0", directory: destination, authorized: true) }
        await fulfillment(of: [entered], timeout: 2)
        try await service.stop()
        do { try await start.value; XCTFail() } catch {}
        let status = await service.status()
        XCTAssertFalse(status.isRunning)
    }
    func testCancellingCallerClosesBackendThatFinishesStartLate() async throws {
        let entered = expectation(description: "cancelled local start")
        let gate = HelperRPCReply()
        let backend = RoutingBackend(gate: gate, entered: entered)
        let service = CaptureService(local: backend, helper: RoutingBackend(), registration: { .notRegistered },
                                     securityPolicy: SecurityPolicyEngine(fileURL: nil))
        let destination = directory
        let start = Task { try await service.start(interface: "lo0", directory: destination, authorized: true) }
        await fulfillment(of: [entered], timeout: 2)
        start.cancel()
        gate.resolve(.success(Data()))
        do { try await start.value; XCTFail() } catch {}
        let status = await service.status()
        XCTAssertFalse(status.isRunning)
    }
    func testUnregisteredUnapprovedAndMissingHelpersUseCurrentUserCapture() async throws {
        for registration in [HelperRegistrationStatus.notRegistered, .requiresApproval, .notFound, .unknown] {
            let local = RoutingBackend(), helper = RoutingBackend()
            let service = CaptureService(local: local, helper: helper, registration: { registration },
                                     securityPolicy: SecurityPolicyEngine(fileURL: nil))
            try await service.start(interface: "lo0", directory: directory, authorized: true)
            let localStarts = await local.starts, helperStarts = await helper.starts
            XCTAssertEqual(localStarts, 1); XCTAssertEqual(helperStarts, 0)
            let status = await service.status()
            XCTAssertTrue(status.isRunning); XCTAssertEqual(status.packetCount, 42)
            try await service.stop()
            let stops = await local.stops
            XCTAssertEqual(stops, 1)
        }
    }
    func testEnabledHelperIsSelectedAndFailureDoesNotDowngrade() async throws {
        let local = RoutingBackend(), helper = RoutingBackend(failure: true)
        let policy = try await policyAllowingHelper()
        let service = CaptureService(local: local, helper: helper, registration: { .enabled }, securityPolicy: policy)
        do { try await service.start(interface: "lo0", directory: directory, authorized: true); XCTFail() }
        catch { XCTAssertEqual(error as? HelperClientError, .invalidReply) }
        let localStarts = await local.starts, helperStarts = await helper.starts
        XCTAssertEqual(localStarts, 0); XCTAssertEqual(helperStarts, 1)
        try await service.stop()
    }

    func testHelperApprovalIsRequiredAndGroupedWithCaptureApproval() async throws {
        let local = RoutingBackend(), helper = RoutingBackend()
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: CaptureServicePolicyAuthorizer())
        let service = CaptureService(local: local, helper: helper, registration: { .enabled }, securityPolicy: policy)
        let interface = "en7"
        let expiry = Date().addingTimeInterval(60)
        try await policy.setDisposition(.ask, for: .packetCapture, in: .secure)
        let captureApproval = try await policy.grantApproval(
            for: .packetCapture, scope: interface, expiresAt: expiry, oneShot: true
        )

        do {
            try await service.start(interface: interface, directory: directory, authorized: true)
            XCTFail("A registered helper still needs policy approval.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .usePrivilegedHelper, scope: interface))
        }
        let afterAsk = await policy.snapshot()
        XCTAssertTrue(afterAsk.approvals.contains { $0.id == captureApproval.id })
        let startsBeforeApproval = await helper.starts
        XCTAssertEqual(startsBeforeApproval, 0)

        let helperApproval = try await policy.grantApproval(
            for: .usePrivilegedHelper, scope: interface, expiresAt: expiry, oneShot: true
        )
        try await policy.setDisposition(.deny, for: .usePrivilegedHelper, in: .secure)
        do {
            try await service.start(interface: interface, directory: directory, authorized: true)
            XCTFail("Deny must override a helper approval.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .operationDenied(operation: .usePrivilegedHelper, scope: interface))
        }
        let afterDeny = await policy.snapshot()
        XCTAssertTrue(afterDeny.approvals.contains { $0.id == captureApproval.id })
        XCTAssertTrue(afterDeny.approvals.contains { $0.id == helperApproval.id })
        let startsAfterDeny = await helper.starts
        XCTAssertEqual(startsAfterDeny, 0)

        try await policy.setDisposition(.ask, for: .usePrivilegedHelper, in: .secure)
        try await service.start(interface: interface, directory: directory, authorized: true)
        let afterStart = await policy.snapshot()
        XCTAssertTrue(afterStart.approvals.isEmpty)
        let localStarts = await local.starts, helperStarts = await helper.starts
        XCTAssertEqual(localStarts, 0)
        XCTAssertEqual(helperStarts, 1)

        try await policy.setDisposition(.deny, for: .usePrivilegedHelper, in: .secure)
        try await service.stop()
        let status = await service.status()
        XCTAssertFalse(status.isRunning)
    }
    func testNoPermissionContactsNeitherBackend() async {
        let local = RoutingBackend(), helper = RoutingBackend()
        let service = CaptureService(local: local, helper: helper, registration: { .enabled },
                                     securityPolicy: SecurityPolicyEngine(fileURL: nil))
        do { try await service.start(interface: "lo0", directory: directory, authorized: false); XCTFail() } catch {}
        let localStarts = await local.starts, helperStarts = await helper.starts
        XCTAssertEqual(localStarts, 0); XCTAssertEqual(helperStarts, 0)
    }
    func testTrafficAnalysisAskAndDenyPreventCaptureBackendStart() async throws {
        for (disposition, expectedOutcome) in [
            (SecurityDisposition.ask, SecurityPolicyAuditOutcome.approvalRequired),
            (.deny, .denied)
        ] {
            let local = RoutingBackend(), helper = RoutingBackend()
            let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: CaptureServicePolicyAuthorizer())
            try await policy.setDisposition(disposition, for: .trafficAnalysis, in: .secure)
            let service = CaptureService(
                local: local,
                helper: helper,
                registration: { .notRegistered },
                securityPolicy: policy
            )

            do {
                try await service.start(interface: "en7", directory: directory, authorized: true)
                XCTFail("Traffic analysis must be authorized before a capture backend starts.")
            } catch let error as SecurityPolicyError {
                switch (disposition, error) {
                case (.ask, .approvalRequired(operation: .trafficAnalysis, scope: "en7")),
                     (.deny, .operationDenied(operation: .trafficAnalysis, scope: "en7")):
                    break
                default:
                    XCTFail("Unexpected policy error: \(error)")
                }
            }

            let localStarts = await local.starts, helperStarts = await helper.starts
            XCTAssertEqual(localStarts, 0)
            XCTAssertEqual(helperStarts, 0)
            let decision = await policy.snapshot().auditEvents.last(where: { $0.operation == .trafficAnalysis })
            XCTAssertEqual(decision?.outcome, expectedOutcome)
        }
    }
    func testDeniedInterfaceSelectionPreventsCaptureBackendStart() async throws {
        let local = RoutingBackend(), helper = RoutingBackend()
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: CaptureServicePolicyAuthorizer())
        try await policy.setDisposition(.deny, for: .selectNetworkInterface, in: .secure)
        let service = CaptureService(
            local: local,
            helper: helper,
            registration: { .notRegistered },
            securityPolicy: policy
        )

        do {
            try await service.start(interface: "en7", directory: directory, authorized: true)
            XCTFail("A denied interface selection must not start packet capture.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .operationDenied(operation: .selectNetworkInterface, scope: "en7"))
        }
        let localStarts = await local.starts, helperStarts = await helper.starts
        XCTAssertEqual(localStarts, 0)
        XCTAssertEqual(helperStarts, 0)
    }
    func testRunningCaptureStopsOnPolicyDenyWithOnlyTheSelectedBackendStopped() async throws {
        for usesHelper in [false, true] {
            let local = RoutingBackend(), helper = RoutingBackend()
            let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: CaptureServicePolicyAuthorizer())
            let service = CaptureService(local: local, helper: helper, registration: {
                usesHelper ? .enabled : .notRegistered
            }, securityPolicy: policy)
            let operation: SecurityOperation = usesHelper ? .usePrivilegedHelper : .packetCapture
            try await policy.setDisposition(.ask, for: operation, in: .secure)
            try await policy.grantApproval(for: operation, scope: "lo0", expiresAt: Date().addingTimeInterval(60), oneShot: true)
            try await service.start(interface: "lo0", directory: directory, authorized: true)

            do {
                try await service.start(interface: "lo0", directory: directory, authorized: true)
                XCTFail("A duplicate start must not replace the active capture.")
            } catch HelperClientError.busy {}

            try await Task.sleep(for: .milliseconds(1200))
            let allowed = await service.status()
            XCTAssertTrue(allowed.isRunning)
            XCTAssertNil(allowed.failure)
            try await policy.setDisposition(.deny, for: operation, in: .secure)
            for _ in 0..<60 {
                if await service.status().isRunning == false { break }
                try await Task.sleep(for: .milliseconds(50))
            }
            let stopped = await service.status()
            XCTAssertFalse(stopped.isRunning)
            XCTAssertEqual(stopped.failure, Localization.current.text(
                "Capture stopped because the security policy denied an active operation."))
            let localStops = await local.stops, helperStops = await helper.stops
            XCTAssertEqual(localStops, usesHelper ? 0 : 1)
            XCTAssertEqual(helperStops, usesHelper ? 1 : 0)
            if stopped.isRunning { try await service.stop() }
        }
    }

    func testStorageLimitModeIsSentToBothCaptureBackends() async {
        let local = RoutingBackend(), helper = RoutingBackend()
        let service = CaptureService(local: local, helper: helper, registration: { .notRegistered },
                                     securityPolicy: SecurityPolicyEngine(fileURL: nil))

        await service.setStorageLimitMode(.ringBufferOverwrite)

        let localMode = await local.storageLimitMode
        let helperMode = await helper.storageLimitMode
        XCTAssertEqual(localMode, .ringBufferOverwrite)
        XCTAssertEqual(helperMode, .ringBufferOverwrite)
    }
    func testStoppingPendingStartJoinsCleanupAndDoesNotResurrectCapture() async throws {
        let entered = expectation(description: "start entered")
        let local = RoutingBackend(), helper = RoutingBackend(gate: HelperRPCReply(), entered: entered)
        let policy = try await policyAllowingHelper()
        let service = CaptureService(local: local, helper: helper, registration: { .enabled }, securityPolicy: policy)
        let destination = directory
        let start = Task { try await service.start(interface: "lo0", directory: destination, authorized: true) }
        await fulfillment(of: [entered], timeout: 2)
        async let first: Void = service.stop()
        async let second: Void = service.stop()
        try await first; try await second
        do { try await start.value; XCTFail() } catch {}
        let status = await service.status()
        XCTAssertFalse(status.isRunning)
    }

    private func policyAllowingHelper() async throws -> SecurityPolicyEngine {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: CaptureServicePolicyAuthorizer())
        try await policy.setDisposition(.allow, for: .usePrivilegedHelper, in: .secure)
        return policy
    }
}

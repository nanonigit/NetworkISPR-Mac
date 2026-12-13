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
    func start(interface: String, directory: URL, authorized: Bool) async throws {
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
    func testLateStartCompletionCannotReopenCaptureAfterStop() async throws {
        let entered = expectation(description: "slow local start")
        let backend = RoutingBackend(gate: HelperRPCReply(), entered: entered, finishAfterStop: true)
        let service = CaptureService(local: backend, helper: RoutingBackend(), registration: { .notRegistered })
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
        let service = CaptureService(local: backend, helper: RoutingBackend(), registration: { .notRegistered })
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
            let service = CaptureService(local: local, helper: helper, registration: { registration })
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
        let service = CaptureService(local: local, helper: helper, registration: { .enabled })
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
    func testStorageLimitModeIsSentToBothCaptureBackends() async {
        let local = RoutingBackend(), helper = RoutingBackend()
        let service = CaptureService(local: local, helper: helper, registration: { .notRegistered })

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

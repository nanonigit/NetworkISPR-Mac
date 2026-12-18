import XCTest
import Darwin
@testable import NetworkISPRCore

private struct UplinkProbePolicyTestAuthorizer: SecurityPolicyAdminAuthorizing {
    func authorizePolicyChange() async -> Bool { true }
}

final class UplinkProbeTests: XCTestCase {
    func testSecurePolicyDeniesProbeBeforeDiscoveringAnInterface() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: UplinkProbePolicyTestAuthorizer())

        do {
            _ = try await UplinkProbe.verify(interfaceName: "nisp9999", securityPolicy: policy)
            XCTFail("Secure Mode must deny USB evidence generation before interface discovery or network access.")
        } catch let error as SecurityPolicyError {
            guard case .operationDenied(let operation, let scope) = error else {
                return XCTFail("Expected a policy denial, got \(error)")
            }
            XCTAssertEqual(operation, .generateTestEvidence)
            XCTAssertEqual(scope, "USB uplink HTTPS verification")
        }
    }

    func testTestingProfileAllowsProbePastPolicyToInterfaceValidation() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: UplinkProbePolicyTestAuthorizer())
        try await policy.setActiveProfile(.testing)

        do {
            _ = try await UplinkProbe.verify(interfaceName: "nisp9999", securityPolicy: policy)
            XCTFail("The nonexistent interface must still fail validation.")
        } catch let error as UplinkProbeError {
            guard case .invalidInterface = error else {
                return XCTFail("Expected interface validation after the Testing Mode policy allow.")
            }
        }
    }

    func testUplinkSelectionApprovalMustMatchInterfaceAndPreservesEvidenceApproval() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: UplinkProbePolicyTestAuthorizer())
        try await policy.setDisposition(.ask, for: .generateTestEvidence, in: .secure)
        try await policy.setDisposition(.ask, for: .selectNetworkInterface, in: .secure)
        let expiry = Date().addingTimeInterval(60)
        let evidenceApproval = try await policy.grantApproval(
            for: .generateTestEvidence, scope: "USB uplink HTTPS verification", expiresAt: expiry, oneShot: true
        )
        let interfaceApproval = try await policy.grantApproval(
            for: .selectNetworkInterface, scope: "nisp9998", expiresAt: expiry, oneShot: true
        )

        do {
            _ = try await UplinkProbe.verify(interfaceName: "nisp9999", securityPolicy: policy)
            XCTFail("Approval for a different interface must not permit this probe.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .selectNetworkInterface, scope: "nisp9999"))
        }
        let snapshot = await policy.snapshot()
        XCTAssertTrue(snapshot.approvals.contains { $0.id == evidenceApproval.id })
        XCTAssertTrue(snapshot.approvals.contains { $0.id == interfaceApproval.id })
    }

    func testUSBIsolationBlocksBeforeDiscoveryAndPreservesOtherApprovals() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: UplinkProbePolicyTestAuthorizer())
        let scope = "USB uplink HTTPS verification"
        try await policy.setDisposition(.ask, for: .generateTestEvidence, in: .secure)
        let grant = try await policy.grantApproval(for: .generateTestEvidence, scope: scope,
                                                   expiresAt: Date().addingTimeInterval(60), oneShot: true)
        for rule in [SecurityDisposition.deny, .ask] {
            try await policy.setDisposition(rule, for: .networkIsolation, in: .secure)
            do {
                _ = try await UplinkProbe.verify(interfaceName: "nisp9999", securityPolicy: policy)
                XCTFail("Unexpected probe success")
            } catch let error as SecurityPolicyError {
                XCTAssertEqual(error, rule == .deny
                    ? .operationDenied(operation: .networkIsolation, scope: scope)
                    : .approvalRequired(operation: .networkIsolation, scope: scope))
            }
            let saved = await policy.snapshot()
            XCTAssertTrue(saved.approvals.contains { $0.id == grant.id })
        }
        _ = try await policy.grantApproval(for: .networkIsolation, scope: scope,
                                           expiresAt: Date().addingTimeInterval(60), oneShot: true)
        do {
            _ = try await UplinkProbe.verify(interfaceName: "nisp9999", securityPolicy: policy)
            XCTFail("The synthetic interface must not exist")
        } catch UplinkProbeError.invalidInterface {}
        let saved = await policy.snapshot()
        XCTAssertTrue(saved.approvals.isEmpty)
    }

    func testProcessRunsSystemCurlWithoutNetwork() throws {
        let result = try UplinkProbeProcess().run(arguments: ["--disable", "--version"])
        XCTAssertEqual(result.status, 0)
        XCTAssertTrue(result.output.hasPrefix("curl "))
    }

    func testCancelledProcessDoesNotLaunch() {
        let worker = UplinkProbeProcess()
        worker.cancel()
        XCTAssertThrowsError(try worker.run(arguments: ["--disable", "--version"])) {
            XCTAssertTrue($0 is CancellationError)
        }
    }

    func testCancellationTerminatesInFlightCurlAgainstLocalSilentServer() async throws {
        let listener = socket(AF_INET, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(listener, 0)
        guard listener >= 0 else { return }
        defer { close(listener) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &address) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(listener, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        XCTAssertEqual(bound, 0)
        XCTAssertEqual(listen(listener, 1), 0)
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        XCTAssertEqual(withUnsafeMutablePointer(to: &address) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(listener, $0, &size) }
        }, 0)
        let port = UInt16(bigEndian: address.sin_port)
        let worker = UplinkProbeProcess()
        let task = Task.detached {
            try worker.run(arguments: ["--disable", "--noproxy", "*", "--silent", "--max-time", "10",
                                       "http://127.0.0.1:" + String(port)])
        }
        defer { worker.cancel() }
        var readiness = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
        guard poll(&readiness, 1, 3000) == 1 else {
            worker.cancel()
            _ = try? await task.value
            XCTFail("curl did not connect to the loopback fixture")
            return
        }
        let client = accept(listener, nil, nil)
        guard client >= 0 else { XCTFail("accept failed"); return }
        defer { close(client) }
        let cancelledAt = ContinuousClock.now
        worker.cancel()
        do {
            _ = try await task.value
            XCTFail("Cancelled curl must throw after being reaped")
        } catch { XCTAssertTrue(error is CancellationError) }
        XCTAssertLessThan(cancelledAt.duration(to: .now), .seconds(3),
                          "Cancellation must reap curl before its natural 10-second timeout")
    }

    private func interface(name: String = "en42", addresses: [String] = ["192.0.2.3"], up: Bool = true) -> InterfaceObservation {
        InterfaceObservation(name: name, displayName: "iPhone USB", kind: .ethernet, addresses: addresses,
                             isUp: up, usbHardware: USBHardwareEvidence(vendorID: 0x05ac, productName: "iPhone"))
    }

    func testRequestUsesOnlyFixedHTTPSDestinationAndExplicitInterface() throws {
        let request = try UplinkProbeRequest(interface: interface())
        XCTAssertEqual(request.arguments.first, "--disable")
        XCTAssertTrue(request.arguments.contains("if!en42"))
        XCTAssertTrue(request.arguments.contains("https://www.apple.com/library/test/success.html"))
        XCTAssertFalse(request.arguments.contains("--insecure"))
        XCTAssertFalse(request.arguments.contains("--location"))
        XCTAssertTrue(request.arguments.contains("--noproxy"))
        XCTAssertTrue(request.arguments.contains("--max-time"))
    }

    func testRequestRejectsInactiveIPv6OnlyAndUnsafeNames() {
        for observation in [interface(up: false), interface(addresses: ["fe80::1"]),
                            interface(name: "--help"), interface(name: "en0;touch /tmp/a"), interface(name: ""),
                            interface(addresses: ["169.254.1.1"])] {
            XCTAssertThrowsError(try UplinkProbeRequest(interface: observation))
        }
    }

    func testRequestRejectsUnrelatedHardwareEvenWithIPhoneLabel() {
        let other = InterfaceObservation(name: "en9", displayName: "iPhone USB", kind: .ethernet,
            addresses: ["192.0.2.3"], isUp: true, usbHardware: USBHardwareEvidence(vendorID: 1, productName: "Adapter"))
        XCTAssertThrowsError(try UplinkProbeRequest(interface: other))
    }

    func testSuccessRequiresMatchingSourceTLSAndHTTP() throws {
        let request = try UplinkProbeRequest(interface: interface())
        let date = Date(timeIntervalSince1970: 123)
        let evidence = try request.evaluate(exitStatus: 0, output: "200\n192.0.2.3\n0\n", after: interface(), at: date)
        XCTAssertEqual(evidence.interface.name, "en42")
        XCTAssertEqual(evidence.checkedAt, date)
        XCTAssertTrue(evidence.isCurrent(for: "en42", in: NetworkSnapshot(interfaces: [interface()]), at: date))
    }

    func testExitHTTPOrTLSErrorsAndMalformedOutputCannotPass() throws {
        let request = try UplinkProbeRequest(interface: interface())
        for (status, output) in [(Int32(28), "200\n192.0.2.3\n0\n"), (0, "302\n192.0.2.3\n0\n"),
                                (0, "200\n192.0.2.3\n60\n"), (0, "200\n198.51.100.2\n0\n"),
                                (0, ""), (0, "200\n192.0.2.3\n0\nextra"), (0, "200\n::1\n0\n")] {
            XCTAssertThrowsError(try request.evaluate(exitStatus: status, output: output, after: interface()))
        }
    }

    func testChangedOrRemovedInterfaceCannotPass() throws {
        let request = try UplinkProbeRequest(interface: interface())
        for after in [nil, interface(up: false), interface(addresses: ["192.0.2.4"]), interface(name: "en43")] {
            XCTAssertThrowsError(try request.evaluate(exitStatus: 0, output: "200\n192.0.2.3\n0\n", after: after))
        }
    }

    func testEvidenceAppliesOnlyToSelectedUplinkWhenBothArePresent() throws {
        let date = Date(timeIntervalSince1970: 123)
        let verified = interface()
        let other = interface(name: "en43", addresses: ["192.0.2.4"])
        let snapshot = NetworkSnapshot(interfaces: [verified, other])
        let evidence = try UplinkProbeRequest(interface: verified).evaluate(exitStatus: 0,
            output: "200\n192.0.2.3\n0\n", after: verified, at: date)

        XCTAssertTrue(evidence.isCurrent(for: verified.name, in: snapshot, at: date))
        XCTAssertFalse(evidence.isCurrent(for: other.name, in: snapshot, at: date))
        XCTAssertFalse(evidence.isCurrent(for: "", in: snapshot, at: date))
    }

    func testEvidenceExpiresAndInvalidatesWhenInterfaceChanges() throws {
        let date = Date(timeIntervalSince1970: 123)
        let evidence = try UplinkProbeRequest(interface: interface()).evaluate(exitStatus: 0,
            output: "200\n192.0.2.3\n0\n", after: interface(), at: date)
        XCTAssertFalse(evidence.isCurrent(for: "en42", in: NetworkSnapshot(interfaces: []), at: date))
        XCTAssertFalse(evidence.isCurrent(for: "en42", in: NetworkSnapshot(interfaces: [interface(up: false)]), at: date))
        XCTAssertFalse(evidence.isCurrent(for: "en42", in: NetworkSnapshot(interfaces: [interface()]), at: date.addingTimeInterval(60)))
        XCTAssertFalse(evidence.isCurrent(for: "en42", in: NetworkSnapshot(interfaces: [interface()]), at: date.addingTimeInterval(-1)))
        XCTAssertFalse(NetworkSnapshot(interfaces: [interface()]).gatewayVerified)
    }
}

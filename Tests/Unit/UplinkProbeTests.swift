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
        let isolation = try await policy.grantApproval(for: .networkIsolation, scope: scope,
                                           expiresAt: Date().addingTimeInterval(60), oneShot: true)
        do {
            _ = try await UplinkProbe.verify(interfaceName: "nisp9999", securityPolicy: policy)
            XCTFail("The synthetic interface must not exist")
        } catch UplinkProbeError.invalidInterface {}
        let saved = await policy.snapshot()
        XCTAssertEqual(Set(saved.approvals.map(\.id)), [grant.id, isolation.id])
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

extension UplinkProbeTests {
    @MainActor
    func testSharingHandoffRespectsSavedPolicyAndCurrentSelection() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("policy.json")
        let admin = SecurityPolicyEngine(fileURL: file, administratorAuthorizer: UplinkProbePolicyTestAuthorizer())
        let reader = SecurityPolicyEngine(fileURL: file, administratorAuthorizer: UplinkProbePolicyTestAuthorizer())
        let scope = "Internet Sharing en802 Wi-Fi"
        let grant = try await admin.grantApproval(for: .networkConfiguration, scope: scope,
                                                  expiresAt: Date().addingTimeInterval(60), oneShot: true)
        var opened = 0
        for rule in [SecurityDisposition.deny, .ask] {
            try await admin.setDisposition(rule, for: .networkSharing, in: .secure)
            do {
                try await SharingSetup.perform(uplink: "en802", policy: reader, discover: {
                    XCTFail("Blocked action reached discovery")
                    return NetworkSnapshot(interfaces: [])
                }, currentSelection: { "en802" }, open: { opened += 1 })
                XCTFail("Blocked handoff")
            } catch let error as SecurityPolicyError {
                XCTAssertEqual(error, rule == .deny ? .operationDenied(operation: .networkSharing, scope: scope)
                                                     : .approvalRequired(operation: .networkSharing, scope: scope))
            }
            let snapshot = await admin.snapshot()
            XCTAssertEqual(snapshot.approvals.map(\.id), [grant.id])
        }
        try await admin.setDisposition(.allow, for: .networkSharing, in: .secure)
        for rule in [SecurityDisposition.deny, .ask] {
            try await admin.setDisposition(rule, for: .networkIsolation, in: .secure)
            do {
                try await SharingSetup.openSettings(uplink: "en802", policy: reader,
                                                    currentSelection: { "en802" }, open: { opened += 1 })
                XCTFail("Isolation must be checked before network discovery")
            } catch let error as SecurityPolicyError {
                XCTAssertEqual(error, rule == .deny ? .operationDenied(operation: .networkIsolation, scope: scope)
                                                     : .approvalRequired(operation: .networkIsolation, scope: scope))
            }
            let state = await admin.snapshot()
            XCTAssertEqual(state.approvals.map(\.id), [grant.id])
        }
        _ = try await admin.grantApproval(for: .networkIsolation, scope: scope,
                                          expiresAt: Date().addingTimeInterval(60), oneShot: true)
        let usb = InterfaceObservation(name: "en802", displayName: "iPhone USB", kind: .ethernet, addresses: [], isUp: false)
        let before = await reader.snapshot()
        do {
            try await SharingSetup.perform(uplink: "en802", policy: reader,
                discover: { NetworkSnapshot(interfaces: []) }, currentSelection: { "en802" }, open: { opened += 1 })
            XCTFail("Stale sharing uplink")
        } catch UplinkProbeError.interfaceChanged {}
        let pending = await reader.snapshot()
        XCTAssertEqual(pending.approvals, before.approvals)
        try await SharingSetup.perform(uplink: "en802", policy: reader, discover: { NetworkSnapshot(interfaces: [usb]) },
                                       currentSelection: { "en802" }, open: { opened += 1 })
        try await admin.setActiveProfile(.testing)
        try await admin.setDisposition(.allow, for: .networkConfiguration, in: .testing)
        for selection in ["en803", "en802"] {
            do {
                try await SharingSetup.perform(uplink: "en802", policy: reader, discover: { NetworkSnapshot(interfaces: []) },
                                               currentSelection: { selection }, open: { opened += 1 })
                XCTFail("Changed or absent selection")
            } catch UplinkProbeError.interfaceChanged {}
        }
        XCTAssertEqual(opened, 1)
    }
}

extension UplinkProbeTests {
    func testSharingReturnOnlyReadsWhenAllowed() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: UplinkProbePolicyTestAuthorizer())
        try await policy.setDisposition(.ask, for: .networkSharing, in: .secure)
        let grant = try await policy.grantApproval(for: .networkSharing, scope: "Internet Sharing status",
                                                   expiresAt: Date().addingTimeInterval(120), oneShot: true)
        let skipped = try await SharingSetup.inspectAfterHandoff(uplink: "", policy: policy)
        XCTAssertNil(skipped)
        let saved = await policy.snapshot()
        XCTAssertEqual(saved.approvals.map(\.id), [grant.id])
        let reusable = try await policy.grantApproval(for: .networkSharing, scope: "*",
            expiresAt: Date().addingTimeInterval(120), oneShot: false)
        let reused = try await SharingSetup.inspectAfterHandoff(uplink: "", policy: policy)
        XCTAssertNotNil(reused)
        let after = await policy.snapshot()
        XCTAssertEqual(after.auditEvents.last?.approvalID, reusable.id)
        XCTAssertTrue(after.approvals.contains(grant))
        try await policy.setDisposition(.allow, for: .networkSharing, in: .secure)
        try await policy.setDisposition(.deny, for: .selectNetworkInterface, in: .secure)
        let denied = try await SharingSetup.inspectAfterHandoff(uplink: "nisp9999", policy: policy)
        XCTAssertNil(denied)
        let allowed = try await SharingSetup.inspectAfterHandoff(uplink: "", policy: policy)
        XCTAssertNotNil(allowed)
    }

    func testSharingStatusChecksPolicyBeforeReadingMacInterfaces() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: UplinkProbePolicyTestAuthorizer())
        try await policy.setDisposition(.deny, for: .networkSharing, in: .secure)
        do {
            _ = try await SharingSetup.inspect(uplink: "nisp9999", policy: policy)
            XCTFail("Status read must honor Deny")
        } catch SecurityPolicyError.operationDenied(.networkSharing, "Internet Sharing status") {}
        try await policy.setActiveProfile(.testing)
        let before = Date()
        let observation = try await SharingSetup.inspect(uplink: "", policy: policy)
        XCTAssertGreaterThanOrEqual(observation.observedAt, before)
        XCTAssertTrue(observation.uplinkIPv4Methods.isEmpty)
        let current = try NetworkDiscovery.snapshot()
        XCTAssertTrue(Set(observation.activeBridges).isSubset(of: Set(current.bridgeCandidates.map(\.name))))
    }
}

extension UplinkProbeTests {
    func testDHCPRetryExcludesManualAndMissingConfiguration() {
        XCTAssertFalse(SharingSetup.usesDHCP([:]))
        XCTAssertFalse(SharingSetup.usesDHCP(["ConfigMethod": "Manual"]))
        XCTAssertTrue(SharingSetup.usesDHCP(["ConfigMethod": "DHCP"]))
    }

    @MainActor
    func testUSBRetryChecksPolicyAndCurrentInterfaceBeforeRequest() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: UplinkProbePolicyTestAuthorizer())
        let usb = InterfaceObservation(name: "en802", displayName: "iPhone USB", kind: .ethernet, addresses: [], isUp: false)
        let scope = "USB DHCP " + usb.name
        let grant = try await policy.grantApproval(for: .networkConfiguration, scope: scope,
                                                   expiresAt: Date().addingTimeInterval(60), oneShot: true)
        var retries: [String] = []
        for rule in [SecurityDisposition.deny, .ask] {
            try await policy.setDisposition(rule, for: .networkIsolation, in: .secure)
            do {
                try await SharingSetup.retryDHCP(on: usb, policy: policy, currentSelection: { usb.name }, discover: {
                    XCTFail("Denied before discovery")
                    return NetworkSnapshot(interfaces: [])
                }, request: { retries.append($0) })
                XCTFail("Missing isolation refusal")
            } catch let error as SecurityPolicyError {
                XCTAssertEqual(error, rule == .deny ? .operationDenied(operation: .networkIsolation, scope: scope)
                                                     : .approvalRequired(operation: .networkIsolation, scope: scope))
            }
            let snapshot = await policy.snapshot()
            XCTAssertEqual(snapshot.approvals.map(\.id), [grant.id])
        }
        try await policy.setDisposition(.allow, for: .networkIsolation, in: .secure)
        try await SharingSetup.retryDHCP(on: usb, policy: policy, currentSelection: { usb.name },
                                        discover: { NetworkSnapshot(interfaces: [usb]) }, request: { retries.append($0) })
        let snapshot = await policy.snapshot()
        XCTAssertTrue(snapshot.approvals.isEmpty)
        try await policy.setDisposition(.allow, for: .networkConfiguration, in: .secure)
        do {
            try await SharingSetup.retryDHCP(on: usb, policy: policy, currentSelection: { usb.name },
                                             discover: { NetworkSnapshot(interfaces: []) }, request: { retries.append($0) })
            XCTFail("Stale interface")
        } catch UplinkProbeError.interfaceChanged {}
        XCTAssertEqual(retries, [usb.name])
    }
}

extension UplinkProbeTests {
    @MainActor
    func testUSBRetryConsumesMatchingApprovalIDsOnlyOnce() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: UplinkProbePolicyTestAuthorizer())
        let usb = InterfaceObservation(name: "en802", displayName: "iPhone USB", kind: .ethernet, addresses: [], isUp: false)
        let scope = "USB DHCP " + usb.name
        let operations: [SecurityOperation] = [.selectNetworkInterface, .networkConfiguration, .networkIsolation]
        var ids: [String] = []
        for operation in operations {
            try await policy.setDisposition(.ask, for: operation, in: .secure)
            let grant = try await policy.grantApproval(for: operation,
                scope: operation == .selectNetworkInterface ? usb.name : scope,
                expiresAt: Date().addingTimeInterval(60), oneShot: true)
            ids.append(grant.id)
        }
        var retries: [String] = []
        func retry() async throws {
            try await SharingSetup.retryDHCP(on: usb, policy: policy, currentSelection: { usb.name },
                discover: { NetworkSnapshot(interfaces: [usb]) }, request: { retries.append($0) })
        }
        do {
            try await SharingSetup.retryDHCP(on: usb, policy: policy, currentSelection: { usb.name },
                discover: { NetworkSnapshot(interfaces: []) }, request: { _ in XCTFail("Missing USB") })
            XCTFail("Stale USB")
        } catch UplinkProbeError.interfaceChanged {}
        let pending = await policy.snapshot()
        XCTAssertEqual(Set(pending.approvals.map(\.id)), Set(ids))
        try await retry()
        let result = await policy.snapshot()
        XCTAssertTrue(result.approvals.isEmpty)
        XCTAssertEqual(result.auditEvents.suffix(3).map(\.operation), operations)
        XCTAssertEqual(result.auditEvents.suffix(3).map(\.approvalID), ids)
        do {
            try await retry()
            XCTFail("Reused one-shot approval")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .selectNetworkInterface, scope: usb.name))
        }
        XCTAssertEqual(retries, [usb.name])
    }
}

extension UplinkProbeTests {
    @MainActor
    func testSharingPaneUsesPolicyBeforeOpeningAndFallsBackOnlyOnFailure() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: UplinkProbePolicyTestAuthorizer())
        try await policy.setActiveProfile(.testing)
        var opened: [URL] = []
        func handoff() async throws {
            try await SharingSetup.openSharingPane(uplink: "", policy: policy, currentSelection: { "" }) {
                opened.append($0)
                return true
            }
        }
        try await policy.setDisposition(.deny, for: .networkIsolation, in: .testing)
        do {
            try await handoff()
            XCTFail("Denied handoff opened settings")
        } catch SecurityPolicyError.operationDenied(.networkIsolation, "Internet Sharing") {}
        XCTAssertTrue(opened.isEmpty)
        try await policy.setDisposition(.allow, for: .networkIsolation, in: .testing)
        do {
            try await handoff()
            XCTFail("Unapproved handoff opened settings")
        } catch SecurityPolicyError.approvalRequired(.networkConfiguration, "Internet Sharing") {}
        XCTAssertTrue(opened.isEmpty)
        try await policy.setDisposition(.allow, for: .networkConfiguration, in: .testing)
        try await handoff()
        XCTAssertEqual(opened.map(\.absoluteString), ["x-apple.systempreferences:com.apple.Sharing-Settings.extension"])
        opened.removeAll()
        try SharingSetup.routeToSharing { opened.append($0); return $0.isFileURL }
        XCTAssertEqual(opened.count, 2)
        XCTAssertEqual(opened.last?.path, "/System/Applications/System Settings.app")
        XCTAssertThrowsError(try SharingSetup.routeToSharing { _ in false })
    }
}

extension UplinkProbeTests {
    @MainActor
    func testUSBNetworkSettingsAreIndependentOfSharing() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: UplinkProbePolicyTestAuthorizer())
        let usb = interface()
        var count = 0
        func attempt() async throws {
            try await SharingSetup.perform(uplink: usb.name, policy: policy,
                discover: { NetworkSnapshot(interfaces: [usb]) }, currentSelection: { usb.name },
                usbSettings: true, open: { count += 1 })
        }
        try await policy.setDisposition(.deny, for: .networkSharing, in: .secure)
        try await policy.setDisposition(.allow, for: .networkConfiguration, in: .secure)
        for rule in [SecurityDisposition.ask, .deny, .allow] {
            try await policy.setDisposition(rule, for: .networkIsolation, in: .secure)
            do {
                try await attempt()
                XCTAssertEqual(rule, .allow)
            } catch let error as SecurityPolicyError {
                XCTAssertEqual(error, rule == .ask ? .approvalRequired(operation: .networkIsolation, scope: "USB IPv4 en42")
                    : .operationDenied(operation: .networkIsolation, scope: "USB IPv4 en42"))
            }
        }
        XCTAssertEqual(count, 1)
    }
}

extension UplinkProbeTests {
    func testDHCPConfigurationPreservesUnrelatedKeysAndRollsBackApplyFailure() throws {
        let original: [String: Any] = ["ConfigMethod": "Manual", "Addresses": ["192.0.2.8"],
            "SubnetMasks": ["255.255.255.0"], "Router": "192.0.2.1", "Other": true]
        var writes: [[String: Any]] = []
        try SharingSetup.applyDHCP(original, commit: { writes.append($0); return true }, apply: { true })
        XCTAssertEqual(writes.count, 1)
        XCTAssertEqual(writes.first as NSDictionary?, ["ConfigMethod": "DHCP", "Other": true] as NSDictionary)
        writes.removeAll()
        XCTAssertThrowsError(try SharingSetup.applyDHCP(original, commit: { writes.append($0); return true },
                                                        apply: { writes.count == 2 }))
        XCTAssertEqual(writes.count, 2)
        XCTAssertEqual(writes.last as NSDictionary?, original as NSDictionary)
        try SharingSetup.applyDHCP(["ConfigMethod": "DHCP"], commit: { _ in XCTFail(); return false }, apply: { false })
    }

    @MainActor
    func testDHCPConfigurationCannotUseRetryApproval() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: UplinkProbePolicyTestAuthorizer())
        let usb = interface()
        try await policy.setDisposition(.allow, for: .networkIsolation, in: .secure)
        let grant = try await policy.grantApproval(for: .networkConfiguration, scope: "USB DHCP en42",
            expiresAt: Date().addingTimeInterval(60), oneShot: true)
        do {
            try await SharingSetup.retryDHCP(on: usb, policy: policy, currentSelection: { usb.name },
                discover: { NetworkSnapshot(interfaces: [usb]) }, configure: true, request: { _ in XCTFail() })
            XCTFail()
        } catch SecurityPolicyError.approvalRequired(.networkConfiguration, "USB IPv4 DHCP en42") {}
        let saved = await policy.snapshot()
        XCTAssertEqual(saved.approvals.map(\.id), [grant.id])
    }
}

extension UplinkProbeTests {
    func testUSBTransactionRecoveryAndOwnership() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("record")
        let original: [String: Any] = ["ConfigMethod":"Manual","Router":"192.0.2.1","Other":true]
        var config = original
        var target = "fixture"
        var writes = 0
        func run(_ path: URL, _ apply: () -> Bool) throws {
            try SharingSetup.guardedDHCP(original, service: "fixture", journal: path,
                current: { (target, config) }, commit: { writes += 1; config = $0; return true }, apply: apply)
        }
        try run(file) { true }
        XCTAssertTrue(SharingSetup.usesDHCP(config))
        XCTAssertFalse(try USBChangeRecord.pending(at: file))
        config = original
        XCTAssertThrowsError(try run(file) { writes == 3 })
        XCTAssertEqual(config as NSDictionary, original as NSDictionary)
        XCTAssertEqual(try SecureJSONFileWriter.decodeExisting(USBChangeRecord.self, from: file)?.phase, "restored")
        XCTAssertThrowsError(try run(file) { config["Other"] = false; return false })
        XCTAssertEqual(writes, 4)
        XCTAssertEqual(config["Other"] as? Bool, false)
        XCTAssertTrue(try USBChangeRecord.pending(at: file))
        for _ in 0..<2 { XCTAssertThrowsError(try run(file) { true }) }
        XCTAssertEqual(writes, 4)
        config = original
        XCTAssertThrowsError(try run(dir.appendingPathComponent("mismatch")) { target = "other"; return false })
        XCTAssertEqual(writes, 5)
        target = "fixture"
        config = original
        XCTAssertThrowsError(try run(dir.appendingPathComponent("failed")) { false })
        XCTAssertEqual(writes, 7)
        XCTAssertTrue(try USBChangeRecord.pending(at: dir.appendingPathComponent("failed")))
        try Data("broken".utf8).write(to: file)
        XCTAssertThrowsError(try run(file) { true })
        XCTAssertThrowsError(try run(file.appendingPathComponent("impossible")) { true })
        XCTAssertEqual(writes, 7)
    }
}

extension UplinkProbeTests {
    func testUSBInterruptedRecordBlocksNewTransaction() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("usb.json")
        let original: [String: Any] = ["ConfigMethod":"Manual"]
        var observed = original
        try SharingSetup.guardedDHCP(original, service: "fixture", journal: file, current: {
            ("fixture", observed)
        }, commit: { observed = $0; return true }, apply: { true })
        var interrupted = try XCTUnwrap(SecureJSONFileWriter.decodeExisting(USBChangeRecord.self, from: file))
        interrupted.phase = "applying"
        try interrupted.save(to: file)
        XCTAssertTrue(try USBChangeRecord.pending(at: file))
        XCTAssertThrowsError(try SharingSetup.guardedDHCP(original, service: "fixture", journal: file,
            current: { ("fixture", original) }, commit: { _ in XCTFail(); return true }, apply: { false }))
    }
}

extension UplinkProbeTests {
    func testUSBChangeDuringJournalWriteIsNotOverwritten() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("usb.json")
        let original = ["ConfigMethod": "Manual"]
        var writes = 0
        XCTAssertThrowsError(try SharingSetup.guardedDHCP(original, service: "fixture", journal: file,
            current: {
                let record = try? SecureJSONFileWriter.decodeExisting(USBChangeRecord.self, from: file)
                return ("fixture", record?.phase == "applying" ? ["ConfigMethod":"Manual", "Router":"192.0.2.3"] : original)
            }, commit: { _ in writes += 1; return true }, apply: { true }))
        XCTAssertEqual(writes, 0)
        XCTAssertTrue(try USBChangeRecord.pending(at: file))
    }
}

extension UplinkProbeTests {
    func testUSBRecoveryAuditMatchesTransaction() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: UplinkProbePolicyTestAuthorizer())
        for expected in [USBRecoveryOutcome.restored, .recoveryFailed, .applied] {
            let file = dir.appendingPathComponent(expected.rawValue)
            let original = ["ConfigMethod":"Manual"]
            var config: [String:Any] = original
            var outcomes: [(UUID, USBRecoveryOutcome)] = []
            do {
                try SharingSetup.guardedDHCP(original, service: "test-service", journal: file,
                    current: { ("test-service", config) }, commit: { config = $0; return true },
                    apply: { expected == .applied || (expected == .restored && config["ConfigMethod"] as? String == "Manual") },
                    outcome: { outcomes.append(($0, $1)) })
                XCTAssertEqual(expected, .applied)
            } catch { XCTAssertNotEqual(expected, .applied) }
            XCTAssertEqual(outcomes.map { $0.1 }, expected == .applied ? [.applied] : [.recoveryRequested, .recoveryStarted, expected])
            let (id, result) = try XCTUnwrap(outcomes.last)
            let record = try XCTUnwrap(SecureJSONFileWriter.decodeExisting(USBChangeRecord.self, from: file))
            XCTAssertEqual(id, record.id)
            XCTAssertEqual(result, expected)
            for (transaction, event) in outcomes {
                XCTAssertEqual(transaction, record.id)
                try await policy.recordUSBRecovery(id: transaction, outcome: event)
            }
            let state = await policy.snapshot()
            XCTAssertEqual(state.auditEvents.suffix(outcomes.count).compactMap(\.scope),
                           outcomes.map { "usb-ipv4.\($0.1.rawValue).\(id.uuidString)" })
            print("A05-13", record.phase, "events", outcomes.map { $0.1.rawValue })
            XCTAssertEqual(state.auditEvents.last?.scope, "usb-ipv4.\(expected.rawValue).\(id.uuidString)")
        }
    }
}

extension UplinkProbeTests {
    func testUSBNewPendingJournalDuringPreflightSurvives() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("usb.json")
        let original: [String: Any] = ["ConfigMethod": "Manual"]
        var live = original
        XCTAssertThrowsError(try SharingSetup.guardedDHCP(original, service: "outer", journal: file, current: {
            if !FileManager.default.fileExists(atPath: file.path) {
                do {
                    try SharingSetup.guardedDHCP(original, service: "other", journal: file,
                        current: { ("other", live) }, commit: { live = $0; return true }, apply: { true })
                    var other = try XCTUnwrap(USBChangeRecord.checked(at: file))
                    other.phase = "applying"
                    try other.save(to: file)
                } catch { XCTFail(String(describing: error)) }
            }
            return ("outer", original)
        }, commit: { _ in XCTFail(); return false }, apply: { false }))
        XCTAssertEqual(try USBChangeRecord.checked(at: file)?.service, "other")
        XCTAssertTrue(try USBChangeRecord.pending(at: file))
    }
}

extension UplinkProbeTests {
    func testExternalWriterPreventsRollback() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let journal = dir.appendingPathComponent("record")
        let marker = dir.appendingPathComponent("external")
        let initial = ["ConfigMethod": "Manual"]
        var current: [String: Any] = initial
        var writes = 0
        XCTAssertThrowsError(try SharingSetup.guardedDHCP(initial, service: "fixture", journal: journal,
            current: {
                if FileManager.default.fileExists(atPath: marker.path) {
                    return ("fixture", ["ConfigMethod": "Manual", "Owner": "other"])
                }
                return ("fixture", current)
            }, commit: { current = $0; writes += 1; return true }, apply: {
                let writer = Process()
                writer.executableURL = URL(fileURLWithPath: "/usr/bin/touch")
                writer.arguments = [marker.path]
                do { try writer.run(); writer.waitUntilExit() } catch { XCTFail(); return false }
                return false
            }))
        XCTAssertTrue(FileManager.default.fileExists(atPath: marker.path))
        XCTAssertEqual(writes, 1)
        let record = try XCTUnwrap(USBChangeRecord.checked(at: journal))
        XCTAssertEqual(record.phase, "review")
        print("A05-11 writes including rollback", writes, "phase", record.phase)
    }
}

extension UplinkProbeTests {
    @MainActor
    func testAuditedUSBChangeReopensProductJournal() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let audit = dir.appendingPathComponent("audit.json")
        let engine = SecurityPolicyEngine(fileURL: audit)
        for mode in ["restored", "recoveryFailed", "conflict"] {
            let file = dir.appendingPathComponent(mode)
            let original = ["ConfigMethod":"Manual"]
            var live = original
            var writes = 0
            func attempt() async throws {
                try await SharingSetup.auditedUSBChange(policy: engine) { report in
                    try SharingSetup.guardedDHCP(original, service: "fixture", journal: file,
                        current: { ("fixture", live) }, commit: { next in
                            writes += 1
                            live = next as! [String:String]
                            return true
                        }, apply: {
                            if mode == "conflict" { live = ["ConfigMethod":"External"] }
                            return mode == "restored" && live == original
                        }, outcome: report)
                }
            }
            do { try await attempt(); XCTFail("DHCP application should fail") } catch {}
            let record = try XCTUnwrap(USBChangeRecord.checked(at: file))
            let pending = try USBChangeRecord.pending(at: file)
            XCTAssertEqual(pending, mode != "restored")
            XCTAssertEqual(live, mode == "conflict" ? ["ConfigMethod":"External"] : original)
            if pending {
                let before = writes
                do { try await attempt(); XCTFail("Unexpected replay") } catch {}
                XCTAssertEqual(writes, before)
                XCTAssertEqual(try USBChangeRecord.checked(at: file), record)
            }
            let state = await SecurityPolicyEngine(fileURL: audit).snapshot()
            let phases = state.auditEvents.compactMap(\.scope).filter { $0.hasSuffix(record.id.uuidString) }
            let names = mode == "conflict" ? ["recoveryRequested", mode] : ["recoveryRequested", "recoveryStarted", mode]
            XCTAssertEqual(phases, names.map { "usb-ipv4.\($0).\(record.id.uuidString)" })
            print("A05-13", mode, "pending", pending, "writes", writes, "value", live["ConfigMethod"] ?? "-", phases)
        }
    }
}

import XCTest
@testable import NetworkISPRCore

final class UplinkProbeTests: XCTestCase {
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
        XCTAssertTrue(evidence.isCurrent(in: NetworkSnapshot(interfaces: [interface()]), at: date))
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

    func testEvidenceExpiresAndInvalidatesWhenInterfaceChanges() throws {
        let date = Date(timeIntervalSince1970: 123)
        let evidence = try UplinkProbeRequest(interface: interface()).evaluate(exitStatus: 0,
            output: "200\n192.0.2.3\n0\n", after: interface(), at: date)
        XCTAssertFalse(evidence.isCurrent(in: NetworkSnapshot(interfaces: []), at: date))
        XCTAssertFalse(evidence.isCurrent(in: NetworkSnapshot(interfaces: [interface(up: false)]), at: date))
        XCTAssertFalse(evidence.isCurrent(in: NetworkSnapshot(interfaces: [interface()]), at: date.addingTimeInterval(60)))
        XCTAssertFalse(evidence.isCurrent(in: NetworkSnapshot(interfaces: [interface()]), at: date.addingTimeInterval(-1)))
        XCTAssertFalse(NetworkSnapshot(interfaces: [interface()]).gatewayVerified)
    }
}

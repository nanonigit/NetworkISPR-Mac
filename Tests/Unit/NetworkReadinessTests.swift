import XCTest
@testable import NetworkISPRCore

final class NetworkReadinessTests: XCTestCase {
    func testEmptyAndMalformedAddressesAreNotUsable() {
        let interface = InterfaceObservation(name: "en8", displayName: "USB", kind: .ethernet,
            addresses: ["", "%", "not an address", "0.0.0.0", "127.0.0.1", "::", "::1", "ff02::1"], isUp: true)
        XCTAssertFalse(interface.hasUsableAddress)
    }

    func testInterfaceNamesAreNotAssumed() {
        let usb = InterfaceObservation(name: "en17", displayName: "iPhone USB", kind: .ethernet,
                                       addresses: ["172.20.10.2"], isUp: true)
        let wifi = InterfaceObservation(name: "en9", displayName: "Wi-Fi", kind: .wifi,
                                        addresses: [], isUp: true)
        let result = NetworkSnapshot(interfaces: [usb, wifi])
        XCTAssertEqual(result.iPhoneCandidates.map(\.name), ["en17"])
        XCTAssertEqual(result.wifiInterfaces.map(\.name), ["en9"])
    }

    func testUSBLabelDoesNotProveInternetConnectivity() {
        let usb = InterfaceObservation(name: "en17", displayName: "iPhone USB", kind: .ethernet,
                                       addresses: ["172.20.10.2"], isUp: true)
        XCTAssertFalse(NetworkSnapshot(interfaces: [usb]).gatewayVerified)
    }

    func testArbitraryBridgeDoesNotProveInternetSharing() {
        let bridge = InterfaceObservation(name: "bridge7", displayName: "Thunderbolt Bridge", kind: .bridge,
                                          addresses: ["192.168.9.1"], isUp: true)
        let snapshot = NetworkSnapshot(interfaces: [bridge])
        XCTAssertEqual(snapshot.bridgeCandidates.count, 1)
        XCTAssertFalse(snapshot.gatewayVerified)
    }

    func testGatewayReadinessDistinguishesFreshUSBEvidenceFromOperatorConfirmations() {
        let usb = InterfaceObservation(name: "en17", displayName: "iPhone USB", kind: .ethernet,
                                       addresses: ["192.0.2.4"], isUp: true)
        let wifi = InterfaceObservation(name: "en9", displayName: "Wi-Fi", kind: .wifi,
                                        addresses: [], isUp: true)
        let now = Date(timeIntervalSince1970: 100)
        let evidence = UplinkProbeEvidence(interface: usb, checkedAt: now)
        let snapshot = NetworkSnapshot(interfaces: [usb, wifi])
        let ready = GatewayReadiness(snapshot: snapshot, selectedUplink: usb.name, evidence: evidence,
                                     sharingConfirmed: true, clientConfirmed: true, now: now)
        XCTAssertEqual(ready.uplink, .verified)
        XCTAssertTrue(ready.sharingConfirmedByOperator)
        XCTAssertTrue(ready.clientConfirmedByOperator)
        XCTAssertFalse(snapshot.gatewayVerified)

        let expired = GatewayReadiness(snapshot: snapshot, selectedUplink: usb.name, evidence: evidence,
                                       sharingConfirmed: false, clientConfirmed: true, now: now.addingTimeInterval(60))
        XCTAssertEqual(expired.uplink, .readyForTest)
        XCTAssertFalse(expired.sharingConfirmedByOperator)
        XCTAssertFalse(expired.clientConfirmedByOperator)
    }

    func testGatewayReadinessRejectsUnselectedAndIPv6OnlyUplinks() {
        let usb = InterfaceObservation(name: "en17", displayName: "iPhone USB", kind: .ethernet,
                                       addresses: ["2001:db8::4"], isUp: true)
        let snapshot = NetworkSnapshot(interfaces: [usb])
        let unselected = GatewayReadiness(snapshot: snapshot, selectedUplink: "", evidence: nil,
                                          sharingConfirmed: true, clientConfirmed: true)
        XCTAssertEqual(unselected.uplink, .noSelection)
        XCTAssertFalse(unselected.clientConfirmedByOperator)

        let unavailable = GatewayReadiness(snapshot: snapshot, selectedUplink: usb.name, evidence: nil,
                                           sharingConfirmed: true, clientConfirmed: true)
        XCTAssertEqual(unavailable.uplink, .unavailable)
        XCTAssertFalse(unavailable.sharingConfirmedByOperator)
        XCTAssertFalse(unavailable.clientConfirmedByOperator)
    }

    func testDownAndUnaddressedUSBIsNotReady() {
        let usb = InterfaceObservation(name: "en31", displayName: "iPhone USB", kind: .ethernet,
                                       addresses: [], isUp: false)
        XCTAssertFalse(usb.hasUsableAddress)
    }

    func testLinkLocalAddressDoesNotProveUsableUpstream() {
        let linkLocal = InterfaceObservation(name: "en8", displayName: "iPhone USB", kind: .ethernet,
                                             addresses: ["169.254.2.1", "fe80::1%en8"], isUp: true)
        XCTAssertFalse(linkLocal.hasUsableAddress)
    }

    func testServiceAliasAloneCannotClassifyWifiAsUSB() {
        let wifi = InterfaceObservation(name: "en9", displayName: "iPhone USB", kind: .wifi,
                                        addresses: ["192.168.1.10"], isUp: true)
        XCTAssertTrue(NetworkSnapshot(interfaces: [wifi]).iPhoneCandidates.isEmpty)
    }
}

extension NetworkReadinessTests {
    func testSharedNetworkNeedsUniqueUSBAndMatchingClient() {
        func usb(_ name: String) -> InterfaceObservation {
            .init(name: name, displayName: "iPhone USB", kind: .ethernet, addresses: ["192.0.2.2"], isUp: true)
        }
        let bridge = InterfaceObservation(name: "bridge8", displayName: "LAN", kind: .bridge,
            addresses: ["10.1.2.65"], isUp: true, ipv4Masks: ["10.1.2.65": 0xffffffc0])
        let snapshot = NetworkSnapshot(interfaces: [usb("en17"), bridge])
        XCTAssertEqual(snapshot.uniqueUSB, "en17")
        XCTAssertNil(NetworkSnapshot(interfaces: [usb("en17"), usb("en18")]).uniqueUSB)
        XCTAssertEqual(snapshot.clientBridge("10.1.2.66"), "bridge8")
        for ip in ["", "10.1.2.64", "10.1.2.65", "10.1.2.127", "10.1.2.128", "10.1.2.66X"] {
            XCTAssertNil(snapshot.clientBridge(ip))
        }
        XCTAssertNil(NetworkSnapshot(interfaces: [bridge, bridge]).clientBridge("10.1.2.66"))
    }
}

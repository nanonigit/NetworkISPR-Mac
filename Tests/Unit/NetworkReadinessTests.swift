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

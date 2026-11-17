import XCTest
@testable import NetworkISPRCore

final class USBHardwareEvidenceTests: XCTestCase {
    func testKnownOtherUSBVendorSuppressesMisleadingServiceLabel() {
        let interface = InterfaceObservation(name: "en27", displayName: "iPhone USB", kind: .ethernet,
            addresses: [], isUp: true, usbHardware: USBHardwareEvidence(vendorID: 0x1234, productName: "USB Ethernet"))
        XCTAssertTrue(NetworkSnapshot(interfaces: [interface]).iPhoneCandidates.isEmpty)
    }

    func testAppleUSBWithoutProductStringCanStillUseAnExplicitServiceHint() {
        let interface = InterfaceObservation(name: "en27", displayName: "iPhone USB", kind: .ethernet,
            addresses: [], isUp: true, usbHardware: USBHardwareEvidence(vendorID: 0x05ac, productName: ""))
        XCTAssertEqual(NetworkSnapshot(interfaces: [interface]).iPhoneCandidates.count, 1)
    }

    func testRenamedServiceStillFindsAppleMobileUSBByHardwareHint() {
        let evidence = USBHardwareEvidence(vendorID: 0x05ac, productName: "iPhone")
        let interface = InterfaceObservation(name: "en27", displayName: "検証用回線", kind: .ethernet,
            addresses: ["172.20.10.2"], isUp: true, usbHardware: evidence)
        let snapshot = NetworkSnapshot(interfaces: [interface])
        XCTAssertEqual(snapshot.iPhoneCandidates.map(\.name), ["en27"])
        XCTAssertFalse(snapshot.gatewayVerified)
    }

    func testOtherVendorsAndOtherAppleProductsAreNotMobileUSBHints() {
        XCTAssertFalse(USBHardwareEvidence(vendorID: 0x1234, productName: "iPhone").isAppleMobileDeviceHint)
        XCTAssertFalse(USBHardwareEvidence(vendorID: 0x05ac, productName: "USB Ethernet Adapter").isAppleMobileDeviceHint)
        XCTAssertFalse(USBHardwareEvidence(vendorID: 0x05ac, productName: "").isAppleMobileDeviceHint)
        XCTAssertTrue(USBHardwareEvidence(vendorID: 0x05ac, productName: "iPad").isAppleMobileDeviceHint)
    }

    func testUSBHintDoesNotOverrideWifiClassification() {
        let interface = InterfaceObservation(name: "en42", displayName: "renamed", kind: .wifi,
            addresses: [], isUp: true, usbHardware: USBHardwareEvidence(vendorID: 0x05ac, productName: "iPhone"))
        XCTAssertTrue(NetworkSnapshot(interfaces: [interface]).iPhoneCandidates.isEmpty)
    }

    func testLegacyServiceNameHintIsRetainedWhenHardwareIsUnavailable() {
        let interface = InterfaceObservation(name: "en99", displayName: "iPhone USB", kind: .ethernet,
            addresses: [], isUp: false)
        XCTAssertNil(interface.usbHardware)
        XCTAssertEqual(NetworkSnapshot(interfaces: [interface]).iPhoneCandidates.count, 1)
    }

    func testEvidenceRoundTripContainsOnlySelectedUSBProperties() throws {
        let interface = InterfaceObservation(name: "en27", displayName: "test", kind: .ethernet,
            addresses: [], isUp: false, usbHardware: USBHardwareEvidence(vendorID: 0x05ac, productName: "iPhone"))
        let encoder = JSONEncoder()
        let data = try encoder.encode(interface)
        XCTAssertEqual(try JSONDecoder().decode(InterfaceObservation.self, from: data), interface)
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertFalse(text.contains("serial"))
        XCTAssertFalse(text.contains("UDID"))
        XCTAssertTrue(text.contains("productName"))
    }

    func testLiveRegistryEnumerationDoesNotAssociateUSBWithUnrelatedInterfaceNames() throws {
        let registry = USBRegistryDiscovery.snapshot()
        let current = try NetworkDiscovery.snapshot()
        for name in registry.interfaces.keys {
            XCTAssertTrue(current.interfaces.contains { $0.name == name })
        }
    }
}

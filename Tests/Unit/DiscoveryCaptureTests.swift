import XCTest
@testable import NetworkISPRCore

@MainActor
final class DiscoveryCaptureTests: XCTestCase {
    func testDiscoveryIgnoresOnlyObservationTime() {
        let first = NetworkSnapshot(interfaces: [], observedAt: .distantPast)
        XCTAssertTrue(first.hasSameNetwork(as: NetworkSnapshot(interfaces: [], observedAt: .distantFuture)))
        XCTAssertFalse(first.hasSameNetwork(as: NetworkSnapshot(interfaces: [], primaryIPv4Router: "192.0.2.1")))
        XCTAssertFalse(first.hasSameNetwork(as: NetworkSnapshot(interfaces: [], primaryIPv4Interface: "test")))
        XCTAssertFalse(first.hasSameNetwork(as: NetworkSnapshot(interfaces: [], warnings: ["changed"])))
    }

    func testCaptureStatusDetectsChangesWithoutNewPackets() {
        let idle = CaptureStatus()
        var updated = idle
        XCTAssertEqual(updated, idle)
        updated.kernelDrops = 0
        XCTAssertNotEqual(updated, idle)
        updated = idle
        updated.warning = "disk"
        XCTAssertNotEqual(updated, idle)
        updated = idle
        updated.isRunning = true
        XCTAssertNotEqual(updated, idle)
    }

    func testLiveDiscoveryReturnsUniqueCurrentInterfaces() throws {
        let snapshot = try NetworkDiscovery.snapshot()
        XCTAssertFalse(snapshot.interfaces.isEmpty)
        XCTAssertEqual(snapshot.interfaces.count, Set(snapshot.interfaces.map(\.name)).count)
        XCTAssertTrue(snapshot.interfaces.contains { $0.kind == .loopback })
        XCTAssertFalse(snapshot.gatewayVerified)
    }

    func testStopIsIdempotentAndDoesNotClaimSharingWasChanged() async throws {
        let engine = CaptureEngine()
        try await engine.stop()
        try await engine.stop()
        let status = await engine.status()
        XCTAssertFalse(status.isRunning)
        XCTAssertEqual(status.packetCount, 0)
    }

    func testStartRejectsInterfaceThatDoesNotExistWithoutCreatingFiles() async throws {
        let engine = CaptureEngine()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        do {
            try await engine.start(interface: "not-an-interface", directory: directory, authorized: true)
            XCTFail("Unknown interface must be rejected")
        } catch {
            XCTAssertFalse(FileManager.default.fileExists(atPath: directory.path))
        }
    }

    func testCaptureRequiresExplicitScopeConfirmation() async throws {
        let engine = CaptureEngine()
        do {
            try await engine.start(interface: "lo0", directory: FileManager.default.temporaryDirectory, authorized: false)
            XCTFail("Capture must require scope confirmation")
        } catch {
            XCTAssertEqual(error.localizedDescription, Localization.current.text("管理権限または検証許可のある対象であることを確認してください。"))
        }
    }
}

extension DiscoveryCaptureTests {
    func testCaptureSelectionInvalidatesReusedInterfaceNameButAllowsAddressRenewal() {
        let phone = USBHardwareEvidence(vendorID: 0x05ac, productName: "iPhone")
        let selected = InterfaceObservation(name: "en42", displayName: "USB", kind: .ethernet,
                                            addresses: ["192.0.2.2"], isUp: true, usbHardware: phone)
        func matches(_ kind: InterfaceKind, _ hardware: USBHardwareEvidence?, _ label: String = "USB") -> Bool {
            let updated = InterfaceObservation(name: "en42", displayName: label, kind: kind,
                                               addresses: ["192.0.2.3"], isUp: true, usbHardware: hardware)
            return NetworkSnapshot(interfaces: [updated]).stillContainsCaptureInterface(selected)
        }
        XCTAssertTrue(matches(.ethernet, phone))
        XCTAssertFalse(matches(.wifi, phone))
        XCTAssertFalse(matches(.ethernet, nil))
        XCTAssertFalse(matches(.ethernet, phone, "Other service"))
        XCTAssertFalse(NetworkSnapshot(interfaces: []).stillContainsCaptureInterface(selected))
    }
}

extension DiscoveryCaptureTests {
    func testResumePreferencesAndInvalidateChangedRoute() throws {
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let prefs = UIPreferences(defaults: defaults)
        prefs.setupStep = 2
        prefs.operatingModeName = "Gateway Only"
        let restored = UIPreferences(defaults: try XCTUnwrap(UserDefaults(suiteName: suite)))
        XCTAssertEqual(restored.setupStep, 2)
        XCTAssertEqual(restored.operatingModeName, "Gateway Only")
        prefs.setupStep = 40
        XCTAssertEqual(restored.setupStep, 0)

        func path(_ ip: String, _ router: String, _ name: String = "bridge-test") -> NetworkSnapshot {
            NetworkSnapshot(interfaces: [.init(name: name, displayName: "Test", kind: .bridge,
                addresses: [ip], isUp: true)], primaryIPv4Router: router)
        }
        let original = path("192.0.2.2", "192.0.2.1")
        XCTAssertTrue(original.hasSameSharingPath(as: path("192.0.2.2", "192.0.2.1")))
        XCTAssertFalse(original.hasSameSharingPath(as: path("192.0.2.2", "192.0.2.3")))
        XCTAssertFalse(original.hasSameSharingPath(as: path("192.0.2.4", "192.0.2.1")))
        XCTAssertFalse(original.hasSameSharingPath(as: path("192.0.2.2", "192.0.2.1", "other")))
        XCTAssertFalse(original.hasSameSharingPath(as: NetworkSnapshot(interfaces: [])))
    }
}

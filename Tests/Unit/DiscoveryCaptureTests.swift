import XCTest
@testable import NetworkISPRCore

@MainActor
final class DiscoveryCaptureTests: XCTestCase {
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

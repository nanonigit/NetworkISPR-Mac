import XCTest
@testable import NetworkISPRCore

private final class BrokerSource: CaptureSource, @unchecked Sendable {
    let lock = NSLock()
    var frames: [CaptureFrame]
    var failure = false
    var statsFailure = false
    var closes = 0
    let linkType: Int32 = 1
    let warning: String? = nil
    init(_ frames: [CaptureFrame] = []) { self.frames = frames }
    func next() throws -> CaptureFrame? {
        if failure { throw CocoaError(.fileReadUnknown) }
        return frames.isEmpty ? nil : frames.removeFirst()
    }
    func statistics() throws -> CaptureStatistics {
        if statsFailure { throw CocoaError(.fileReadUnknown) }
        return CaptureStatistics(kernelDrops: 2, interfaceDrops: 3)
    }
    func close() { closes += 1 }
}

final class HelperCaptureTests: XCTestCase {
    func testHelperRechecksProtectedPolicyBeforeOpeningSource() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = ProtectedPolicyStore(directory: root, owner: geteuid())
        let request = try JSONEncoder().encode(HelperCaptureRequest(action: .start, interface: "lo0", authorized: true))
        let source = BrokerSource()
        let broker = HelperCaptureBroker(sourceFactory: { _ in source })
        let session = HelperConnectionSession(broker: broker, policyStore: store)
        do { _ = try await session.handle(request); XCTFail("Missing policy") }
        catch SecurityPolicyError.configurationUnreadable {}
        var snapshot = SecurityPolicySnapshot()
        let live = root.appendingPathComponent("policy.json")
        for operation in CaptureService.operations(usesHelper: true) {
            snapshot.profileRules[.secure]?[operation] = .deny
            try JSONEncoder().encode(snapshot).write(to: live)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: live.path)
            do { _ = try await session.handle(request); XCTFail("Revoked permission") }
            catch HelperCaptureError.permissionRequired {}
            snapshot.profileRules[.secure]?[operation] = .allow
        }
        // A consumed Ask grant is absent from the protected snapshot.
        snapshot.profileRules[.secure]?[.usePrivilegedHelper] = .ask
        let before = try JSONEncoder().encode(snapshot)
        try before.write(to: live)
        _ = try await session.handle(request)
        XCTAssertEqual(try Data(contentsOf: live), before)
        await session.close()
        XCTAssertEqual(source.closes, 1)
    }

    private func frame(_ count: Int) -> CaptureFrame {
        CaptureFrame(timestamp: Date(timeIntervalSince1970: 123), wireLength: UInt32(count), data: Data(repeating: 0, count: count))
    }

    func testIPCSessionRoundTripAndDisconnectCloseOwnedCapture() async throws {
        let source = BrokerSource([frame(10)])
        let broker = HelperCaptureBroker(sourceFactory: { _ in source })
        let session = HelperConnectionSession(broker: broker)
        let encoder = JSONEncoder()
        _ = try await session.handle(encoder.encode(HelperCaptureRequest(action: .start, interface: "lo0", authorized: true)))
        let reply = try await session.handle(encoder.encode(HelperCaptureRequest(action: .next)))
        let decoded = try JSONDecoder().decode(HelperCaptureReply.self, from: reply)
        XCTAssertEqual(decoded.batch?.packets.first?.data, Data(repeating: 0, count: 10))
        XCTAssertEqual(decoded.batch?.packets.first?.wireLength, 10)
        await broker.expire()
        XCTAssertEqual(source.closes, 0)
        await session.close()
        await session.close()
        XCTAssertEqual(source.closes, 1)
    }

    func testAnotherIPCSessionCannotStopOrReadOwnersCapture() async throws {
        let source = BrokerSource([frame(10)])
        let broker = HelperCaptureBroker(sourceFactory: { _ in source })
        let session = HelperConnectionSession(broker: broker)
        let other = HelperConnectionSession(broker: broker)
        let encoder = JSONEncoder()
        _ = try await session.handle(encoder.encode(HelperCaptureRequest(action: .start, interface: "lo0", authorized: true)))
        for action in [HelperCaptureRequest.Action.next, .stop] {
            do { _ = try await other.handle(encoder.encode(HelperCaptureRequest(action: action))); XCTFail() } catch {}
        }
        await other.close()
        XCTAssertEqual(source.closes, 0)
        _ = try await session.handle(encoder.encode(HelperCaptureRequest(action: .stop)))
        XCTAssertEqual(source.closes, 1)
    }

    func testConnectionOwnershipSeparatesReadStartAndStop() async throws {
        let source = BrokerSource([frame(10)])
        let broker = HelperCaptureBroker(sourceFactory: { _ in source })
        let owner = UUID(), other = UUID()
        try await broker.start(owner: owner, interface: "lo0", authorized: true)
        do { try await broker.start(owner: other, interface: "lo0", authorized: true); XCTFail() } catch {}
        do { _ = try await broker.next(owner: other); XCTFail() } catch {}
        do { try await broker.stop(owner: other); XCTFail() } catch {}
        let batch = try await broker.next(owner: owner)
        XCTAssertEqual(batch.packets.count, 1)
        XCTAssertEqual(batch.kernelDrops, 2)
        try await broker.stop(owner: owner)
        try await broker.stop(owner: owner)
        XCTAssertEqual(source.closes, 1)
    }

    func testPermissionAndInterfaceValidationPrecedeOpeningSource() async {
        let source = BrokerSource()
        let broker = HelperCaptureBroker(sourceFactory: { _ in source })
        do { try await broker.start(owner: UUID(), interface: "lo0", authorized: false); XCTFail() } catch {}
        do { try await broker.start(owner: UUID(), interface: "missing-device", authorized: true); XCTFail() } catch {}
        XCTAssertEqual(source.closes, 0)
    }

    func testBatchByteBudgetPreservesCarryAndPacketOrder() async throws {
        let source = BrokerSource((0..<6).map { _ in frame(262144) })
        let broker = HelperCaptureBroker(sourceFactory: { _ in source })
        let owner = UUID()
        try await broker.start(owner: owner, interface: "lo0", authorized: true)
        let first = try await broker.next(owner: owner)
        let second = try await broker.next(owner: owner)
        XCTAssertEqual(first.packets.count, 4)
        XCTAssertEqual(second.packets.count, 2)
        XCTAssertEqual(first.packets.reduce(0) { $0 + $1.data.count }, 1048576)
        XCTAssertEqual(first.packets.map(\.number), [1,2,3,4])
        XCTAssertEqual(second.packets.map(\.number), [5,6])
        try await broker.stop(owner: owner)
    }

    func testBatchCountBudgetHandlesZeroLengthPackets() async throws {
        let source = BrokerSource((0..<130).map { _ in frame(0) })
        let broker = HelperCaptureBroker(sourceFactory: { _ in source })
        let owner = UUID()
        try await broker.start(owner: owner, interface: "lo0", authorized: true)
        let first = try await broker.next(owner: owner)
        let second = try await broker.next(owner: owner)
        XCTAssertEqual(first.packets.count, 128)
        XCTAssertEqual(second.packets.count, 2)
        try await broker.stop(owner: owner)
    }

    func testMalformedFrameClosesSessionAndAllowsNewOwner() async throws {
        let source = BrokerSource([frame(262145)])
        let broker = HelperCaptureBroker(sourceFactory: { _ in source })
        let owner = UUID()
        try await broker.start(owner: owner, interface: "lo0", authorized: true)
        do { _ = try await broker.next(owner: owner); XCTFail() } catch {}
        XCTAssertEqual(source.closes, 1)
        try await broker.start(owner: UUID(), interface: "lo0", authorized: true)
    }

    func testStatisticsFailureDoesNotPretendZeroDrops() async throws {
        let source = BrokerSource()
        source.statsFailure = true
        let broker = HelperCaptureBroker(sourceFactory: { _ in source })
        let owner = UUID()
        try await broker.start(owner: owner, interface: "lo0", authorized: true)
        let batch = try await broker.next(owner: owner)
        XCTAssertNil(batch.kernelDrops)
        XCTAssertNil(batch.interfaceDrops)
        XCTAssertNotNil(batch.statisticsError)
        try await broker.stop(owner: owner)
    }

    func testReadFailureAndLeaseExpiryCloseOnlyOwnedSource() async throws {
        let source = BrokerSource()
        let broker = HelperCaptureBroker(sourceFactory: { _ in source })
        let owner = UUID()
        try await broker.start(owner: owner, interface: "lo0", authorized: true)
        source.failure = true
        do { _ = try await broker.next(owner: owner); XCTFail() } catch {}
        XCTAssertEqual(source.closes, 1)
        source.failure = false
        try await broker.start(owner: owner, interface: "lo0", authorized: true)
        await broker.expire(at: .now.advanced(by: .seconds(31)))
        XCTAssertEqual(source.closes, 2)
        do { _ = try await broker.next(owner: owner); XCTFail() } catch {}
    }
}

extension HelperCaptureTests {
    func testScopedRequestNeverFallsBackToUnfilteredSource() async throws {
        let source = BrokerSource([frame(10)])
        let session = HelperConnectionSession(broker: HelperCaptureBroker(sourceFactory: { _ in source }))
        let request = HelperCaptureRequest(action: .start, interface: "lo0", authorized: true, clientIPv4: "192.0.2.1")
        do {
            _ = try await session.handle(JSONEncoder().encode(request))
            XCTFail("An unsupported filter must abort capture")
        } catch CaptureFileError.invalid { }
        XCTAssertEqual(source.closes, 1)
        XCTAssertEqual(source.frames.count, 1)
        await session.close()
    }
}

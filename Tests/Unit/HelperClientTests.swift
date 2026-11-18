import XCTest
@testable import NetworkISPRCore

private final class ScriptedHelperRPC: HelperRPCTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var replies: [Data]
    private(set) var closeCount = 0
    private(set) var actions: [HelperCaptureRequest.Action] = []
    init(_ replies: [Data]) { self.replies = replies }
    func send(_ request: Data) async throws -> Data { try respond(request) }
    private func respond(_ request: Data) throws -> Data {
        lock.lock(); defer { lock.unlock() }
        actions.append(try HelperCaptureRequest.decode(request).action)
        guard !replies.isEmpty else { throw HelperIPCError.connectionClosed }
        return replies.removeFirst()
    }
    func close() { lock.lock(); closeCount += 1; lock.unlock() }
}

private final class DelayedHelperRPC: HelperRPCTransport, @unchecked Sendable {
    let reply = HelperRPCReply()
    let started: XCTestExpectation
    init(started: XCTestExpectation) { self.started = started }
    func send(_ request: Data) async throws -> Data {
        started.fulfill()
        return try await reply.value()
    }
    func close() { reply.resolve(.failure(HelperClientError.connectionClosed)) }
}

private struct RejectedHelperRPC: HelperRPCTransport {
    func send(_ request: Data) async throws -> Data {
        throw NSError(domain: HelperTrustConfiguration.helperIdentifier, code: 1,
                      userInfo: [NSLocalizedDescriptionKey: "busy"])
    }
    func close() {}
}

final class HelperClientTests: XCTestCase {
    private let ack = Data("{\"version\":1}".utf8)
    private func batch(number: Int = 1, count: Int = 1, size: Int = 42, link: Int32 = 1) throws -> Data {
        let packets = (0..<count).map { HelperCapturedPacket(number: number + $0, timestamp: 123.25,
            wireLength: UInt32(size), data: Data(repeating: 0, count: size)) }
        return try JSONEncoder().encode(HelperCaptureReply(batch: HelperCaptureBatch(linkType: link,
            packets: packets, kernelDrops: nil, interfaceDrops: nil, statisticsError: "unavailable", warning: nil)))
    }

    func testOwnedServiceErrorIsRestoredAsTypedLocalizableFailure() async {
        let client = HelperCaptureClient(transport: RejectedHelperRPC())
        do { try await client.start(interface: "lo0", authorized: true); XCTFail() }
        catch { XCTAssertEqual(error as? HelperCaptureError, .busy) }
    }

    func testDuplicateStartDoesNotCloseRunningSession() async throws {
        let rpc = ScriptedHelperRPC([ack, ack])
        let client = HelperCaptureClient(transport: rpc)
        try await client.start(interface: "lo0", authorized: true)
        do { try await client.start(interface: "lo0", authorized: true); XCTFail() }
        catch { XCTAssertEqual(error as? HelperClientError, .busy) }
        XCTAssertEqual(rpc.closeCount, 0)
        try await client.stop()
    }

    func testStopWhileStartReplyIsPendingRejectsLateSuccess() async throws {
        let started = expectation(description: "request sent")
        let rpc = DelayedHelperRPC(started: started)
        let client = HelperCaptureClient(transport: rpc)
        let start = Task { try await client.start(interface: "lo0", authorized: true) }
        await fulfillment(of: [started], timeout: 2)
        try await client.stop()
        XCTAssertFalse(rpc.reply.resolve(.success(ack)))
        do { try await start.value; XCTFail() } catch {}
        do { _ = try await client.next(); XCTFail() } catch {}
    }

    func testMissingReplyTimesOutAndRunsOwnedCleanup() async {
        let expired = expectation(description: "timeout cleanup")
        let reply = HelperRPCReply()
        do {
            _ = try await reply.value(timeout: .milliseconds(20), onTimeout: { expired.fulfill() })
            XCTFail()
        } catch { XCTAssertEqual(error as? HelperClientError, .timedOut) }
        await fulfillment(of: [expired], timeout: 1)
        XCTAssertFalse(reply.resolve(.success(ack)))
    }

    func testClientValidatesStartBatchAndStopSequence() async throws {
        let rpc = ScriptedHelperRPC([ack, try batch(), ack])
        let client = HelperCaptureClient(transport: rpc)
        try await client.start(interface: "lo0", authorized: true)
        let result = try await client.next()
        XCTAssertEqual(result.packets.first?.data.count, 42)
        XCTAssertNil(result.kernelDrops)
        try await client.stop()
        XCTAssertEqual(rpc.actions, [.start, .next, .stop])
        XCTAssertEqual(rpc.closeCount, 1)
    }

    func testPermissionFailureDoesNotContactHelper() async {
        let rpc = ScriptedHelperRPC([])
        let client = HelperCaptureClient(transport: rpc)
        do { try await client.start(interface: "lo0", authorized: false); XCTFail() } catch {}
        XCTAssertTrue(rpc.actions.isEmpty)
        await client.close()
    }

    func testWrongProtocolOrOversizedReplyClosesConnection() async {
        for reply in [Data("{\"version\":2}".utf8), Data(repeating: 0, count: 2 * 1024 * 1024 + 1), Data()] {
            let rpc = ScriptedHelperRPC([reply])
            let client = HelperCaptureClient(transport: rpc)
            do { try await client.start(interface: "lo0", authorized: true); XCTFail() } catch {}
            XCTAssertEqual(rpc.closeCount, 1)
        }
    }

    func testBatchCountAndRawByteLimitsFailBeforeReturningData() async throws {
        for payload in [try batch(count: 129, size: 0), try batch(count: 5, size: 262144)] {
            let rpc = ScriptedHelperRPC([ack, payload])
            let client = HelperCaptureClient(transport: rpc)
            try await client.start(interface: "lo0", authorized: true)
            do { _ = try await client.next(); XCTFail() } catch {}
            XCTAssertEqual(rpc.closeCount, 1)
        }
    }

    func testDiscontinuousSequenceAndChangedLinkTypeAreRejected() async throws {
        for payload in [try batch(number: 3), try batch(number: 2, link: 101)] {
            let rpc = ScriptedHelperRPC([ack, try batch(), payload])
            let client = HelperCaptureClient(transport: rpc)
            try await client.start(interface: "lo0", authorized: true)
            _ = try await client.next()
            do { _ = try await client.next(); XCTFail() } catch {}
            XCTAssertEqual(rpc.closeCount, 1)
        }
    }

    func testNativeConnectionRejectsCurrentUntrustedTestProcess() {
        XCTAssertThrowsError(try HelperCaptureClient.connect())
    }

    func testReplyLatchCompletesExactlyOnceIncludingEarlyCompletion() async throws {
        let reply = HelperRPCReply()
        XCTAssertTrue(reply.resolve(.success(Data([1]))))
        XCTAssertFalse(reply.resolve(.success(Data([2]))))
        let result = try await reply.value()
        XCTAssertEqual(result, Data([1]))
    }
}

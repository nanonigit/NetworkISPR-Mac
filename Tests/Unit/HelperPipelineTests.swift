import XCTest
@testable import NetworkISPRCore

private final class PipelineSource: CaptureSource, @unchecked Sendable {
    var frames: [CaptureFrame]
    var closes = 0
    let linkType: Int32 = 1
    let warning: String? = nil
    init(_ frames: [CaptureFrame]) { self.frames = frames }
    func next() throws -> CaptureFrame? { frames.isEmpty ? nil : frames.removeFirst() }
    func statistics() throws -> CaptureStatistics { CaptureStatistics(kernelDrops: 7, interfaceDrops: 3) }
    func close() { closes += 1 }
}

private final class LoopbackHelperRPC: HelperRPCTransport, @unchecked Sendable {
    let session: HelperConnectionSession
    init(source: PipelineSource) {
        session = HelperConnectionSession(broker: HelperCaptureBroker(sourceFactory: { _ in source }))
    }
    func send(_ request: Data) async throws -> Data { try await session.handle(request) }
    func close() { Task { await session.close() } }
}

private final class PendingBatchRPC: HelperRPCTransport, @unchecked Sendable {
    let pending = HelperRPCReply()
    let requested: XCTestExpectation
    init(requested: XCTestExpectation) { self.requested = requested }
    func send(_ data: Data) async throws -> Data {
        let request = try HelperCaptureRequest.decode(data)
        if request.action == .start { return Data("{\"version\":1}".utf8) }
        requested.fulfill()
        return try await pending.value()
    }
    func close() { pending.resolve(.failure(HelperClientError.connectionClosed)) }
}

final class HelperPipelineTests: XCTestCase {
    private func frame() -> CaptureFrame {
        let bytes: [UInt8] = Array(repeating: 0, count: 12) + [8,0,0x45,0,0,28,0,0,0,0,64,17,0,0,192,0,2,1,198,51,100,2,0x13,0x88,0,53,0,8,0,0]
        return CaptureFrame(timestamp: Date(timeIntervalSince1970: 123.25), wireLength: UInt32(bytes.count), data: Data(bytes))
    }

    func testTypedHelperSessionSavesActualPCAPInUserPipeline() async throws {
        let source = PipelineSource([frame()])
        let rpc = LoopbackHelperRPC(source: source)
        let client = HelperCaptureClient(transport: rpc)
        let pipeline = HelperCapturePipeline(clientFactory: { client }, automaticPolling: false)
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        try await pipeline.start(interface: "lo0", directory: directory, authorized: true)
        try await pipeline.stop()
        let status = await pipeline.status()
        XCTAssertFalse(status.isRunning)
        XCTAssertEqual(status.packetCount, 1)
        XCTAssertEqual(status.kernelDrops, 7)
        let saved = try PCAPReader.read(url: XCTUnwrap(status.files.first))
        XCTAssertEqual(saved.packets.first?.data, frame().data)
        XCTAssertEqual(saved.packets.first?.summary.destinationPort, 53)
        XCTAssertEqual(source.closes, 1)
    }

    func testUserSideSessionBudgetStopsAndKeepsReadablePartialPCAP() async throws {
        let source = PipelineSource([frame(), frame()])
        let client = HelperCaptureClient(transport: LoopbackHelperRPC(source: source))
        let pipeline = HelperCapturePipeline(clientFactory: { client }, limits: CaptureLimits(fileBytes: 100, sessionBytes: 150), automaticPolling: false)
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        do { try await pipeline.start(interface: "lo0", directory: directory, authorized: true); XCTFail() } catch {}
        let status = await pipeline.status()
        XCTAssertFalse(status.isRunning)
        XCTAssertEqual(status.packetCount, 1)
        XCTAssertNotNil(status.failure)
        let data = try PCAPReader.read(url: XCTUnwrap(status.files.first))
        XCTAssertEqual(data.packets.count, 1)
    }

    func testStoppingPendingFirstBatchDoesNotCreateCaptureFilesOrAcceptLateReply() async throws {
        let requested = expectation(description: "first batch requested")
        let rpc = PendingBatchRPC(requested: requested)
        let client = HelperCaptureClient(transport: rpc)
        let pipeline = HelperCapturePipeline(clientFactory: { client }, automaticPolling: false)
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let start = Task { try await pipeline.start(interface: "lo0", directory: directory, authorized: true) }
        await fulfillment(of: [requested], timeout: 2)
        try await pipeline.stop()
        do { try await start.value; XCTFail() } catch {}
        XCTAssertFalse(rpc.pending.resolve(.success(Data("{\"version\":1}".utf8))))
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.path))
        let status = await pipeline.status()
        XCTAssertFalse(status.isRunning)
    }

    func testNoPermissionDoesNotConnectOrCreateFiles() async throws {
        let pipeline = HelperCapturePipeline(clientFactory: { throw CocoaError(.fileReadUnknown) }, automaticPolling: false)
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        do { try await pipeline.start(interface: "lo0", directory: directory, authorized: false); XCTFail() }
        catch { XCTAssertEqual(error as? HelperCaptureError, .permissionRequired) }
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.path))
    }
}

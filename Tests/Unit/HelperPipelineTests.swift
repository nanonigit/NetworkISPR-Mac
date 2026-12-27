import XCTest
import CPcap
@testable import NetworkISPRCore

private final class PipelineSource: CaptureSource, @unchecked Sendable {
    var frames: [CaptureFrame]
    var closes = 0
    let linkType: Int32 = 1
    let warning: String? = nil
    let onClose: (@Sendable () -> Void)?
    init(_ frames: [CaptureFrame], onClose: (@Sendable () -> Void)? = nil) { self.frames = frames; self.onClose = onClose }
    func next() throws -> CaptureFrame? { frames.isEmpty ? nil : frames.removeFirst() }
    func statistics() throws -> CaptureStatistics { CaptureStatistics(kernelDrops: 7, interfaceDrops: 3) }
    func close() { closes += 1; onClose?() }
}

private final class LoopbackHelperRPC: HelperRPCTransport, @unchecked Sendable {
    let session: HelperConnectionSession
    init(broker: HelperCaptureBroker) { session = HelperConnectionSession(broker: broker) }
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

private final class FailureAfterFirstRPC: HelperRPCTransport, @unchecked Sendable {
    let session: HelperConnectionSession
    let failed: XCTestExpectation
    private var batches = 0
    init(source: PipelineSource, failed: XCTestExpectation) {
        session = HelperConnectionSession(broker: HelperCaptureBroker(sourceFactory: { _ in source }))
        self.failed = failed
    }
    func send(_ data: Data) async throws -> Data {
        if try HelperCaptureRequest.decode(data).action == .next {
            batches += 1
            if batches > 1 { failed.fulfill(); throw HelperClientError.invalidReply }
        }
        return try await session.handle(data)
    }
    func close() { Task { await session.close() } }
}

private final class StalledOldRPC: HelperRPCTransport, @unchecked Sendable {
    let pending = HelperRPCReply()
    let requested: XCTestExpectation
    let closed: XCTestExpectation
    init(requested: XCTestExpectation, closed: XCTestExpectation) { self.requested = requested; self.closed = closed }
    func send(_ data: Data) async throws -> Data {
        if try HelperCaptureRequest.decode(data).action == .start { return Data("{\"version\":1}".utf8) }
        requested.fulfill()
        return try await pending.value()
    }
    func close() { closed.fulfill() }
}

private final class HelperClientPool: @unchecked Sendable {
    private let lock = NSLock()
    private var clients: [HelperCaptureClient]
    init(_ clients: [HelperCaptureClient]) { self.clients = clients }
    func next() throws -> HelperCaptureClient {
        lock.lock(); defer { lock.unlock() }
        guard !clients.isEmpty else { throw HelperClientError.connectionClosed }
        return clients.removeFirst()
    }
}

private final class PausedFlushFailureSink: CaptureSink, @unchecked Sendable {
    var bytesWritten: UInt64 = 24
    let appending: XCTestExpectation
    let resume = DispatchSemaphore(value: 0)
    init(appending: XCTestExpectation) { self.appending = appending }
    func append(_ packet: CapturedPacket) throws {
        appending.fulfill()
        guard resume.wait(timeout: .now() + 3) == .success else { throw HelperClientError.timedOut }
        bytesWritten += UInt64(packet.data.count) + 16
    }
    func close() throws { throw CaptureFileError.invalid("secondary flush failure") }
}

final class HelperPipelineTests: XCTestCase {
    private func frame() -> CaptureFrame {
        let bytes: [UInt8] = Array(repeating: 0, count: 12) + [8,0,0x45,0,0,28,0,0,0,0,64,17,0,0,192,0,2,1,198,51,100,2,0x13,0x88,0,53,0,8,0,0]
        return CaptureFrame(timestamp: Date(timeIntervalSince1970: 123.25), wireLength: UInt32(bytes.count), data: Data(bytes))
    }

    func testAutomaticPumpFailureStopsAndPreservesFirstBatch() async throws {
        let failed = expectation(description: "second batch fails")
        let source = PipelineSource([frame()])
        let rpc = FailureAfterFirstRPC(source: source, failed: failed)
        let client = HelperCaptureClient(transport: rpc)
        let replacement = HelperCaptureClient(transport: LoopbackHelperRPC(source: PipelineSource([frame(), frame()])))
        let pool = HelperClientPool([client, replacement])
        let pipeline = HelperCapturePipeline(clientFactory: { try pool.next() })
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        try await pipeline.start(interface: "lo0", directory: directory, authorized: true)
        await fulfillment(of: [failed], timeout: 2)
        let deadline = ContinuousClock.now.advanced(by: .seconds(2))
        while await pipeline.status().isRunning, ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(5)) }
        let status = await pipeline.status()
        XCTAssertFalse(status.isRunning)
        XCTAssertEqual(status.packetCount, 1)
        XCTAssertNotNil(status.failure)
        XCTAssertEqual(try PCAPReader.read(url: XCTUnwrap(status.files.first)).packets.count, 1)
        try await pipeline.stop()
        let original = try XCTUnwrap(status.files.first)
        let originalBytes = try Data(contentsOf: original)
        try await pipeline.start(interface: "lo0", directory: directory, authorized: true)
        try await pipeline.stop()
        try await pipeline.stop()
        let recovered = await pipeline.status()
        XCTAssertFalse(recovered.isRunning)
        XCTAssertNil(recovered.failure)
        XCTAssertEqual(recovered.packetCount, 2)
        let next = try XCTUnwrap(recovered.files.first)
        XCTAssertNotEqual(original, next)
        XCTAssertEqual(try Data(contentsOf: original), originalBytes)
        XCTAssertEqual(try PCAPReader.read(url: next).packets.count, 2)
    }

    func testOldStopCannotCloseNewCaptureOrMixItsFiles() async throws {
        let requested = expectation(description: "old first batch pending")
        let closed = expectation(description: "old transport closed")
        let oldRPC = StalledOldRPC(requested: requested, closed: closed)
        defer { oldRPC.pending.resolve(.failure(HelperClientError.connectionClosed)) }
        let freshSource = PipelineSource([frame()])
        let pool = HelperClientPool([HelperCaptureClient(transport: oldRPC),
                                    HelperCaptureClient(transport: LoopbackHelperRPC(source: freshSource))])
        let pipeline = HelperCapturePipeline(clientFactory: { try pool.next() }, automaticPolling: false)
        let oldDirectory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let newDirectory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: oldDirectory); try? FileManager.default.removeItem(at: newDirectory) }
        let oldStart = Task { try await pipeline.start(interface: "lo0", directory: oldDirectory, authorized: true) }
        await fulfillment(of: [requested], timeout: 2)
        let oldStop = Task { try await pipeline.stop() }
        await fulfillment(of: [closed], timeout: 2)
        try await pipeline.start(interface: "lo0", directory: newDirectory, authorized: true)
        oldRPC.pending.resolve(.success(Data("{\"version\":1}".utf8)))
        do { try await oldStart.value; XCTFail() } catch {}
        try await oldStop.value
        let status = await pipeline.status()
        XCTAssertTrue(status.isRunning)
        XCTAssertEqual(status.packetCount, 1)
        XCTAssertTrue(status.files.allSatisfy { $0.path.hasPrefix(newDirectory.path + "/") })
        XCTAssertFalse(FileManager.default.fileExists(atPath: oldDirectory.path))
        XCTAssertEqual(freshSource.closes, 0)
        try await pipeline.stop()
    }

    func testCancelledStartPropagatesSecondaryStorageCloseFailure() async throws {
        let appending = expectation(description: "append pauses")
        let stopped = expectation(description: "helper capture closed")
        let source = PipelineSource([frame()], onClose: { stopped.fulfill() })
        let client = HelperCaptureClient(transport: LoopbackHelperRPC(source: source))
        let sink = PausedFlushFailureSink(appending: appending)
        defer { sink.resume.signal() }
        let pipeline = HelperCapturePipeline(clientFactory: { client }, sinkFactory: { _, _ in sink }, automaticPolling: false)
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let start = Task { try await pipeline.start(interface: "lo0", directory: directory, authorized: true) }
        await fulfillment(of: [appending], timeout: 2)
        let stop = Task { try await pipeline.stop() }
        await fulfillment(of: [stopped], timeout: 2)
        sink.resume.signal()
        do { try await start.value; XCTFail() }
        catch { XCTAssertTrue(error.localizedDescription.contains("secondary flush failure")) }
        try await stop.value
    }

    func testClientScopeSurvivesBothCapturePathsThroughPreviewAndPCAP() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let input = directory.appendingPathComponent("mixed.pcap")
        let writer = try PCAPWriter(url: input, linkType: 1)
        var expected: [Data] = []
        // Fill exactly one native read batch after filtering, without reading past offline EOF.
        for n in 0..<256 {
            let pair: (UInt8, UInt8) = [(2, 3), (1, 2), (4, 5), (2, 1)][n % 4]
            let data = Data(Array(repeating: UInt8(0), count: 12) + [8, 0, 69, 0, 0, 20, 0, UInt8(n), 0, 0,
                64, 1, 0, 0, 192, 0, 2, pair.0, 192, 0, 2, pair.1])
            if pair.0 == 1 || pair.1 == 1 { expected.append(data) }
            try writer.append(.init(number: n, timestamp: Date(), wireLength: UInt32(data.count), data: data, linkType: 1))
        }
        try writer.close()
        let open: @Sendable (String) throws -> any CaptureSource = { _ in
            var error = [CChar](repeating: 0, count: Int(PCAP_ERRBUF_SIZE))
            return try PcapCaptureSource(takingOwnershipOf: XCTUnwrap(pcap_open_offline(input.path, &error)))
        }
        struct Admin: SecurityPolicyAdminAuthorizing {
            func authorizePolicyChange() async -> Bool { true }
        }
        for useHelper in [false, true] {
            let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: Admin())
            try await policy.setDisposition(.allow, for: .usePrivilegedHelper, in: .secure)
            let local = CaptureEngine(sourceFactory: open, automaticPolling: false, securityPolicy: policy)
            let rpc = LoopbackHelperRPC(broker: HelperCaptureBroker(sourceFactory: open))
            let client = HelperCaptureClient(transport: rpc)
            let helper = HelperCapturePipeline(clientFactory: { client }, automaticPolling: false, securityPolicy: policy)
            let service = CaptureService(local: local, helper: helper, registration: {
                useHelper ? .enabled : .notRegistered
            }, securityPolicy: policy)
            try await service.start(interface: "lo0", directory: directory, authorized: true, clientIPv4: "192.0.2.1")
            if !useHelper { _ = await local.processAvailablePackets() }
            try await service.stop()
            let status = await service.status()
            XCTAssertNil(status.failure)
            XCTAssertEqual(status.packetCount, expected.count)
            XCTAssertEqual(status.preview.map(\.data), expected)
            XCTAssertEqual(status.files.count, 1)
            let saved = try PCAPReader.read(url: XCTUnwrap(status.files.first))
            XCTAssertEqual(saved.packets.map(\.data), expected)
        }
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

    func testStorageLimitModeSetBeforeStartAppliesToHelperPCAPEngine() async throws {
        let source = PipelineSource([frame()])
        let client = HelperCaptureClient(transport: LoopbackHelperRPC(source: source))
        let pipeline = HelperCapturePipeline(clientFactory: { client }, automaticPolling: false)
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }

        await pipeline.setStorageLimitMode(.ringBufferOverwrite)
        try await pipeline.start(interface: "lo0", directory: directory, authorized: true)

        let status = await pipeline.status()
        XCTAssertEqual(status.storageLimitMode, .ringBufferOverwrite)
        try await pipeline.stop()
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

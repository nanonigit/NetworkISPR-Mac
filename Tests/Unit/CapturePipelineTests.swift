import XCTest
import os
@testable import NetworkISPRCore

private struct CaptureDataPolicyAuthorizer: SecurityPolicyAdminAuthorizing {
    func authorizePolicyChange() async -> Bool { true }
}

@MainActor
final class CapturePipelineTests: XCTestCase {
    private func frame(_ count: Int = 42) -> CaptureFrame {
        CaptureFrame(timestamp: Date(timeIntervalSince1970: 123.25), wireLength: UInt32(count),
                     data: Data(repeating: 0, count: count))
    }

    func testRealPCAPFilesPreserveSyntheticFramesAndDropStatistics() async throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let frames = [frame(), frame(8)]
        let engine = CaptureEngine(sourceFactory: { _ in ScriptedSource(frames: frames) }, automaticPolling: false)
        try await engine.start(interface: "lo0", directory: directory, authorized: true)
        let processed = await engine.processAvailablePackets()
        XCTAssertTrue(processed)
        try await engine.stop()
        let status = await engine.status()
        XCTAssertFalse(status.isRunning)
        XCTAssertEqual(status.packetCount, 2)
        XCTAssertEqual(status.byteCount, 50, "Traffic bytes must exclude PCAP record headers")
        XCTAssertEqual(status.kernelDrops, 7)
        XCTAssertEqual(status.interfaceDrops, 3)
        XCTAssertEqual(status.preview.map(\.number), [1, 2])
        let saved = try PCAPReader.read(url: XCTUnwrap(status.files.first))
        XCTAssertEqual(saved.packets.map(\.data), frames.map(\.data))
        XCTAssertEqual(saved.packets.first?.timestamp, frames.first?.timestamp)
        let fileAttributes = try FileManager.default.attributesOfItem(atPath: XCTUnwrap(status.files.first).path)
        XCTAssertEqual((fileAttributes[.posixPermissions] as? NSNumber)?.intValue, 0o600)
    }

    func testPolicySafetyStopPreservesAlreadySavedPCAPFrames() async throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let frames = [frame(), frame(8)]
        let engine = CaptureEngine(sourceFactory: { _ in ScriptedSource(frames: frames) }, automaticPolling: false)
        let policyURL = directory.appendingPathComponent("policy.json")
        let policy = SecurityPolicyEngine(fileURL: policyURL, administratorAuthorizer: CaptureDataPolicyAuthorizer())
        try await policy.setDisposition(.allow, for: .packetCapture, in: .secure)
        let service = CaptureService(local: engine, helper: engine, registration: { .notRegistered }, securityPolicy: policy)
        try await service.start(interface: "lo0", directory: directory, authorized: true)
        let processed = await engine.processAvailablePackets()
        XCTAssertTrue(processed)
        let invalidPolicy = Data("unreadable test policy".utf8)
        try invalidPolicy.write(to: policyURL)

        for _ in 0..<60 {
            if await service.status().isRunning == false { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        let stopped = await service.status()
        if stopped.isRunning { try await service.stop() }
        XCTAssertFalse(stopped.isRunning)
        XCTAssertEqual(stopped.failure, Localization.current.text("Capture stopped because the security policy could not be read."))
        XCTAssertEqual(try Data(contentsOf: policyURL), invalidPolicy)
        let saved = try PCAPReader.read(url: XCTUnwrap(stopped.files.first))
        XCTAssertEqual(saved.packets.map(\.data), frames.map(\.data))
    }

    func testRotationIncludesNewGlobalHeaderInSessionBudget() async throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let frames = [frame(), frame()]
        let engine = CaptureEngine(sourceFactory: { _ in ScriptedSource(frames: frames) },
            limits: CaptureLimits(fileBytes: 100, sessionBytes: 150), automaticPolling: false)
        try await engine.start(interface: "lo0", directory: directory, authorized: true)
        let processed = await engine.processAvailablePackets()
        XCTAssertFalse(processed)
        let status = await engine.status()
        XCTAssertFalse(status.isRunning)
        XCTAssertEqual(status.packetCount, 1)
        XCTAssertEqual(status.files.count, 1, "Do not create a new header that exceeds the session limit")
        XCTAssertEqual(status.failure, Localization.current.format("保存上限に達したため解析を停止しました（%@ bytes）。インターネット共有は変更していません。", "150"))
        XCTAssertEqual(status.storedBytes, 82)
        let sizes = try status.files.map { try Data(contentsOf: $0).count }
        XCTAssertLessThanOrEqual(sizes.reduce(0, +), 150)
    }

    func testRotationProducesIndependentReadableFiles() async throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let frames = [frame(), frame(), frame()]
        let engine = CaptureEngine(sourceFactory: { _ in ScriptedSource(frames: frames) },
            limits: CaptureLimits(fileBytes: 100, sessionBytes: 1000), automaticPolling: false)
        try await engine.start(interface: "lo0", directory: directory, authorized: true)
        _ = await engine.processAvailablePackets()
        try await engine.stop()
        let status = await engine.status()
        XCTAssertEqual(status.files.count, 3)
        XCTAssertEqual(status.packetCount, 3)
        XCTAssertEqual(status.storedBytes, 246)
        for file in status.files {
            XCTAssertEqual(try PCAPReader.read(url: file).packets.count, 1)
            XCTAssertEqual(try Data(contentsOf: file).count, 82)
        }
    }

    func testRingBufferPolicyAskPreservesPCAPFilesAndStopsBeforeDeletion() async throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        var limits = CaptureLimits(fileBytes: 100, sessionBytes: 180)
        limits.limitMode = .ringBufferOverwrite
        let frames = [frame(), frame(), frame()]
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: CaptureDataPolicyAuthorizer())
        let engine = CaptureEngine(
            sourceFactory: { _ in ScriptedSource(frames: frames) },
            limits: limits,
            automaticPolling: false,
            securityPolicy: policy
        )

        try await engine.start(interface: "lo0", directory: directory, authorized: true)
        let processed = await engine.processAvailablePackets()
        let status = await engine.status()
        let events = await policy.snapshot().auditEvents

        XCTAssertFalse(processed)
        XCTAssertFalse(status.isRunning)
        XCTAssertEqual(status.packetCount, 2)
        XCTAssertEqual(status.evictedFileCount, 0)
        XCTAssertEqual(status.files.count, 2)
        XCTAssertTrue(status.files.allSatisfy { FileManager.default.fileExists(atPath: $0.path) })
        XCTAssertTrue(status.failure?.contains("lo0") == true)
        XCTAssertEqual(events.last(where: { $0.operation == .deleteTrafficData })?.outcome, .approvalRequired)
    }

    func testRingBufferPolicyAllowEvictsOldestCompletedPCAPFile() async throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        var limits = CaptureLimits(fileBytes: 100, sessionBytes: 180)
        limits.limitMode = .ringBufferOverwrite
        let frames = [frame(), frame(), frame()]
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: CaptureDataPolicyAuthorizer())
        try await policy.setDisposition(.allow, for: .deleteTrafficData, in: .secure)
        let engine = CaptureEngine(
            sourceFactory: { _ in ScriptedSource(frames: frames) },
            limits: limits,
            automaticPolling: false,
            securityPolicy: policy
        )

        try await engine.start(interface: "lo0", directory: directory, authorized: true)
        let processed = await engine.processAvailablePackets()
        let status = await engine.status()
        let events = await policy.snapshot().auditEvents

        XCTAssertTrue(processed)
        XCTAssertEqual(status.packetCount, 3)
        XCTAssertEqual(status.evictedFileCount, 1)
        XCTAssertEqual(status.files.count, 2)
        let firstFileURL: URL = try XCTUnwrap(status.files.first)
        let sessionDirectory = firstFileURL.deletingLastPathComponent()
        XCTAssertFalse(FileManager.default.fileExists(atPath: sessionDirectory.appendingPathComponent("capture-0001.pcap").path))
        XCTAssertTrue(status.files.allSatisfy { FileManager.default.fileExists(atPath: $0.path) })
        XCTAssertEqual(events.last(where: { $0.operation == .deleteTrafficData })?.outcome, .allowed)
        try await engine.stop()
    }

    func testRingBufferPolicyDenyPreservesPCAPFilesAndStopsBeforeDeletion() async throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        var limits = CaptureLimits(fileBytes: 100, sessionBytes: 180)
        limits.limitMode = .ringBufferOverwrite
        let frames = [frame(), frame(), frame()]
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: CaptureDataPolicyAuthorizer())
        try await policy.setDisposition(.deny, for: .deleteTrafficData, in: .secure)
        let engine = CaptureEngine(
            sourceFactory: { _ in ScriptedSource(frames: frames) },
            limits: limits,
            automaticPolling: false,
            securityPolicy: policy
        )

        try await engine.start(interface: "lo0", directory: directory, authorized: true)
        let processed = await engine.processAvailablePackets()
        let status = await engine.status()
        let events = await policy.snapshot().auditEvents

        XCTAssertFalse(processed)
        XCTAssertFalse(status.isRunning)
        XCTAssertEqual(status.packetCount, 2)
        XCTAssertEqual(status.evictedFileCount, 0)
        XCTAssertTrue(status.files.allSatisfy { FileManager.default.fileExists(atPath: $0.path) })
        XCTAssertTrue(status.failure?.contains("lo0") == true)
        XCTAssertEqual(events.last(where: { $0.operation == .deleteTrafficData })?.outcome, .denied)
    }

    func testScopedOneShotApprovalAllowsSingleRingBufferDeletionAndRecordsApprovalID() async throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        var limits = CaptureLimits(fileBytes: 100, sessionBytes: 180)
        limits.limitMode = .ringBufferOverwrite
        let frames = [frame(), frame(), frame()]
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: CaptureDataPolicyAuthorizer())
        let approval = try await policy.grantApproval(
            for: .deleteTrafficData,
            scope: "lo0",
            expiresAt: Date().addingTimeInterval(60),
            oneShot: true
        )
        let engine = CaptureEngine(
            sourceFactory: { _ in ScriptedSource(frames: frames) },
            limits: limits,
            automaticPolling: false,
            securityPolicy: policy
        )

        try await engine.start(interface: "lo0", directory: directory, authorized: true)
        let processed = await engine.processAvailablePackets()
        let status = await engine.status()
        let audit = await policy.snapshot().auditEvents.last(where: { $0.operation == .deleteTrafficData })

        XCTAssertTrue(processed)
        XCTAssertEqual(status.evictedFileCount, 1)
        XCTAssertEqual(audit?.outcome, .allowed)
        XCTAssertEqual(audit?.approvalID, approval.id)
        XCTAssertEqual(audit?.approvalOneShot, true)
        try await engine.stop()
    }

    func testStatisticsFailureDoesNotClaimZeroDrops() async throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let engine = CaptureEngine(sourceFactory: { _ in ScriptedSource(frames: [], statisticsFail: true) }, automaticPolling: false)
        try await engine.start(interface: "lo0", directory: directory, authorized: true)
        _ = await engine.processAvailablePackets()
        let status = await engine.status()
        XCTAssertTrue(status.isRunning)
        XCTAssertNil(status.kernelDrops)
        XCTAssertNil(status.interfaceDrops)
        XCTAssertEqual(status.statisticsError, "statistics unavailable")
        try await engine.stop()
    }

    func testCaptureErrorStopsAndClosesOnlyOwnedSource() async throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let probe = CloseProbe()
        let engine = CaptureEngine(sourceFactory: { _ in ScriptedSource(frames: [], readFail: true, probe: probe) }, automaticPolling: false)
        try await engine.start(interface: "lo0", directory: directory, authorized: true)
        let processed = await engine.processAvailablePackets()
        XCTAssertFalse(processed)
        let status = await engine.status()
        XCTAssertFalse(status.isRunning)
        XCTAssertTrue(status.failure?.contains("read failed") == true)
        XCTAssertEqual(probe.count, 1)
        try await engine.stop()
        XCTAssertEqual(probe.count, 1)
        XCTAssertEqual(try PCAPReader.read(url: XCTUnwrap(status.files.first)).packets.count, 0)
    }

    func testAppendFailureAndCloseFailureBothRemainVisible() async throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let frames = [frame()]
        let probe = CloseProbe()
        let engine = CaptureEngine(sourceFactory: { _ in ScriptedSource(frames: frames, probe: probe) },
            sinkFactory: { _, _ in FailingSink(appendFails: true) }, automaticPolling: false)
        try await engine.start(interface: "lo0", directory: directory, authorized: true)
        let processed = await engine.processAvailablePackets()
        XCTAssertFalse(processed)
        let status = await engine.status()
        XCTAssertFalse(status.isRunning)
        XCTAssertEqual(status.packetCount, 0)
        XCTAssertTrue(status.failure?.contains("disk full") == true)
        XCTAssertTrue(status.failure?.contains("flush failed") == true)
        XCTAssertEqual(probe.count, 1)
    }

    func testFailedSinkCreationClosesOpenedSource() async throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let probe = CloseProbe()
        let engine = CaptureEngine(sourceFactory: { _ in ScriptedSource(frames: [], probe: probe) },
            sinkFactory: { _, _ in throw CaptureFileError.invalid("cannot create file") }, automaticPolling: false)
        do {
            try await engine.start(interface: "lo0", directory: directory, authorized: true)
            XCTFail("Sink failure must propagate")
        } catch {
            XCTAssertEqual(error.localizedDescription, "cannot create file")
        }
        XCTAssertEqual(probe.count, 1)
        let status = await engine.status()
        XCTAssertFalse(status.isRunning)
    }

    func testPreviewAndPollingAreBoundedWhileAllPacketsAreSaved() async throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let frames = Array(repeating: frame(), count: 300)
        let engine = CaptureEngine(sourceFactory: { _ in ScriptedSource(frames: frames) }, automaticPolling: false)
        try await engine.start(interface: "lo0", directory: directory, authorized: true)
        _ = await engine.processAvailablePackets()
        let first = await engine.status()
        XCTAssertEqual(first.packetCount, 128)
        _ = await engine.processAvailablePackets()
        _ = await engine.processAvailablePackets()
        try await engine.stop()
        let status = await engine.status()
        XCTAssertEqual(status.packetCount, 300)
        XCTAssertEqual(status.preview.count, 200)
        XCTAssertEqual(status.preview.first?.number, 101)
        XCTAssertEqual(try PCAPReader.read(url: XCTUnwrap(status.files.first)).packets.count, 300)
    }

    func testSecondStartIsRejectedAndRestartAfterStopHasNewSession() async throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let engine = CaptureEngine(sourceFactory: { _ in ScriptedSource(frames: []) }, automaticPolling: false)
        try await engine.start(interface: "lo0", directory: directory, authorized: true)
        let first = await engine.status()
        do {
            try await engine.start(interface: "lo0", directory: directory, authorized: true)
            XCTFail("Duplicate capture must be rejected")
        } catch { XCTAssertEqual(error.localizedDescription, Localization.current.text("キャプチャは実行中です。先に停止してください。")) }
        try await engine.stop()
        try await engine.start(interface: "lo0", directory: directory, authorized: true)
        let second = await engine.status()
        XCTAssertNotEqual(first.files.first, second.files.first)
        try await engine.stop()
    }

    func testStopReportsFlushFailure() async throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let engine = CaptureEngine(sourceFactory: { _ in ScriptedSource(frames: []) },
            sinkFactory: { _, _ in FailingSink(appendFails: false) }, automaticPolling: false)
        try await engine.start(interface: "lo0", directory: directory, authorized: true)
        do { try await engine.stop(); XCTFail("Flush error must propagate") }
        catch { XCTAssertEqual(error.localizedDescription, "flush failed") }
        let status = await engine.status()
        XCTAssertFalse(status.isRunning)
        XCTAssertTrue(status.failure?.contains("flush failed") == true)
    }

    private func temporaryDirectory() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    }
}

private final class CloseProbe: Sendable {
    private let state = OSAllocatedUnfairLock(initialState: 0)
    var count: Int { state.withLock { $0 } }
    func increment() { state.withLock { $0 += 1 } }
}

private final class ScriptedSource: CaptureSource {
    let linkType: Int32 = 1
    let warning: String? = "synthetic test source"
    private var frames: ArraySlice<CaptureFrame>
    private let statisticsFail: Bool
    private let readFail: Bool
    private let probe: CloseProbe?
    private var closed = false

    init(frames: [CaptureFrame], statisticsFail: Bool = false, readFail: Bool = false, probe: CloseProbe? = nil) {
        self.frames = frames[...]
        self.statisticsFail = statisticsFail
        self.readFail = readFail
        self.probe = probe
    }
    func next() throws -> CaptureFrame? {
        if readFail { throw CaptureFileError.invalid("read failed") }
        return frames.popFirst()
    }
    func statistics() throws -> CaptureStatistics {
        if statisticsFail { throw CaptureFileError.invalid("statistics unavailable") }
        return CaptureStatistics(kernelDrops: 7, interfaceDrops: 3)
    }
    func close() {
        guard !closed else { return }
        closed = true
        probe?.increment()
    }
    deinit { close() }
}

private final class FailingSink: CaptureSink {
    let bytesWritten: UInt64 = 24
    private let appendFails: Bool
    init(appendFails: Bool) { self.appendFails = appendFails }
    func append(_ packet: CapturedPacket) throws {
        if appendFails { throw CaptureFileError.invalid("disk full") }
    }
    func close() throws { throw CaptureFileError.invalid("flush failed") }
}

extension CapturePipelineTests {
    func testConcurrentLocalProxyAndSyntheticCaptureStop() async throws {
        guard let binary = ProcessInfo.processInfo.environment["NETWORKISPR_TEST_MITMDUMP"],
              FileManager.default.isExecutableFile(atPath: binary) else {
            throw XCTSkip("Set NETWORKISPR_TEST_MITMDUMP to the installed mitmdump binary")
        }
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: CaptureDataPolicyAuthorizer())
        try await policy.setActiveProfile(.testing)
        try await policy.setDisposition(.allow, for: .manageCertificates, in: .testing)
        try await policy.setDisposition(.allow, for: .networkConfiguration, in: .testing)
        let service = MitmproxyService(database: try FlowDatabase(fileURL: nil), securityPolicy: policy)
        let frames = [frame()]
        let engine = CaptureEngine(sourceFactory: { _ in ScriptedSource(frames: frames) }, automaticPolling: false)
        let capture = CaptureService(local: engine, helper: engine, registration: { .notRegistered }, securityPolicy: policy)
        let host = "127.0.0.1"
        let port = try XCTUnwrap(MitmproxyPortProbe.suggestAvailablePort(host: host, excluding: 0))
        let config = MitmproxyConfig(listenHost: host, listenPort: port, configDirectory: directory,
                                     binaryPathOverride: binary, forcePortPrecheck: true)
        var files = Set<URL>()
        do {
            for _ in 0..<2 {
                try await service.start(config: config)
                for _ in 0..<100 {
                    if !MitmproxyPortProbe.isPortAvailable(host: host, port: port) { break }
                    try await Task.sleep(for: .milliseconds(100))
                }
                let running = await service.status()
                XCTAssertTrue(running.isRunning)
                XCTAssertFalse(MitmproxyPortProbe.isPortAvailable(host: host, port: port))
                try await capture.start(interface: "lo0", directory: directory, authorized: true)
                _ = await engine.processAvailablePackets()
                async let first: Void = capture.stop()
                async let second: Void = capture.stop()
                async let proxy: Void = service.stop()
                await service.stop()
                _ = try await (first, second, proxy)
                let ended = await capture.status()
                let closed = await service.status()
                XCTAssertFalse(ended.isRunning || closed.isRunning)
                XCTAssertTrue(MitmproxyPortProbe.isPortAvailable(host: host, port: port))
                files.insert(try XCTUnwrap(ended.files.first))
                try await Task.sleep(for: .milliseconds(1100))
            }
            XCTAssertEqual(files.count, 2)
            for url in files {
                XCTAssertEqual(try PCAPReader.read(url: url).packets.map(\.data), frames.map(\.data))
            }
            let audit = await policy.snapshot().auditEvents
            XCTAssertTrue(audit.contains { $0.operation == .tlsDecryption && $0.outcome == .allowed })
        } catch {
            await service.stop()
            try? await capture.stop()
            throw error
        }
    }
}

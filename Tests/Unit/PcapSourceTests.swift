import XCTest
import CPcap
@testable import NetworkISPRCore

final class PcapSourceTests: XCTestCase {
    func testNativeLibpcapReadsWriterOutputWithoutCapturePrivileges() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let frame = Data(Array(repeating: UInt8(0), count: 12) + [0x08, 0x00]
            + [0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2]
            + [0x13, 0x88, 0x27, 0x0f, 0, 8, 0, 0])
        let writer = try PCAPWriter(url: url, linkType: 1)
        try writer.append(CapturedPacket(number: 1, timestamp: Date(timeIntervalSince1970: 123.25),
                                        wireLength: 90, data: frame, linkType: 1))
        try writer.close()
        var buffer = [CChar](repeating: 0, count: Int(PCAP_ERRBUF_SIZE))
        let handle = try XCTUnwrap(pcap_open_offline(url.path, &buffer))
        let source = try PcapCaptureSource(takingOwnershipOf: handle)
        defer { source.close() }
        XCTAssertEqual(source.linkType, 1)
        XCTAssertNil(source.warning)
        let actual = try XCTUnwrap(source.next())
        XCTAssertEqual(actual.data, frame)
        XCTAssertEqual(actual.wireLength, 90)
        XCTAssertEqual(actual.timestamp.timeIntervalSince1970, 123.25, accuracy: 0.000001)
        XCTAssertThrowsError(try source.next(), "Offline EOF must not be reported as a live timeout")
        XCTAssertThrowsError(try source.statistics(), "Offline files cannot provide live drop statistics")
        source.close()
        source.close()
        XCTAssertThrowsError(try source.next())
        XCTAssertThrowsError(try source.statistics())
    }

    func testNativeLibpcapDriverPropagatesReadFailure() throws {
        let handle = try XCTUnwrap(pcap_open_dead(1, 262144))
        let source = try PcapCaptureSource(takingOwnershipOf: handle, warning: "test warning")
        defer { source.close() }
        XCTAssertEqual(source.warning, "test warning")
        XCTAssertThrowsError(try source.next()) { error in
            XCTAssertTrue(error.localizedDescription.contains("(-1)"))
        }
    }

    func testWriterOutputIsReadableByIndependentTCPdump() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let data = Data(Array(repeating: UInt8(0), count: 12) + [0x08, 0x00]
            + [0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2]
            + [0x13, 0x88, 0x27, 0x0f, 0, 8, 0, 0])
        let writer = try PCAPWriter(url: url, linkType: 1)
        try writer.append(CapturedPacket(number: 1, timestamp: Date(timeIntervalSince1970: 123.25),
                                        wireLength: 42, data: data, linkType: 1))
        try writer.close()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/sbin/tcpdump")
        process.arguments = ["-nn", "-r", url.path]
        let output = Pipe()
        let diagnostics = Pipe()
        process.standardOutput = output
        process.standardError = diagnostics
        try process.run()
        let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0)
        XCTAssertTrue(text.contains("192.0.2.1.5000 > 198.51.100.2.9999"))
        XCTAssertTrue(text.contains("UDP, length 0"))
    }
}

extension PcapSourceTests {
    func testScopedClientPCAPRoundTrip() async throws {
        let environment = ProcessInfo.processInfo.environment
        guard let path = environment["NETWORKISPR_CLIENT_PCAP"],
              let client = environment["NETWORKISPR_CLIENT_IPV4"], !client.isEmpty else {
            throw XCTSkip("Requires an explicitly selected client and isolated PCAP")
        }
        let analysis = PCAPAnalysisService(securityPolicy: SecurityPolicyEngine(fileURL: nil))
        let capture = try await analysis.read(url: URL(fileURLWithPath: path))
        guard !capture.packets.isEmpty, !capture.hasMore,
              capture.packets.allSatisfy({ $0.summary.source == client || $0.summary.destination == client }) else {
            return XCTFail("Expected a bounded capture of the selected client only")
        }
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        // Replay through the actual session lifecycle. No live interface is opened.
        let policy = SecurityPolicyEngine(fileURL: nil)
        let engine = CaptureEngine(sourceFactory: { _ in ReplaySource(capture) },
                                   automaticPolling: false, securityPolicy: policy)
        let service = CaptureService(local: engine, helper: engine, registration: { .notRegistered },
                                     securityPolicy: policy)
        try await service.start(interface: "lo0", directory: directory, authorized: true)
        for _ in stride(from: 0, to: capture.packets.count, by: 128) {
            let running = await engine.processAvailablePackets()
            XCTAssertTrue(running)
        }
        try await service.stop()
        let status = await service.status()
        XCTAssertFalse(status.isRunning)
        XCTAssertNil(status.failure)
        XCTAssertEqual(status.packetCount, capture.packets.count)
        XCTAssertEqual(status.files.count, 1)
        let saved = try await analysis.read(url: XCTUnwrap(status.files.first))
        XCTAssertEqual(saved.linkType, capture.linkType)
        XCTAssertEqual(saved.packets.count, capture.packets.count)
        for (original, copy) in zip(capture.packets, saved.packets) {
            XCTAssertTrue(original.data == copy.data)
            XCTAssertEqual(original.wireLength, copy.wireLength)
            XCTAssertEqual(original.timestamp.timeIntervalSince1970, copy.timestamp.timeIntervalSince1970, accuracy: 0.000002)
        }
        print("Verified client PCAP records:", saved.packets.count)
    }
}

private final class ReplaySource: CaptureSource {
    let linkType: Int32
    let warning: String? = nil
    private var packets: Array<CapturedPacket>.Iterator

    init(_ capture: PCAPImport) {
        linkType = capture.linkType
        packets = capture.packets.makeIterator()
    }

    func next() throws -> CaptureFrame? {
        packets.next().map { CaptureFrame(timestamp: $0.timestamp, wireLength: $0.wireLength, data: $0.data) }
    }

    func statistics() throws -> CaptureStatistics { .init(kernelDrops: 0, interfaceDrops: 0) }
    func close() {}
}

extension PcapSourceTests {
    func testClientFilterRejectsInvalidScopeAndPreservesHelperRequest() throws {
        for invalid in ["", "192.0.2", "256.1.1.1", "192.0.2.1 or ip", "192.0.2.1\0", "::1"] {
            let request = HelperCaptureRequest(action: .start, interface: "lo0", authorized: true, clientIPv4: invalid)
            XCTAssertThrowsError(try HelperCaptureRequest.decode(JSONEncoder().encode(request)))
        }
        let scoped = HelperCaptureRequest(action: .start, interface: "lo0", authorized: true, clientIPv4: "192.0.2.1")
        XCTAssertEqual(try HelperCaptureRequest.decode(JSONEncoder().encode(scoped)).clientIPv4, "192.0.2.1")
        let wrong = HelperCaptureRequest(action: .stop, clientIPv4: "192.0.2.1")
        XCTAssertThrowsError(try HelperCaptureRequest.decode(JSONEncoder().encode(wrong)))
    }

    func testClientFilterUsesNativeLibpcapBeforeDelivery() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try PCAPWriter(url: url, linkType: 1)
        for (n, pair) in [(2, 3), (1, 2), (4, 5), (2, 1)].enumerated() {
            let bytes = Data(Array(repeating: UInt8(0), count: 12) + [8, 0, 69, 0, 0, 20, 0, 0, 0, 0, 64, 1,
                0, 0, 192, 0, 2, UInt8(pair.0), 192, 0, 2, UInt8(pair.1)])
            try writer.append(.init(number: n, timestamp: Date(), wireLength: UInt32(bytes.count), data: bytes, linkType: 1))
        }
        try writer.close()
        var error = [CChar](repeating: 0, count: Int(PCAP_ERRBUF_SIZE))
        let source = try PcapCaptureSource(takingOwnershipOf: XCTUnwrap(pcap_open_offline(url.path, &error)))
        defer { source.close() }
        try source.restrictToClient("192.0.2.1")
        XCTAssertEqual(try source.next()?.data[29], 1)
        XCTAssertEqual(try source.next()?.data[33], 1)
        XCTAssertThrowsError(try source.next())
    }
}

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
            XCTAssertTrue(error.localizedDescription.contains("取得が停止"))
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

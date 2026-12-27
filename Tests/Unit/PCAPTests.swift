import XCTest
@testable import NetworkISPRCore

private struct PCAPPolicyTestAuthorizer: SecurityPolicyAdminAuthorizing {
    func authorizePolicyChange() async -> Bool { true }
}

final class PCAPTests: XCTestCase {
    func testOfflineAnalysisPolicyDenialPrecedesPCAPFileAccess() async throws {
        let missingFile = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)

        for (disposition, expectedOutcome) in [
            (SecurityDisposition.ask, SecurityPolicyAuditOutcome.approvalRequired),
            (.deny, .denied)
        ] {
            let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: PCAPPolicyTestAuthorizer())
            try await policy.setDisposition(disposition, for: .trafficAnalysis, in: .secure)

            do {
                _ = try await PCAPAnalysisService(securityPolicy: policy).read(url: missingFile)
                XCTFail("Ask or Deny must stop offline analysis before PCAP file access.")
            } catch let error as SecurityPolicyError {
                switch (disposition, error) {
                case (.ask, .approvalRequired(operation: .trafficAnalysis, scope: "offline PCAP analysis")),
                     (.deny, .operationDenied(operation: .trafficAnalysis, scope: "offline PCAP analysis")):
                    break
                default:
                    XCTFail("Unexpected policy error: \(error)")
                }
            }

            let event = await policy.snapshot().auditEvents.last(where: { $0.operation == .trafficAnalysis })
            XCTAssertEqual(event?.outcome, expectedOutcome)
            XCTAssertEqual(event?.scope, "offline PCAP analysis")
        }
    }

    func testOfflineAnalysisServiceReadsPCAPWhenPolicyAllows() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try PCAPWriter(url: url, linkType: 1)
        try writer.append(CapturedPacket(number: 1, timestamp: Date(timeIntervalSince1970: 123.25),
                                         wireLength: 3, data: Data([1, 2, 3]), linkType: 1))
        try writer.close()
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: PCAPPolicyTestAuthorizer())
        let result = try await PCAPAnalysisService(securityPolicy: policy).read(url: url)

        XCTAssertEqual(result.packets.map(\.data), [Data([1, 2, 3])])
        let event = await policy.snapshot().auditEvents.last(where: { $0.operation == .trafficAnalysis })
        XCTAssertEqual(event?.outcome, .allowed)
    }

    func testBigEndianNanosecondPCAPFromExternalLayout() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let bytes: [UInt8] = [0xa1, 0xb2, 0x3c, 0x4d, 0, 2, 0, 4,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 1,
            0, 0, 0, 123, 0x07, 0x5b, 0xcd, 0x15, 0, 0, 0, 1, 0, 0, 0, 100, 0x77]
        try Data(bytes).write(to: url)
        let result = try PCAPReader.read(url: url)
        XCTAssertEqual(result.packets.count, 1)
        XCTAssertEqual(result.packets[0].data, Data([0x77]))
        XCTAssertEqual(result.packets[0].wireLength, 100)
        XCTAssertEqual(result.packets[0].timestamp.timeIntervalSince1970, 123.123456789, accuracy: 0.000001)
    }

    func testOversizedRecordLengthIsRejectedBeforeAllocatingPayload() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let bytes: [UInt8] = [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 1, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        try Data(bytes).write(to: url)
        XCTAssertThrowsError(try PCAPReader.read(url: url))
    }

    func testWriterRejectsInvalidDatesAndWritesAfterClose() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try PCAPWriter(url: url, linkType: 1)
        XCTAssertThrowsError(try writer.append(CapturedPacket(number: 1, timestamp: Date(timeIntervalSince1970: -.infinity),
                                                              wireLength: 0, data: Data(), linkType: 1)))
        try writer.close()
        try writer.close()
        XCTAssertThrowsError(try writer.append(CapturedPacket(number: 1, timestamp: Date(), wireLength: 0, data: Data(), linkType: 1)))
        XCTAssertThrowsError(try PCAPReader.read(url: url, limit: 0))
    }

    func testRoundTripPreservesTimestampWireLengthAndBytes() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let record = CapturedPacket(number: 1, timestamp: Date(timeIntervalSince1970: 123.25),
                                    wireLength: 100, data: Data([1, 2, 3]), linkType: 1)
        let writer = try PCAPWriter(url: url, linkType: 1)
        try writer.append(record)
        try writer.close()
        let result = try PCAPReader.read(url: url)
        XCTAssertEqual(result.linkType, 1)
        XCTAssertEqual(result.packets.count, 1)
        XCTAssertEqual(result.packets[0].data, record.data)
        XCTAssertEqual(result.packets[0].wireLength, 100)
        XCTAssertEqual(result.packets[0].timestamp.timeIntervalSince1970, 123.25, accuracy: 0.000001)
    }

    func testMalformedFileRejected() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        try Data([0, 1, 2]).write(to: url)
        XCTAssertThrowsError(try PCAPReader.read(url: url))
    }

    func testPCAPNGIsExplicitlyUnsupported() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        try Data([0x0a, 0x0d, 0x0d, 0x0a] + Array(repeating: 0, count: 20)).write(to: url)
        XCTAssertThrowsError(try PCAPReader.read(url: url)) { error in
            XCTAssertTrue(error.localizedDescription.contains("PCAPNG"))
        }
    }

    func testRecordLimitIsReported() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try PCAPWriter(url: url, linkType: 1)
        for number in 1...3 {
            try writer.append(CapturedPacket(number: number, timestamp: Date(), wireLength: 1, data: Data([0]), linkType: 1))
        }
        try writer.close()
        let result = try PCAPReader.read(url: url, limit: 2)
        XCTAssertEqual(result.packets.count, 2)
        XCTAssertTrue(result.hasMore)
    }

    func testWriterDoesNotOverwriteExistingFile() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        try Data([0x77]).write(to: url)
        XCTAssertThrowsError(try PCAPWriter(url: url, linkType: 1))
        XCTAssertEqual(try Data(contentsOf: url), Data([0x77]))
    }

    func testRecordWithCapturedLengthAboveWireLengthRejected() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try PCAPWriter(url: url, linkType: 1)
        XCTAssertThrowsError(try writer.append(CapturedPacket(number: 1, timestamp: Date(), wireLength: 1,
                                                             data: Data([0, 1]), linkType: 1)))
        try writer.close()
    }
}

extension PCAPTests {
    func testInterruptedSessionIsNotReportedAsComplete() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("first.pcap")
        let writer = try PCAPWriter(url: file, linkType: 1)
        for i in 1...2 {
            try writer.append(CapturedPacket(number: i, timestamp: Date(timeIntervalSince1970: Double(i)),
                wireLength: 4, data: Data([0,1,2,3]), linkType: 1))
        }
        try writer.close()
        let attrs = try FileManager.default.attributesOfItem(atPath: file.path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        let preview = try PCAPReader.read(url: file, limit: 1)
        XCTAssertTrue(preview.hasMore)
        XCTAssertEqual(preview.packets.count, 1)
        let bytes = try Data(contentsOf: file)
        let damaged = dir.appendingPathComponent("interrupted.pcap")
        for n in [1, 12] {
            try bytes.dropLast(n).write(to: damaged)
            XCTAssertThrowsError(try PCAPReader.read(url: damaged))
        }
        XCTAssertThrowsError(try PCAPWriter(url: file, linkType: 1))
        XCTAssertEqual(try PCAPReader.read(url: file).packets.map(\.timestamp.timeIntervalSince1970), [1,2])
    }
}

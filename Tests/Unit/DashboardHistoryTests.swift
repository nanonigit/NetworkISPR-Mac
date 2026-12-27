import CryptoKit
import XCTest
import SQLite3
@testable import NetworkISPRCore

private struct DashboardTestAdmin: SecurityPolicyAdminAuthorizing {
    func authorizePolicyChange() async -> Bool { true }
}

final class DashboardHistoryTests: XCTestCase {
    func testCursorAgainstSQLite() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("synthetic.sqlite")
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: DashboardTestAdmin())
        try await policy.setDisposition(.allow, for: .deleteTrafficData, in: .secure)
        let db = try FlowDatabase(fileURL: url, securityPolicy: policy)
        let now = Date()
        var reader: OpaquePointer?
        XCTAssertEqual(sqlite3_open_v2(url.path, &reader, SQLITE_OPEN_READONLY, nil), SQLITE_OK)
        defer { sqlite3_close(reader) }
        func verify(_ n: Int, _ client: String? = nil, _ range: DashboardTimeRange = .all) async throws {
            let low = now.addingTimeInterval(-(range.intervalSeconds ?? 20000))
            let base = DashboardMetricsAggregator.build(flows: [],packets: [],rules: .init(),baselines: [],mcpAudit: [],timeRange: range,selectedDevice: client,now: now)
            let result = try await db.dashboard(base: base,from: low,through: now,baselines: [])
            let snap = result.snapshot
            var stmt: OpaquePointer?
            let sql = "SELECT count(*),sum(length(request_body)+length(response_body)),sum(status_code>=400) FROM http_flows WHERE started_at>=? AND (? IS NULL OR client_address=?)"
            XCTAssertEqual(sqlite3_prepare_v2(reader,sql,-1,&stmt,nil), SQLITE_OK)
            defer { sqlite3_finalize(stmt) }
            sqlite3_bind_double(stmt,1,low.timeIntervalSince1970)
            if let client {
                for i: Int32 in [2,3] { sqlite3_bind_text(stmt,i,client,-1,unsafeBitCast(-1,to:sqlite3_destructor_type.self)) }
            }
            XCTAssertEqual(sqlite3_step(stmt),SQLITE_ROW)
            let expected = Int(sqlite3_column_int(stmt,0))
            XCTAssertEqual(result.total,n)
            XCTAssertEqual(snap.filteredFlowCount,expected)
            XCTAssertEqual(snap.httpProtocolSlices.reduce(0){$0+$1.count},expected)
            XCTAssertEqual(snap.httpStatusBuckets.reduce(0){$0+$1.count},expected)
            XCTAssertEqual(snap.devices.reduce(0){$0+$1.flowCount},expected)
            XCTAssertEqual(snap.topHosts.reduce(0){$0+$1.flowCount},expected)
            XCTAssertEqual(result.volume.values.reduce(0,+),Int(sqlite3_column_int(stmt,1)))
            XCTAssertEqual(result.failures.values.reduce(0,+),Int(sqlite3_column_int(stmt,2)))
            print("DB=\(n) client=\(client ?? "*") range=\(range.rawValue) SQL=\(expected) dashboard=\(snap.filteredFlowCount) bytes=\(snap.totalObservedBytes) errors=\(result.errors)")
        }
        try await verify(0)
        var start = 0
        for n in [501,1000,10000] {
            var batch = [HTTPFlow]()
            for i in start..<n {
                batch.append(HTTPFlow(id: String(i),startedAt: now.addingTimeInterval(-Double(i)),method:"GET",scheme:"https",host:"h\(i%4).test",port:443,path:"/",httpVersion:"HTTP/2",clientAddress:i%2==0 ? "a":"b",statusCode:i%5==0 ? 404:200,responseBody:Data([1,2,3]),tlsState:.plaintext))
            }
            try await db.upsertBatch(batch)
            try await verify(n)
            start = n
        }
        try await verify(10000)
        let writer = try FlowDatabase(fileURL: url, securityPolicy: policy)
        try await writer.upsertBatch([HTTPFlow(id: "0", startedAt: now, method: "GET", scheme: "https",
            host: "edited.test", port: 443, path: "/", clientAddress: "a", statusCode: 404,
            responseBody: Data(repeating: 1, count: 19), tlsState: .plaintext)])
        try await verify(10000)
        for range in DashboardTimeRange.allCases { try await verify(10000,"a",range) }
        try await verify(10000,"b",.last5m)
        try await db.deleteFlow(id:"0")
        try await verify(9999)
        try await verify(9999,"a",.last1m)
    }

    func testEncryptedWindow() async throws {
        let db = try FlowDatabase(fileURL:nil,payloadKey:SymmetricKey(size:.bits256),securityPolicy:SecurityPolicyEngine(fileURL:nil))
        let date = Date(timeIntervalSince1970:1700000000)
        for i in 0...2 {
            try await db.upsert(HTTPFlow(id:String(i),startedAt:date.addingTimeInterval(Double(i)),method:"GET",scheme:"https",host:"local.test",port:443,path:"/",httpVersion:"HTTP/2",requestBody:Data([1,2]),responseBody:Data([3]),tlsState:.failed(reason:"bad_certificate")))
        }
        let base = DashboardMetricsAggregator.build(flows:[],packets:[],rules:.init(),baselines:[],mcpAudit:[],timeRange:.custom)
        let result = try await db.dashboard(base:base,from:date.addingTimeInterval(1),through:date.addingTimeInterval(1),baselines:[],evidence:["1"])
        XCTAssertTrue(result.encrypted)
        XCTAssertEqual(result.total,3)
        XCTAssertEqual(result.snapshot.filteredFlowCount,1)
        XCTAssertEqual(result.snapshot.pinningSuspectCount,1)
        XCTAssertEqual(result.snapshot.tlsFailureCount,1)
        XCTAssertEqual(result.sent,2)
        XCTAssertEqual(result.received,1)
        XCTAssertEqual(result.matches,["1"])
        print("custom encrypted rows=\(result.snapshot.filteredFlowCount) bytes=\(result.snapshot.totalObservedBytes) pins=\(result.snapshot.pinningSuspectCount)")
    }

    func testSingleLink() throws {
        var history = LinkHistory()
        XCTAssertNil(history.average)
        for t in 0...130 {
            history.sample(.init(name:"en0",instant:Double(t)*2,rx:UInt64(t*100),tx:UInt64(t*25),incoming:UInt64(t*6),outgoing:UInt64(t*2)))
        }
        XCTAssertEqual(history.points.count,120)
        XCTAssertEqual(history.average,500)
        XCTAssertEqual(history.peak,500)
        XCTAssertEqual(history.points.last?.receivedPPS,3)
        XCTAssertEqual(history.points.last?.sentPPS,1)
        XCTAssertEqual(history.rx,13000)
        print("rates bps=\(history.peak) history=\(history.points.count) rx=\(history.rx)")
        history.sample(.init(name:"en1",instant:270,rx:1,tx:0,incoming:0,outgoing:0))
        XCTAssertTrue(history.points.isEmpty)
        XCTAssertNil(LinkReading.read("invalid-link"))
        let observed = try XCTUnwrap(LinkReading.read("lo0"))
        print("live IFMIB=\(observed.name)")
    }
}

extension DashboardHistoryTests {
    func testChangingEncryptedHistoryAndWindowExpiry() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("synthetic.sqlite")
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: DashboardTestAdmin())
        try await policy.setDisposition(.allow, for: .deleteTrafficData, in: .secure)
        let key = SymmetricKey(size: .bits256)
        let db = try FlowDatabase(fileURL: url, payloadKey: key, securityPolicy: policy)
        let writer = try FlowDatabase(fileURL: url, payloadKey: key, securityPolicy: policy)
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        var reader: OpaquePointer?
        XCTAssertEqual(sqlite3_open_v2(url.path, &reader, SQLITE_OPEN_READONLY, nil), SQLITE_OK)
        defer { sqlite3_close(reader) }
        func verify(_ range: DashboardTimeRange, _ elapsed: Double, _ expected: Int) async throws {
            let end = now.addingTimeInterval(elapsed)
            let start = end.addingTimeInterval(-(try XCTUnwrap(range.intervalSeconds)))
            let base = DashboardMetricsAggregator.build(flows: [], packets: [], rules: .init(), baselines: [],
                mcpAudit: [], timeRange: range, now: end)
            let result = try await db.dashboard(base: base, from: start, through: end, baselines: [])
            var stmt: OpaquePointer?
            let sql = "SELECT count(*) FROM http_flows WHERE started_at BETWEEN ? AND ?"
            XCTAssertEqual(sqlite3_prepare_v2(reader, sql, -1, &stmt, nil), SQLITE_OK)
            defer { sqlite3_finalize(stmt) }
            sqlite3_bind_double(stmt, 1, start.timeIntervalSince1970)
            sqlite3_bind_double(stmt, 2, end.timeIntervalSince1970)
            XCTAssertEqual(sqlite3_step(stmt), SQLITE_ROW)
            XCTAssertEqual(Int(sqlite3_column_int(stmt, 0)), expected)
            XCTAssertTrue(result.encrypted)
            XCTAssertEqual(result.snapshot.filteredFlowCount, expected)
            XCTAssertEqual(result.volume.values.reduce(0,+), expected * 3)
        }
        for batch in 0..<20 {
            let flows = (0..<50).map { index in
                HTTPFlow(id: String(batch * 50 + index), startedAt: now, method: "GET", scheme: "https",
                    host: "fixture.test", port: 443, path: "/", statusCode: 200,
                    responseBody: Data([1,2,3]), tlsState: .unverified)
            }
            try await writer.upsertBatch(flows)
            try await verify(.last1m, 0, (batch + 1) * 50)
        }
        try await writer.deleteFlow(id: "0")
        try await verify(.last1m, 0, 999)
        // A separate SQLite process edits only this disposable fixture's time metadata.
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/sqlite3")
        process.arguments = [url.path, "UPDATE http_flows SET started_at=started_at-100 WHERE id='1'"]
        try process.run()
        process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0)
        try await verify(.last1m, 0, 998)
        try await verify(.last1m, 60, 998)
        try await verify(.last1m, 61, 0)
        try await verify(.last5m, 0, 999)
        try await verify(.last5m, 300, 998)
        try await verify(.last5m, 301, 0)
    }
}

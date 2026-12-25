import XCTest
@testable import NetworkISPRCore

final class DashboardMetricsTests: XCTestCase {
    func testExclusiveHTTPProtocolClassificationAndStatusBuckets() {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        let flows = [
            // WebSocket over HTTPS must classify ONLY as WebSocket
            HTTPFlow(id: "f-ws", startedAt: now, method: "GET", scheme: "wss", host: "ws.test", port: 443, path: "/live", httpVersion: "HTTP/2", clientAddress: "192.168.2.10", statusCode: 101, tlsState: .decrypted(alpn: "h2", tlsVersion: "TLSv1.3")),
            // HTTP/2 over HTTPS must classify ONLY as HTTP/2
            HTTPFlow(id: "f-h2", startedAt: now, method: "GET", scheme: "https", host: "api.test", port: 443, path: "/v2", httpVersion: "HTTP/2", clientAddress: "192.168.2.10", statusCode: 200, responseBody: Data(repeating: 0x41, count: 100), tlsState: .decrypted(alpn: "h2", tlsVersion: "TLSv1.3")),
            // HTTP/1.1 HTTPS -> Other HTTPS
            HTTPFlow(id: "f-https", startedAt: now, method: "POST", scheme: "https", host: "api.test", port: 443, path: "/v1", httpVersion: "HTTP/1.1", clientAddress: "192.168.2.11", statusCode: 502, tlsState: .decrypted(alpn: "http/1.1", tlsVersion: "TLSv1.3")),
            // Plaintext HTTP -> Other HTTP
            HTTPFlow(id: "f-http", startedAt: now, method: "GET", scheme: "http", host: "plain.test", port: 80, path: "/", httpVersion: "HTTP/1.1", clientAddress: "192.168.2.11", statusCode: 404, tlsState: .plaintext),
            // TLS Failed
            HTTPFlow(id: "f-tls-fail", startedAt: now, method: "CONNECT", scheme: "https", host: "pinned.test", port: 443, path: "/", httpVersion: "HTTP/1.1", clientAddress: "192.168.2.10", tlsState: .failed(reason: "bad_certificate"))
        ]

        let snap = DashboardMetricsAggregator.build(
            flows: flows,
            packets: [],
            rules: TrafficRuleSet(
                rewriteRules: [RewriteRule(name: "R1", enabled: true)],
                faultSimulation: FaultSimulationConfig(enabled: true, mode: .drop502, probabilityPercent: 50)
            ),
            baselines: [],
            mcpAudit: [],
            timeRange: .all,
            selectedDevice: nil,
            now: now
        )

        let totalFromSlices = snap.httpProtocolSlices.reduce(0) { $0 + $1.count }
        XCTAssertEqual(totalFromSlices, flows.count)
        XCTAssertEqual(snap.httpProtocolSlices.first { $0.kind == .webSocket }?.count, 1)
        XCTAssertEqual(snap.httpProtocolSlices.first { $0.kind == .http2 }?.count, 1)
        XCTAssertEqual(snap.httpProtocolSlices.first { $0.kind == .otherHTTPS }?.count, 2) // f-https + f-tls-fail
        XCTAssertEqual(snap.httpProtocolSlices.first { $0.kind == .otherHTTP }?.count, 1)

        XCTAssertEqual(snap.tlsFailureCount, 1)
        XCTAssertEqual(snap.pinningSuspectCount, 1)
        XCTAssertEqual(snap.activeRuleCount, 2) // 1 rewrite + 1 fault
        XCTAssertTrue(snap.faultSimulationActive)
        XCTAssertEqual(snap.topHosts.first?.host, "api.test")
        XCTAssertEqual(snap.topHosts.first?.flowCount, 2)
        XCTAssertEqual(snap.devices.count, 2)
    }

    func testTimeRangeAndDeviceFilteringAndEventDeduplication() {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        let recentFlow = HTTPFlow(id: "f-new", startedAt: now.addingTimeInterval(-60), method: "GET", scheme: "https", host: "a.test", port: 443, path: "/", clientAddress: "10.0.0.2", statusCode: 200)
        let oldFlow = HTTPFlow(id: "f-old", startedAt: now.addingTimeInterval(-3600), method: "GET", scheme: "https", host: "b.test", port: 443, path: "/", clientAddress: "10.0.0.2", statusCode: 200)
        let otherDeviceFlow = HTTPFlow(id: "f-other", startedAt: now.addingTimeInterval(-30), method: "GET", scheme: "https", host: "c.test", port: 443, path: "/", clientAddress: "10.0.0.3", statusCode: 200)

        let dupAudit = MCPAuditEntry(id: "aud-1", timestamp: now, sessionID: "s1", direction: .inboundServer, toolName: "list_flows", category: .readOnlyMetadata, decision: .allowed, detail: "ok")
        let snap = DashboardMetricsAggregator.build(
            flows: [recentFlow, oldFlow, otherDeviceFlow],
            packets: [],
            rules: TrafficRuleSet(),
            baselines: [],
            mcpAudit: [dupAudit, dupAudit],
            timeRange: .last15m,
            selectedDevice: "10.0.0.2",
            now: now
        )

        XCTAssertEqual(snap.totalLoadedFlowCount, 3)
        XCTAssertEqual(snap.filteredFlowCount, 1)
        XCTAssertEqual(snap.availableDevices, ["10.0.0.2", "10.0.0.3"])
        XCTAssertEqual(snap.recentEvents.count, 1) // deduplicated!
    }

    func testUnknownDeviceFilteringAndStableWarningTimestamp() {
        let now = Date(timeIntervalSince1970: 1_760_000_500)
        let observedAt = Date(timeIntervalSince1970: 1_760_000_100)
        let unknownFlowNil = HTTPFlow(id: "f-nil", startedAt: now, method: "GET", scheme: "https", host: "u1.test", port: 443, path: "/", clientAddress: nil, statusCode: 200)
        let unknownFlowEmpty = HTTPFlow(id: "f-empty", startedAt: now, method: "GET", scheme: "https", host: "u2.test", port: 443, path: "/", clientAddress: "", statusCode: 200)
        let knownFlow = HTTPFlow(id: "f-known", startedAt: now, method: "GET", scheme: "https", host: "k.test", port: 443, path: "/", clientAddress: "192.168.2.5", statusCode: 200)

        let snap = DashboardMetricsAggregator.build(
            flows: [unknownFlowNil, unknownFlowEmpty, knownFlow],
            packets: [],
            rules: TrafficRuleSet(),
            baselines: [],
            mcpAudit: [],
            warnings: ["USB warning"],
            warningsObservedAt: observedAt,
            timeRange: .all,
            selectedDevice: DashboardMetricsAggregator.unknownDeviceID,
            now: now
        )

        XCTAssertTrue(snap.availableDevices.contains(DashboardMetricsAggregator.unknownDeviceID))
        XCTAssertEqual(snap.filteredFlowCount, 2)
        XCTAssertEqual(snap.devices.first { $0.deviceID == DashboardMetricsAggregator.unknownDeviceID }?.flowCount, 2)
        let warningEvent = snap.recentEvents.first { $0.source == .systemWarning }
        XCTAssertEqual(warningEvent?.timestamp, observedAt)
    }
}

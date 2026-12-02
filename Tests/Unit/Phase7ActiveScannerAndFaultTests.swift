import XCTest
@testable import NetworkISPRCore

private actor MockScanTransport: HTTPTransport {
    let handler: @Sendable (HTTPExecutionRequest) async throws -> HTTPExecutionResponse
    var sentRequests: [HTTPExecutionRequest] = []

    init(handler: @escaping @Sendable (HTTPExecutionRequest) async throws -> HTTPExecutionResponse) {
        self.handler = handler
    }

    func send(_ request: HTTPExecutionRequest) async throws -> HTTPExecutionResponse {
        sentRequests.append(request)
        return try await handler(request)
    }

    func count() -> Int { sentRequests.count }
}

private struct ActiveScanPolicyTestAuthorizer: SecurityPolicyAdminAuthorizing {
    func authorizePolicyChange() async -> Bool { true }
}

final class Phase7ActiveScannerAndFaultTests: XCTestCase {
    func testActiveScannerIsDisabledByDefaultAndRejectsOutOfScopeHost() async throws {
        let transport = MockScanTransport { _ in
            HTTPExecutionResponse(statusCode: 200, headers: [], body: Data(), durationMs: 1.0)
        }
        let securityPolicy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ActiveScanPolicyTestAuthorizer())
        try await securityPolicy.setDisposition(.allow, for: .activeScan, in: .secure)
        let scanner = ActiveScannerService(transport: transport, securityPolicy: securityPolicy)

        // Default config has enabled == false
        do {
            _ = try await scanner.scan(targetURL: "https://allowed.test/api", config: ActiveScanConfig(approvedHosts: ["allowed.test"]))
            XCTFail("Expected scannerDisabled")
        } catch ActiveScanError.scannerDisabled {}

        // Enabled but target host not in approvedHosts
        do {
            _ = try await scanner.scan(
                targetURL: "https://unapproved.test/api",
                config: ActiveScanConfig(enabled: true, approvedHosts: ["allowed.test"])
            )
            XCTFail("Expected outOfScope")
        } catch ActiveScanError.outOfScope {}

        let defaultPolicyScanner = ActiveScannerService(
            transport: transport,
            securityPolicy: SecurityPolicyEngine(fileURL: nil)
        )
        do {
            _ = try await defaultPolicyScanner.scan(
                targetURL: "https://allowed.test/api",
                config: ActiveScanConfig(enabled: true, approvedHosts: ["allowed.test"])
            )
            XCTFail("The secure profile must block active scans until an administrator allows them.")
        } catch SecurityPolicyError.operationDenied(operation: .activeScan, scope: "allowed.test") {}

        let sent = await transport.count()
        XCTAssertEqual(sent, 0)
    }

    func testActiveScannerBlocksOutOfScopeRedirectWithoutFollowing() async throws {
        let transport = MockScanTransport { req in
            // Target returns 302 pointing to an external unapproved domain
            HTTPExecutionResponse(
                statusCode: 302,
                headers: [HTTPHeader(name: "Location", value: "https://external-evil.example/landing")],
                body: Data(),
                durationMs: 2.0
            )
        }
        let securityPolicy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ActiveScanPolicyTestAuthorizer())
        try await securityPolicy.setDisposition(.allow, for: .activeScan, in: .secure)
        let scanner = ActiveScannerService(transport: transport, securityPolicy: securityPolicy)
        let config = ActiveScanConfig(enabled: true, approvedHosts: ["staging.local"], maxRequests: 1, requestsPerSecond: 20.0)
        let summary = try await scanner.scan(targetURL: "https://staging.local/login", config: config)

        XCTAssertEqual(summary.executedRequests, 1)
        XCTAssertEqual(summary.blockedRedirectCount, 1)
        XCTAssertTrue(summary.findings.contains { $0.redirectBlockedOutOfScope && $0.detail.contains("external-evil.example") })
        // Must NOT have sent a second request to external-evil.example
        let totalSent = await transport.count()
        XCTAssertEqual(totalSent, 1)
    }

    func testActiveScannerDetectsCORSReflectionAndTRACE() async throws {
        let transport = MockScanTransport { req in
            if req.method == "TRACE" {
                return HTTPExecutionResponse(statusCode: 200, headers: [], body: Data("TRACE /".utf8), durationMs: 2.0)
            }
            if let origin = req.headers.first(where: { $0.name == "Origin" })?.value {
                return HTTPExecutionResponse(
                    statusCode: 200,
                    headers: [HTTPHeader(name: "Access-Control-Allow-Origin", value: origin)],
                    body: Data(),
                    durationMs: 2.0
                )
            }
            return HTTPExecutionResponse(statusCode: 200, headers: [], body: Data(), durationMs: 2.0)
        }
        let securityPolicy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ActiveScanPolicyTestAuthorizer())
        try await securityPolicy.setDisposition(.allow, for: .activeScan, in: .secure)
        let scanner = ActiveScannerService(transport: transport, securityPolicy: securityPolicy)
        let config = ActiveScanConfig(enabled: true, approvedHosts: ["staging.local"], maxRequests: 10, requestsPerSecond: 20.0)
        let summary = try await scanner.scan(targetURL: "https://staging.local/api", config: config)

        XCTAssertTrue(summary.findings.contains { $0.checkName == "HTTP TRACE Probe" && $0.severity == .medium })
        XCTAssertTrue(summary.findings.contains { $0.checkName == "CORS Origin Reflection" && $0.severity == .high })
        XCTAssertTrue(summary.findings.contains { $0.checkName == "Baseline Security Headers" })
    }

    func testFaultSimulationScopingAndInstantKillSwitch() throws {
        var ruleSet = TrafficRuleSet(
            faultSimulation: FaultSimulationConfig(
                enabled: true,
                mode: .drop502,
                matcher: TrafficRuleMatcher(hostContains: "iot.local", pathContains: "/telemetry"),
                probabilityPercent: 100
            )
        )

        let targetFlow = HTTPFlow(method: "POST", scheme: "https", host: "iot.local", port: 443, path: "/telemetry/v1")
        let otherFlow = HTTPFlow(method: "GET", scheme: "https", host: "other.example", port: 443, path: "/telemetry/v1")

        XCTAssertTrue(ruleSet.faultSimulation.matches(targetFlow))
        XCTAssertFalse(ruleSet.faultSimulation.matches(otherFlow))

        // Instant kill-switch disables everything immediately
        ruleSet.disableAllFaults()
        XCTAssertFalse(ruleSet.faultSimulation.enabled)
        XCTAssertEqual(ruleSet.faultSimulation.mode, .none)
        XCTAssertFalse(ruleSet.faultSimulation.matches(targetFlow))
    }

    func testQUICInspectorParsesLongHeaderV1V2ShortHeaderAndRejectsNonQUIC() throws {
        // QUIC v1 Initial Long Header: first byte 0xC0 (Long=1, Fixed=1, Type=00 Initial), version 0x00000001, DCID len=8, 8 bytes DCID, SCID len=4
        var quicV1 = Data([0xC0, 0x00, 0x00, 0x00, 0x01, 0x08])
        quicV1.append(Data(repeating: 0xAA, count: 8))
        quicV1.append(0x04)
        quicV1.append(Data(repeating: 0xBB, count: 4))

        let v1Meta = try XCTUnwrap(QUICInspector.inspect(udpPayload: quicV1, destinationPort: 443))
        XCTAssertEqual(v1Meta.headerForm, .longHeader)
        XCTAssertEqual(v1Meta.versionHex, "0x00000001")
        XCTAssertEqual(v1Meta.packetType, "Initial")
        XCTAssertEqual(v1Meta.dcidLength, 8)
        XCTAssertEqual(v1Meta.scidLength, 4)

        // QUIC v2 Initial Long Header: type bits = 01 -> 0xD0, version 0x6b3343cf
        let quicV2 = Data([0xD0, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x00])
        let v2Meta = try XCTUnwrap(QUICInspector.inspect(udpPayload: quicV2, destinationPort: 443))
        XCTAssertEqual(v2Meta.versionHex, "0x6b3343cf")
        XCTAssertEqual(v2Meta.packetType, "Initial")

        // Short Header 1-RTT on UDP/443: Long=0, Fixed=1 -> 0x40
        let shortHdr = Data([0x40, 0x11, 0x22, 0x33, 0x44, 0x55])
        let shortMeta = try XCTUnwrap(QUICInspector.inspect(udpPayload: shortHdr, destinationPort: 443))
        XCTAssertEqual(shortMeta.headerForm, .shortHeader)

        // Non-QUIC UDP on non-443 port (Fixed bit 0) -> nil
        XCTAssertNil(QUICInspector.inspect(udpPayload: Data([0x00, 0x01, 0x02, 0x03, 0x04, 0x05]), destinationPort: 53))
        XCTAssertFalse(QUICCapabilityMatrix.items.isEmpty)
    }
}

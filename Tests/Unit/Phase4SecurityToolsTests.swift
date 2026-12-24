import XCTest
import CryptoKit
@testable import NetworkISPRCore

private actor MockHTTPTransport: HTTPTransport {
    var received: [HTTPExecutionRequest] = []
    var delayMs: UInt64 = 0

    init(delayMs: UInt64 = 0) {
        self.delayMs = delayMs
    }

    func send(_ request: HTTPExecutionRequest) async throws -> HTTPExecutionResponse {
        if delayMs > 0 {
            try? await Task.sleep(nanoseconds: delayMs * 1_000_000)
        }
        received.append(request)
        return HTTPExecutionResponse(
            statusCode: 200,
            headers: [HTTPHeader(name: "X-Echo", value: request.urlString)],
            body: Data("echo:\(request.urlString)".utf8),
            durationMs: 3.5
        )
    }

    func recordedCount() -> Int { received.count }
    func recordedURLs() -> [String] { received.map(\.urlString) }
}

private struct SecurityToolsPolicyTestAuthorizer: SecurityPolicyAdminAuthorizing {
    func authorizePolicyChange() async -> Bool { true }
}

final class Phase4SecurityToolsTests: XCTestCase {
    func testProtectedFindingsReopenAndFollowSourceDeletion() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("flows.sqlite")
        let key = SymmetricKey(size: .bits256)
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: SecurityToolsPolicyTestAuthorizer())
        try await policy.setDisposition(.allow, for: .deleteTrafficData, in: .secure)
        let flow = HTTPFlow(method: "GET", scheme: "http", host: "localhost", port: 8080, path: "/demo",
                            requestHeaders: [.init(name: "Cookie", value: "synthetic")])
        do {
            let db = try FlowDatabase(fileURL: url, payloadKey: key, securityPolicy: policy)
            try await db.upsert(flow)
            _ = try await db.analyzeStoredFlows(ids: [flow.id], restore: false)
        }
        let reopened = try FlowDatabase(fileURL: url, payloadKey: key, securityPolicy: policy)
        let restored = try await reopened.analyzeStoredFlows(ids: [flow.id], restore: true)
        let title = try XCTUnwrap(restored.first?.title)
        for file in try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) {
            XCTAssertNil(try Data(contentsOf: file).range(of: Data(title.utf8)))
        }
        try await reopened.deleteFlow(id: flow.id)
        let deleted = try await reopened.analyzeStoredFlows(ids: [flow.id], restore: true)
        XCTAssertTrue(deleted.isEmpty)
    }

    func testStoredToolResultsFollowFlowsAndPolicy() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: SecurityToolsPolicyTestAuthorizer())
        try await policy.setDisposition(.allow, for: .deleteTrafficData, in: .secure)
        let db = try FlowDatabase(fileURL: nil, securityPolicy: policy)
        let flow = HTTPFlow(method: "GET", scheme: "http", host: "localhost", port: 8080, path: "/demo",
                            requestHeaders: [.init(name: "Cookie", value: "synthetic")])
        try await db.upsert(flow)
        let findings = try await db.analyzeStoredFlows(ids: [flow.id], restore: false)
        XCTAssertFalse(findings.isEmpty)
        let saved = try await db.analyzeStoredFlows(ids: [flow.id], restore: true)
        XCTAssertEqual(Set(saved.map(\.id)), Set(findings.map(\.id)))
        try await db.recordReplay(.init(request: .from(flow: flow), response: nil, errorMessage: "fixture"))
        let receipts = try await db.replayReceipts()
        XCTAssertEqual(receipts.map(\.method), ["GET"])
        try await db.deleteAllFlows()
        let empty = try await db.analyzeStoredFlows(ids: [flow.id], restore: true)
        let cleared = try await db.replayReceipts()
        XCTAssertTrue(empty.isEmpty && cleared.isEmpty)
        try await policy.setDisposition(.deny, for: .trafficAnalysis, in: .secure)
        do {
            _ = try await db.analyzeStoredFlows(ids: [flow.id], restore: true)
            XCTFail("Read bypassed policy")
        } catch is SecurityPolicyError {}
    }

    func testDecoderRoundTripsAndJWTInspect() throws {
        let original = "hello world & <test>=1"
        let urlEnc = try TransformCodec.apply(.urlEncode, to: original)
        XCTAssertEqual(try TransformCodec.apply(.urlDecode, to: urlEnc), original)

        let b64 = try TransformCodec.apply(.base64Encode, to: original)
        XCTAssertEqual(try TransformCodec.apply(.base64Decode, to: b64), original)

        let hex = try TransformCodec.apply(.hexEncode, to: "ABC")
        XCTAssertEqual(hex, "414243")
        XCTAssertEqual(try TransformCodec.apply(.hexDecode, to: hex), "ABC")

        let html = try TransformCodec.apply(.htmlEncode, to: "<a & 'b'>")
        XCTAssertEqual(html, "&lt;a &amp; &#39;b&#39;&gt;")
        XCTAssertEqual(try TransformCodec.apply(.htmlDecode, to: html), "<a & 'b'>")

        let sha = try TransformCodec.apply(.sha256, to: "abc")
        XCTAssertEqual(sha, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

        let jwtHeader = Data(#"{"alg":"HS256","typ":"JWT"}"#.utf8).base64EncodedString()
            .replacingOccurrences(of: "=", with: "")
        let jwtPayload = Data(#"{"sub":"device-42"}"#.utf8).base64EncodedString()
            .replacingOccurrences(of: "=", with: "")
        let jwtOut = try TransformCodec.apply(.jwtInspect, to: "\(jwtHeader).\(jwtPayload).sig123")
        XCTAssertTrue(jwtOut.contains("device-42"))
        XCTAssertTrue(jwtOut.contains("HS256"))
    }

    func testComparerComputesLineDiff() {
        let left = "line1\nline2\nline3"
        let right = "line1\nline2-edited\nline3\nline4"
        let result = TextComparer.diff(left: left, right: right)
        XCTAssertEqual(result.removedCount, 1)
        XCTAssertEqual(result.addedCount, 2)
        XCTAssertEqual(result.equalCount, 2)
        XCTAssertGreaterThan(result.byteDelta, 0)
    }

    func testSiteMapAggregatesHostsAndEndpoints() {
        let flows = [
            HTTPFlow(id: "f1", method: "GET", scheme: "https", host: "api.test", port: 443, path: "/v1/users?page=1", statusCode: 200),
            HTTPFlow(id: "f2", method: "POST", scheme: "https", host: "api.test", port: 443, path: "/v1/users", statusCode: 201),
            HTTPFlow(id: "f3", method: "GET", scheme: "https", host: "api.test", port: 443, path: "/v1/health", statusCode: 200)
        ]
        let map = SiteMapBuilder.build(from: flows)
        XCTAssertEqual(map.count, 1)
        XCTAssertEqual(map[0].origin, "https://api.test")
        XCTAssertEqual(map[0].totalHits, 3)
        let users = map[0].endpoints.first { $0.normalizedPath == "/v1/users" }
        XCTAssertEqual(users?.methods, ["GET", "POST"])
        XCTAssertEqual(users?.statusCodes, [200, 201])
        XCTAssertEqual(users?.hitCount, 2)
    }

    func testPassiveScannerDetectsIssuesWithEvidenceFlowIDs() {
        let insecureHTTP = HTTPFlow(
            id: "flow-plain",
            method: "GET",
            scheme: "http",
            host: "legacy.test",
            port: 80,
            path: "/login?api_key=abc123",
            requestHeaders: [HTTPHeader(name: "Authorization", value: "Basic dXNlcjpwYXNz")],
            statusCode: 500
        )
        let insecureHTTPS = HTTPFlow(
            id: "flow-https",
            method: "GET",
            scheme: "https",
            host: "app.test",
            port: 443,
            path: "/session",
            statusCode: 200,
            responseHeaders: [
                HTTPHeader(name: "Set-Cookie", value: "sid=xyz"),
                HTTPHeader(name: "Access-Control-Allow-Origin", value: "*"),
                HTTPHeader(name: "Access-Control-Allow-Credentials", value: "true")
            ]
        )

        let findings = PassiveScanner.scan([insecureHTTP, insecureHTTPS])
        XCTAssertTrue(findings.contains { $0.flowID == "flow-plain" && $0.severity == .high && $0.category == "Transport Security" })
        XCTAssertTrue(findings.contains { $0.flowID == "flow-plain" && $0.category == "Sensitive Data Exposure" })
        XCTAssertTrue(findings.contains { $0.flowID == "flow-https" && $0.severity == .high && $0.category == "CORS Misconfiguration" })
        XCTAssertTrue(findings.contains { $0.flowID == "flow-https" && $0.category == "Cookie Security" })
        XCTAssertTrue(findings.contains { $0.flowID == "flow-https" && $0.category == "Security Headers" })
    }

    func testHTTPIsolationPreservesApprovalAndBlocksBothSenders() async throws {
        let transport = MockHTTPTransport()
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: SecurityToolsPolicyTestAuthorizer())
        let single = RepeaterService(transport: transport, securityPolicy: policy)
        let batch = IntruderService(transport: transport, securityPolicy: policy)
        let request = HTTPExecutionRequest(urlString: "https://api.test/ping")
        let config = IntruderConfig(authorizedHost: "api.test", template: request, payloads: ["one"])
        try await policy.setDisposition(.ask, for: .activeScan, in: .secure)
        let grant = try await policy.grantApproval(for: .activeScan, scope: "api.test",
                                                   expiresAt: Date().addingTimeInterval(60), oneShot: true)
        let scope = "HTTP api.test"
        for rule in [SecurityDisposition.deny, .ask] {
            try await policy.setDisposition(rule, for: .networkIsolation, in: .secure)
            let result = await single.send(request)
            XCTAssertNil(result.response)
            do {
                _ = try await batch.run(config: config)
                XCTFail("Blocked request reached transport")
            } catch let error as SecurityPolicyError {
                XCTAssertEqual(error, rule == .deny ? .operationDenied(operation: .networkIsolation, scope: scope)
                                                     : .approvalRequired(operation: .networkIsolation, scope: scope))
            }
            let state = await policy.snapshot()
            XCTAssertEqual(state.approvals.map(\.id), [grant.id])
        }
        let count = await transport.recordedCount()
        XCTAssertEqual(count, 0)
        _ = try await policy.grantApproval(for: .networkIsolation, scope: scope,
                                           expiresAt: Date().addingTimeInterval(60), oneShot: true)
        let allowed = await single.send(request)
        XCTAssertEqual(allowed.response?.statusCode, 200)
        let state = await policy.snapshot()
        XCTAssertTrue(state.approvals.isEmpty)
    }

    func testHTTPIsolationRevocationStopsPendingBatch() async throws {
        struct RevokingTransport: HTTPTransport {
            let policy: SecurityPolicyEngine
            let mock: MockHTTPTransport
            func send(_ request: HTTPExecutionRequest) async throws -> HTTPExecutionResponse {
                let response = try await mock.send(request)
                try await policy.setDisposition(.deny, for: .networkIsolation, in: .secure)
                return response
            }
        }
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: SecurityToolsPolicyTestAuthorizer())
        try await policy.setDisposition(.allow, for: .activeScan, in: .secure)
        try await policy.setDisposition(.allow, for: .networkIsolation, in: .secure)
        let mock = MockHTTPTransport()
        let batch = IntruderService(transport: RevokingTransport(policy: policy, mock: mock), securityPolicy: policy)
        let request = HTTPExecutionRequest(urlString: "https://api.test/ping")
        do {
            _ = try await batch.run(config: IntruderConfig(authorizedHost: "api.test", template: request,
                                                          payloads: ["first", "second"]))
            XCTFail("Revoked permission must end the batch")
        } catch SecurityPolicyError.operationDenied(.networkIsolation, "HTTP api.test") {}
        let sent = await mock.recordedCount()
        XCTAssertEqual(sent, 1)
        let running = await batch.isRunning()
        XCTAssertFalse(running)
    }

    func testRepeaterRecordsExecutionHistory() async throws {
        let transport = MockHTTPTransport()
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: SecurityToolsPolicyTestAuthorizer())
        try await policy.setDisposition(.allow, for: .activeScan, in: .secure)
        try await policy.setDisposition(.allow, for: .networkIsolation, in: .secure)
        let repeater = RepeaterService(transport: transport, maxHistory: 5, securityPolicy: policy)
        let entry = await repeater.send(HTTPExecutionRequest(method: "POST", urlString: "https://api.test/ping"))
        XCTAssertEqual(entry.response?.statusCode, 200)
        XCTAssertNil(entry.errorMessage)
        let history = await repeater.history()
        XCTAssertEqual(history.count, 1)
        XCTAssertEqual(history.first?.request.urlString, "https://api.test/ping")
    }

    func testRepeaterAndIntruderAreBlockedBySecurePolicyWithoutSending() async throws {
        let transport = MockHTTPTransport()
        let policy = SecurityPolicyEngine(fileURL: nil)
        let repeater = RepeaterService(transport: transport, securityPolicy: policy)
        let entry = await repeater.send(HTTPExecutionRequest(urlString: "https://api.test/ping"))

        XCTAssertNil(entry.response)
        XCTAssertTrue(entry.errorMessage?.contains("api.test") == true)
        let sentCount = await transport.recordedCount()
        XCTAssertEqual(sentCount, 0)

        let intruder = IntruderService(transport: transport, securityPolicy: policy)
        let config = IntruderConfig(
            authorizedHost: "api.test",
            template: HTTPExecutionRequest(urlString: "https://api.test/item/§PAYLOAD§"),
            payloads: ["one"]
        )
        do {
            _ = try await intruder.run(config: config)
            XCTFail("Secure policy must deny active request tools by default.")
        } catch SecurityPolicyError.operationDenied(operation: .activeScan, scope: "api.test") {}

        let sent = await transport.recordedCount()
        XCTAssertEqual(sent, 0)
    }

    func testIntruderEnforcesScopeCapAndEmergencyStop() async throws {
        let transport = MockHTTPTransport()
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: SecurityToolsPolicyTestAuthorizer())
        try await policy.setDisposition(.allow, for: .activeScan, in: .secure)
        try await policy.setDisposition(.allow, for: .networkIsolation, in: .secure)
        let intruder = IntruderService(transport: transport, securityPolicy: policy)

        // 1. Rejects unauthorized host
        let badScope = IntruderConfig(
            authorizedHost: "allowed.test",
            template: HTTPExecutionRequest(urlString: "https://other.test/item/§PAYLOAD§"),
            payloads: ["1", "2"]
        )
        do {
            _ = try await intruder.run(config: badScope)
            XCTFail("Expected unauthorizedHost error")
        } catch HTTPTransportError.unauthorizedHost {
            // Expected
        }

        // 2. Respects maxRequests cap and substitutes payloads
        let cappedConfig = IntruderConfig(
            authorizedHost: "allowed.test",
            template: HTTPExecutionRequest(urlString: "https://allowed.test/item/§PAYLOAD§"),
            payloads: ["a", "b", "c", "d", "e"],
            maxRequests: 3,
            requestsPerSecond: 50.0
        )
        let results = try await intruder.run(config: cappedConfig)
        XCTAssertEqual(results.count, 3)
        let urls = await transport.recordedURLs()
        XCTAssertEqual(urls, [
            "https://allowed.test/item/a",
            "https://allowed.test/item/b",
            "https://allowed.test/item/c"
        ])

        // 3. Emergency stop halts long run early
        let slowTransport = MockHTTPTransport(delayMs: 30)
        let slowIntruder = IntruderService(transport: slowTransport, securityPolicy: policy)
        let longConfig = IntruderConfig(
            authorizedHost: "allowed.test",
            template: HTTPExecutionRequest(urlString: "https://allowed.test/item/§PAYLOAD§"),
            payloads: (1...20).map(String.init),
            maxRequests: 20,
            requestsPerSecond: 20.0
        )
        let runTask = Task { try await slowIntruder.run(config: longConfig) }
        try await Task.sleep(nanoseconds: 50_000_000)
        await slowIntruder.emergencyStop()
        let stoppedResults = try await runTask.value
        XCTAssertLessThan(stoppedResults.count, 20)
    }
}

import XCTest
@testable import NetworkISPRCore

final class Phase3TrafficRulesTests: XCTestCase {
    func testRewriteAppliesInPriorityOrderForRequestAndResponse() {
        let baseFlow = HTTPFlow(
            id: "rw-1",
            method: "POST",
            scheme: "https",
            host: "api.example.test",
            port: 443,
            path: "/v1/items",
            requestHeaders: [HTTPHeader(name: "X-Remove-Me", value: "bye")],
            requestBody: Data("hello-v1".utf8),
            statusCode: 200,
            responseHeaders: [],
            responseBody: Data("ok-prod".utf8)
        )

        let ruleLate = RewriteRule(
            id: "r-late",
            name: "Late Override",
            priority: 200,
            phase: .request,
            matcher: TrafficRuleMatcher(hostContains: "api.example.test"),
            setHeaders: [HTTPHeader(name: "X-Order", value: "second")],
            bodyFind: "v2",
            bodyReplace: "v3"
        )
        let ruleEarly = RewriteRule(
            id: "r-early",
            name: "Early Rewrite",
            priority: 10,
            phase: .request,
            matcher: TrafficRuleMatcher(hostContains: "api.example.test", methods: ["POST"]),
            setHeaders: [HTTPHeader(name: "X-Order", value: "first")],
            removeHeaderNames: ["X-Remove-Me"],
            bodyFind: "v1",
            bodyReplace: "v2"
        )
        let responseRule = RewriteRule(
            id: "r-res",
            name: "Response Override",
            priority: 50,
            phase: .response,
            matcher: TrafficRuleMatcher(pathContains: "/v1/items"),
            setHeaders: [HTTPHeader(name: "X-Patched", value: "1")],
            bodyFind: "prod",
            bodyReplace: "staging",
            statusCodeOverride: 202
        )

        let ruleSet = TrafficRuleSet(rewriteRules: [ruleLate, ruleEarly, responseRule])
        let reqResult = TrafficRuleEvaluator.evaluateRequest(baseFlow, rules: ruleSet)
        XCTAssertEqual(reqResult.matchedRuleIDs, ["r-early", "r-late"])
        XCTAssertNil(reqResult.flow.requestHeaders.first { $0.name == "X-Remove-Me" })
        XCTAssertEqual(reqResult.flow.requestHeaders.first { $0.name == "X-Order" }?.value, "second")
        XCTAssertEqual(String(data: reqResult.flow.requestBody, encoding: .utf8), "hello-v3")

        let resResult = TrafficRuleEvaluator.evaluateResponse(reqResult.flow, rules: ruleSet)
        XCTAssertEqual(resResult.matchedRuleIDs, ["r-res"])
        XCTAssertEqual(resResult.flow.statusCode, 202)
        XCTAssertEqual(resResult.flow.responseHeaders.first { $0.name == "X-Patched" }?.value, "1")
        XCTAssertEqual(String(data: resResult.flow.responseBody, encoding: .utf8), "ok-staging")
    }

    func testMapLocalServesLocalFileContent() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let mockFile = dir.appendingPathComponent("mock.json")
        try Data(#"{"mocked":true}"#.utf8).write(to: mockFile)

        let flow = HTTPFlow(method: "GET", scheme: "https", host: "iot.example.test", port: 443, path: "/config")
        let rule = MapLocalRule(
            id: "ml-1",
            name: "Config Mock",
            matcher: TrafficRuleMatcher(hostContains: "iot.example.test", pathContains: "/config"),
            localFilePath: mockFile.path,
            statusCode: 201,
            contentType: "application/json"
        )
        let result = TrafficRuleEvaluator.evaluateRequest(flow, rules: TrafficRuleSet(mapLocalRules: [rule]))
        XCTAssertEqual(result.matchedRuleIDs, ["ml-1"])
        XCTAssertEqual(result.mappedLocalStatusCode, 201)
        XCTAssertEqual(String(data: try XCTUnwrap(result.mappedLocalBody), encoding: .utf8), #"{"mocked":true}"#)
    }

    func testMapRemoteRewritesHostAndPreventsLoops() {
        let flow = HTTPFlow(method: "GET", scheme: "https", host: "prod.example.test", port: 443, path: "/api")
        let remoteRule = MapRemoteRule(
            id: "mr-1",
            name: "To Staging",
            matcher: TrafficRuleMatcher(hostContains: "prod.example.test"),
            destinationScheme: "http",
            destinationHost: "staging.local",
            destinationPort: 8081,
            destinationPathPrefix: "/proxy"
        )
        let okResult = TrafficRuleEvaluator.evaluateRequest(flow, rules: TrafficRuleSet(mapRemoteRules: [remoteRule]))
        XCTAssertFalse(okResult.loopPrevented)
        XCTAssertEqual(okResult.flow.host, "staging.local")
        XCTAssertEqual(okResult.flow.port, 8081)
        XCTAssertEqual(okResult.flow.path, "/proxy/api")
        XCTAssertEqual(
            okResult.flow.requestHeaders.first { $0.name == TrafficRuleEvaluator.mapHopHeaderName }?.value,
            "1"
        )

        // Self-loop must be prevented
        let selfLoopRule = MapRemoteRule(
            id: "mr-self",
            name: "Self Loop",
            matcher: TrafficRuleMatcher(hostContains: "prod.example.test"),
            destinationScheme: "https",
            destinationHost: "prod.example.test",
            destinationPort: 443
        )
        let selfLoopResult = TrafficRuleEvaluator.evaluateRequest(flow, rules: TrafficRuleSet(mapRemoteRules: [selfLoopRule]))
        XCTAssertTrue(selfLoopResult.loopPrevented)
        XCTAssertTrue(selfLoopResult.matchedRuleIDs.isEmpty)

        // Exceeding max hops must be prevented
        let maxedFlow = HTTPFlow(
            method: "GET",
            scheme: "https",
            host: "prod.example.test",
            port: 443,
            path: "/api",
            requestHeaders: [HTTPHeader(name: TrafficRuleEvaluator.mapHopHeaderName, value: "\(TrafficRuleEvaluator.maxMapHops)")]
        )
        let maxedResult = TrafficRuleEvaluator.evaluateRequest(maxedFlow, rules: TrafficRuleSet(mapRemoteRules: [remoteRule]))
        XCTAssertTrue(maxedResult.loopPrevented)
    }

    func testBreakpointMatchingAndActions() {
        let flow = HTTPFlow(method: "POST", scheme: "https", host: "auth.example.test", port: 443, path: "/token")
        let bp = BreakpointRule(
            id: "bp-1",
            name: "Auth Breakpoint",
            phase: .both,
            matcher: TrafficRuleMatcher(hostContains: "auth.example.test")
        )
        let rules = TrafficRuleSet(breakpointRules: [bp])
        XCTAssertEqual(TrafficRuleEvaluator.evaluateRequest(flow, rules: rules).breakpointMatchedID, "bp-1")
        XCTAssertEqual(TrafficRuleEvaluator.evaluateResponse(flow, rules: rules).breakpointMatchedID, "bp-1")

        let edited = TrafficRuleEvaluator.applyBreakpointAction(
            .resumeEdited(headers: [HTTPHeader(name: "X-BP", value: "edited")], body: Data("new".utf8), statusCode: 418),
            to: flow,
            phase: .response
        )
        XCTAssertEqual(edited?.statusCode, 418)
        XCTAssertEqual(edited?.responseHeaders.first?.value, "edited")
        XCTAssertNil(TrafficRuleEvaluator.applyBreakpointAction(.abort, to: flow, phase: .request))
    }

    func testThrottlingDelayCalculationAndRuleSetPersistence() throws {
        let off = ThrottleProfile.forPreset(.off)
        XCTAssertEqual(off.estimatedDelayMs(requestBytes: 10_000, responseBytes: 100_000), 0)

        let slow3G = ThrottleProfile.forPreset(.slow3G)
        let delay = slow3G.estimatedDelayMs(requestBytes: 0, responseBytes: 50 * 1024)
        XCTAssertEqual(delay, 1400, accuracy: 1.0) // 400ms latency + 1000ms for 50KB at 50KB/s

        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("rules.json")
        let saved = TrafficRuleSet(
            rewriteRules: [RewriteRule(name: "Test")],
            throttle: slow3G
        )
        try saved.save(to: file)
        let loaded = TrafficRuleSet.load(from: file)
        XCTAssertEqual(loaded, saved)
    }

    func testFlowStructureBuilderGroupsByHostAndFirstPathSegment() {
        let flows = [
            HTTPFlow(id: "1", method: "GET", scheme: "https", host: "a.test", port: 443, path: "/api/v1/users"),
            HTTPFlow(id: "2", method: "POST", scheme: "https", host: "a.test", port: 443, path: "/api/v1/posts"),
            HTTPFlow(id: "3", method: "GET", scheme: "https", host: "a.test", port: 443, path: "/health"),
            HTTPFlow(id: "4", method: "GET", scheme: "http", host: "b.test", port: 80, path: "/")
        ]
        let tree = FlowStructureBuilder.buildTree(from: flows)
        XCTAssertEqual(tree.map(\.title), ["http://b.test", "https://a.test"])
        XCTAssertEqual(tree[1].totalFlowCount, 3)
        XCTAssertEqual(tree[1].children?.map(\.title), ["/api", "/health"])
        XCTAssertEqual(tree[1].children?.first?.flowIDs.count, 2)
    }
}

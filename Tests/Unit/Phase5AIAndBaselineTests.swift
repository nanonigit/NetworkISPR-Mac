import XCTest
@testable import NetworkISPRCore

private final class InMemorySecretStore: SecretStore, @unchecked Sendable {
    private var storage: [String: String] = [:]
    func save(secret: String, account: String) throws { storage[account] = secret }
    func load(account: String) -> String? { storage[account] }
    func delete(account: String) throws { storage.removeValue(forKey: account) }
}

private struct AIpolicyTestAuthorizer: SecurityPolicyAdminAuthorizing {
    func authorizePolicyChange() async -> Bool { true }
}

private actor MockAITransport: HTTPTransport {
    var lastRequest: HTTPExecutionRequest?
    var responseBody: Data
    var requestCount = 0

    init(responseBody: Data) {
        self.responseBody = responseBody
    }

    func send(_ request: HTTPExecutionRequest) async throws -> HTTPExecutionResponse {
        lastRequest = request
        requestCount += 1
        return HTTPExecutionResponse(statusCode: 200, headers: [], body: responseBody, durationMs: 12.0)
    }

    func capturedRequest() -> HTTPExecutionRequest? { lastRequest }
    func count() -> Int { requestCount }
}

final class Phase5AIAndBaselineTests: XCTestCase {
    func testCloudAIRequiresExplicitApprovalAndMasksSecrets() async throws {
        let secrets = InMemorySecretStore()
        try secrets.save(secret: "sk-test-key", account: AIProviderKind.openAI.rawValue)

        let openAIResponse = Data(#"{"choices":[{"message":{"content":"Analysis OK"}}]}"#.utf8)
        let transport = MockAITransport(responseBody: openAIResponse)
        let securityPolicy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: AIpolicyTestAuthorizer())
        let client = AIClient(transport: transport, secretStore: secrets, securityPolicy: securityPolicy)

        // 1. Unapproved cloud send must fail
        let unapproved = AIProviderConfig(kind: .openAI, explicitSendApproved: false)
        do {
            _ = try await client.complete(systemPrompt: "sys", userPrompt: "Bearer secret999", config: unapproved)
            XCTFail("Expected approvalRequired error")
        } catch AIProviderError.approvalRequired {
            // Expected
        }

        // 2. Approved cloud send masks secret before transmitting and estimates USD cost
        let approved = AIProviderConfig(kind: .openAI, maskSensitiveBeforeSend: true, explicitSendApproved: true)
        let result = try await client.complete(systemPrompt: "sys", userPrompt: "Authorization: Bearer secret999", config: approved)
        XCTAssertEqual(result.text, "Analysis OK")
        XCTAssertTrue(result.maskedBeforeSend)
        XCTAssertGreaterThan(result.usage.estimatedUSD, 0)

        let captured = await transport.capturedRequest()
        let sentBody = String(data: captured?.body ?? Data(), encoding: .utf8) ?? ""
        XCTAssertFalse(sentBody.contains("secret999"))
        XCTAssertTrue(sentBody.contains(SensitiveDataMasker.redactedPlaceholder))
        let cloudAudit = await securityPolicy.snapshot().auditEvents.filter {
            $0.kind == .operationEvaluated && $0.operation == .cloudAITransmission
        }
        XCTAssertEqual(cloudAudit.map(\.outcome), [.approvalRequired, .allowed])
        XCTAssertNotNil(cloudAudit.last?.approvalID)

        try await securityPolicy.setDisposition(.deny, for: .cloudAITransmission, in: .secure)
        let countBeforeDeny = await transport.count()
        do {
            _ = try await client.complete(systemPrompt: "sys", userPrompt: "hello", config: approved)
            XCTFail("A policy Deny must override per-request user approval.")
        } catch SecurityPolicyError.operationDenied(operation: .cloudAITransmission, scope: "api.openai.com") {}
        let countAfterDeny = await transport.count()
        XCTAssertEqual(countAfterDeny, countBeforeDeny)
    }

    func testLocalOllamaWorksWithoutCloudApprovalAndListsModels() async throws {
        let tagsBody = Data(#"{"models":[{"name":"qwen2.5:7b"},{"name":"llama3.2:3b"}]}"#.utf8)
        let tagsTransport = MockAITransport(responseBody: tagsBody)
        let securityPolicy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: AIpolicyTestAuthorizer())
        let tagsClient = AIClient(transport: tagsTransport, secretStore: InMemorySecretStore(), securityPolicy: securityPolicy)
        let config = AIProviderConfig(kind: .ollama, explicitSendApproved: false)

        let models = try await tagsClient.listLocalModels(config: config)
        XCTAssertEqual(models, ["llama3.2:3b", "qwen2.5:7b"])

        let chatBody = Data(#"{"message":{"content":"Local summary"}}"#.utf8)
        let chatTransport = MockAITransport(responseBody: chatBody)
        let chatClient = AIClient(transport: chatTransport, secretStore: InMemorySecretStore(), securityPolicy: securityPolicy)
        let result = try await chatClient.complete(systemPrompt: "sys", userPrompt: "hello", config: config)
        XCTAssertEqual(result.text, "Local summary")
        XCTAssertEqual(result.usage.estimatedUSD, 0)
    }

    func testLocalProviderHostnameCannotMasqueradeAsLoopbackIPv4() async throws {
        let response = Data(#"{"message":{"content":"unexpected"}}"#.utf8)
        let transport = MockAITransport(responseBody: response)
        let securityPolicy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: AIpolicyTestAuthorizer())
        try await securityPolicy.setDisposition(.deny, for: .cloudAITransmission, in: .secure)
        let client = AIClient(transport: transport, secretStore: InMemorySecretStore(), securityPolicy: securityPolicy)
        let config = AIProviderConfig(kind: .ollama, baseURL: "http://127.attacker.test:11434")

        do {
            _ = try await client.complete(systemPrompt: "sys", userPrompt: "private traffic", config: config)
            XCTFail("A DNS name with a 127 prefix must not be treated as loopback.")
        } catch SecurityPolicyError.operationDenied(operation: .cloudAITransmission, scope: "127.attacker.test") {}

        let sent = await transport.count()
        XCTAssertEqual(sent, 0)
    }

    func testDeviceBaselineFlagsInsufficientDataPersistsAndDetectsAnomalies() throws {
        let baseTime = Date(timeIntervalSince1970: 1_750_000_000)

        // Insufficient sample check (only 2 flows over 10 seconds)
        let shortFlows = [
            HTTPFlow(id: "b1", startedAt: baseTime, method: "GET", scheme: "https", host: "iot.test", port: 443, path: "/ping", clientAddress: "192.168.2.10"),
            HTTPFlow(id: "b2", startedAt: baseTime.addingTimeInterval(10), method: "GET", scheme: "https", host: "iot.test", port: 443, path: "/ping", clientAddress: "192.168.2.10")
        ]
        let insufficient = DeviceBaselineEngine.learnBaseline(deviceIdentifier: "192.168.2.10", flows: shortFlows)
        XCTAssertTrue(insufficient.isInsufficientData)
        XCTAssertNotNil(insufficient.insufficiencyReason)

        // Sufficient baseline (6 flows across 600s)
        let normalFlows = (0..<6).map { i in
            HTTPFlow(
                id: "norm-\(i)",
                startedAt: baseTime.addingTimeInterval(Double(i * 120)),
                method: "GET",
                scheme: "https",
                host: "iot.test",
                port: 443,
                path: "/telemetry",
                httpVersion: "HTTP/2",
                clientAddress: "192.168.2.10",
                responseBody: Data(repeating: 0x41, count: 512)
            )
        }
        let profile = DeviceBaselineEngine.learnBaseline(
            deviceIdentifier: "192.168.2.10",
            flows: normalFlows,
            conditionsNote: "Idle + normal telemetry"
        )
        XCTAssertFalse(profile.isInsufficientData)
        XCTAssertEqual(profile.knownHosts, ["iot.test"])

        // Persist and reload across restart
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("baselines.json")
        try DeviceBaselineEngine.saveProfiles([profile], to: file)
        let reloaded = try XCTUnwrap(DeviceBaselineEngine.loadProfiles(from: file).first)
        XCTAssertEqual(reloaded, profile)

        // Detect anomaly candidates without mutating baseline
        let suspiciousFlow = HTTPFlow(
            id: "anom-99",
            startedAt: baseTime.addingTimeInterval(2000),
            method: "POST",
            scheme: "http",
            host: "unknown-exfil.test",
            port: 80,
            path: "/upload",
            httpVersion: "HTTP/1.1",
            clientAddress: "192.168.2.10",
            requestBody: Data(repeating: 0x42, count: 100_000)
        )
        let report = DeviceBaselineEngine.detectAnomalies(flows: [suspiciousFlow], against: reloaded)
        XCTAssertNil(report.insufficientBaselineWarning)
        XCTAssertTrue(report.candidates.contains { $0.flowID == "anom-99" && $0.kind == .newDestinationHost })
        XCTAssertTrue(report.candidates.contains { $0.flowID == "anom-99" && $0.kind == .newProtocol })
        XCTAssertTrue(report.candidates.contains { $0.flowID == "anom-99" && $0.kind == .unexpectedMethod })
        XCTAssertTrue(report.candidates.contains { $0.flowID == "anom-99" && $0.kind == .dataVolumeSpike })
        // Profile remains untouched
        XCTAssertEqual(reloaded.knownHosts, ["iot.test"])
    }

    func testOfflineReportSeparatesFactsFromHypothesesInJapaneseAndEnglish() {
        let flow = HTTPFlow(id: "ev-42", method: "GET", scheme: "http", host: "cam.test", port: 80, path: "/stream")
        let finding = PassiveFinding(
            flowID: "ev-42",
            severity: .high,
            category: "Transport Security",
            title: "Plaintext HTTP",
            detail: "Unencrypted traffic",
            evidence: "GET http://cam.test/stream"
        )
        let ja = AITrafficReportGenerator.generateOfflineReport(
            flows: [flow],
            passiveFindings: [finding],
            baselineReport: nil,
            language: .japanese
        )
        XCTAssertTrue(ja.contains("観測事実"))
        XCTAssertTrue(ja.contains("異常候補・推測"))
        XCTAssertTrue(ja.contains("ev-42"))

        let en = AITrafficReportGenerator.generateOfflineReport(
            flows: [flow],
            passiveFindings: [finding],
            baselineReport: nil,
            language: .english
        )
        XCTAssertTrue(en.contains("Observed Facts"))
        XCTAssertTrue(en.contains("Hypotheses / Anomaly Candidates"))
        XCTAssertTrue(en.contains("ev-42"))
    }
}

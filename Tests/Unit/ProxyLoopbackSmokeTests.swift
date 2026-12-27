import XCTest
@testable import NetworkISPRCore

final class ProxyLoopbackSmokeTests: XCTestCase {
    private struct Administrator: SecurityPolicyAdminAuthorizing {
        func authorizePolicyChange() async -> Bool { true }
    }

    private struct Ports: Decodable {
        let http: Int
        let https: Int
        let proxy: Int
    }

    func testHTTPIsolationAndRedirectOnRealLoopback() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let hits = dir.appendingPathComponent("requests")
        let origin = Process()
        let stdout = Pipe()
        origin.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        origin.arguments = ["-I", "-u", "-c", Self.webSocketFixture + Self.originSource, "--isolation", hits.path]
        origin.standardOutput = stdout
        try origin.run()
        defer {
            if origin.isRunning { origin.terminate() }
            origin.waitUntilExit()
        }
        let port = try JSONDecoder().decode(Int.self, from: stdout.fileHandleForReading.availableData)
        let host = "127.0.0.1"
        let base = "http://\(host):\(port)"
        let file = dir.appendingPathComponent("policy.json")
        let admin = SecurityPolicyEngine(fileURL: file, administratorAuthorizer: Administrator())
        let client = SecurityPolicyEngine(fileURL: file, administratorAuthorizer: Administrator())
        let sender = RepeaterService(securityPolicy: client)
        let scope = "HTTP " + host
        try await admin.setDisposition(.allow, for: .activeScan, in: .secure)
        for rule in [SecurityDisposition.deny, .ask] {
            try await admin.setDisposition(rule, for: .networkIsolation, in: .secure)
            let blocked = await sender.send(.init(urlString: base + "/blocked"))
            XCTAssertNil(blocked.response)
            XCTAssertTrue(blocked.errorMessage?.contains(scope) == true)
            XCTAssertFalse(FileManager.default.fileExists(atPath: hits.path))
        }
        let grant = try await admin.grantApproval(for: .networkIsolation, scope: scope,
                                                  expiresAt: Date().addingTimeInterval(60), oneShot: true)
        let redirect = await sender.send(.init(urlString: base + "/redirect"))
        XCTAssertEqual(redirect.response?.statusCode, 307, redirect.errorMessage ?? "")
        let saved = await admin.snapshot()
        XCTAssertEqual(saved.auditEvents.last { $0.operation == .networkIsolation }?.approvalID, grant.id)
        XCTAssertTrue(saved.approvals.isEmpty)
        let replay = await sender.send(.init(urlString: base + "/replay"))
        XCTAssertNil(replay.response)
        try await admin.setDisposition(.allow, for: .networkIsolation, in: .secure)
        let allowed = await sender.send(.init(urlString: base + "/allowed"))
        XCTAssertEqual(allowed.response?.statusCode, 200)
        XCTAssertEqual(try String(contentsOf: hits, encoding: .utf8), "/redirect\n/allowed\n")
    }

    func testScopedProxyFaultsAndRecoveryOnLoopback() async throws {
        try await runLoopback(trafficOperations: false)
    }

    func testTrafficOperationsOnLoopback() async throws {
        try await runLoopback(trafficOperations: true)
    }

    private func runLoopback(trafficOperations: Bool) async throws {
        guard let executable = ProcessInfo.processInfo.environment["NETWORKISPR_SMOKE_MITMDUMP"] else {
            throw XCTSkip("Set NETWORKISPR_SMOKE_MITMDUMP to run the opt-in loopback test.")
        }
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let hits = directory.appendingPathComponent("hits")
        let origin = Process()
        let output = Pipe()
        origin.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        origin.arguments = ["-I", "-u", "-c", Self.webSocketFixture + Self.originSource, "--faults", hits.path]
        origin.standardOutput = output
        try origin.run()
        defer {
            if origin.isRunning { origin.terminate() }
        }
        let ports = try JSONDecoder().decode(Ports.self, from: output.fileHandleForReading.availableData)
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: Administrator())
        try await policy.setActiveProfile(.testing)
        try await policy.setDisposition(.allow, for: .manageCertificates, in: .testing)
        let database = try FlowDatabase(fileURL: nil, securityPolicy: policy)
        let proxy = MitmproxyService(database: database, securityPolicy: policy)
        let config = MitmproxyConfig(listenPort: ports.proxy, configDirectory: directory.appendingPathComponent("proxy"),
                                     binaryPathOverride: executable)
        let host = "127.0.0.1"
        func get(_ path: String) throws -> (status: Int32, output: String) {
            try run("/usr/bin/curl", ["--disable", "--silent", "--show-error", "--max-time", "3",
                                      "--proxy", "http://\(host):\(ports.proxy)", "--noproxy", "",
                                      "--write-out", "|%{http_code}", "http://\(host):\(ports.http)" + path])
        }
        let normal = "NetworkISPR loopback fixture|200"
        var rules = TrafficRuleSet(faultSimulation: .init(enabled: true, mode: .drop502,
            matcher: .init(hostContains: host, pathContains: "/affected", methods: ["GET"], scheme: "http"),
            minDelayMs: 300, maxDelayMs: 300))
        _ = try await policy.grantApproval(for: .networkConfiguration,
            scope: "proxy regular \(host):\(ports.proxy)", expiresAt: Date().addingTimeInterval(60), oneShot: true)
        try await proxy.start(config: config)
        do {
            var ready = false
            for _ in 0..<50 {
                if try get("/ready").output == normal { ready = true; break }
                try await Task.sleep(for: .milliseconds(100))
            }
            guard ready else { throw URLError(.cannotConnectToHost) }
            if trafficOperations {
                try await checkTrafficOperations(proxy, ports, directory, get)
                await proxy.stop()
                return
            }
            try await proxy.syncRules(rules)
            XCTAssertEqual(try get("/affected/drop").output, "NetworkISPR Fault Simulation: Simulated Drop (502)|502")
            XCTAssertEqual(try get("/outside").output, normal)
            rules.faultSimulation.mode = .jitterDelay
            try await proxy.syncRules(rules)
            let start = ContinuousClock.now
            XCTAssertEqual(try get("/affected/delay").output, normal)
            XCTAssertGreaterThanOrEqual(start.duration(to: .now), .milliseconds(300))
            rules.faultSimulation.mode = .resetConnection
            try await proxy.syncRules(rules)
            let killed = try get("/affected/kill")
            XCTAssertTrue([52, 56].contains(killed.status), killed.output)
            let store = TrafficRuleStore(fileURL: config.configDirectory.appendingPathComponent("rules.json"),
                                         securityPolicy: policy)
            _ = try await store.disableAllFaults()
            XCTAssertEqual(try get("/affected/recovered").output, normal)

            // A pending delay must neither stall another path nor outlive emergency Off.
            rules.faultSimulation.mode = .jitterDelay
            rules.faultSimulation.minDelayMs = 2000
            rules.faultSimulation.maxDelayMs = 2000
            try await proxy.syncRules(rules)
            let pending = Process()
            pending.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
            pending.arguments = ["--disable", "--silent", "--fail", "--max-time", "4",
                                 "--proxy", "http://\(host):\(ports.proxy)", "--noproxy", "",
                                 "http://\(host):\(ports.http)/affected/pending"]
            pending.standardOutput = FileHandle.nullDevice
            let began = ContinuousClock.now
            try pending.run()
            defer {
                if pending.isRunning { pending.terminate() }
            }
            try await Task.sleep(for: .milliseconds(250))
            XCTAssertTrue(pending.isRunning)
            XCTAssertEqual(try get("/parallel").output, normal)
            XCTAssertTrue(pending.isRunning)
            _ = try await store.disableAllFaults()
            try await waitForClient(pending)
            XCTAssertEqual(pending.terminationStatus, 0)
            XCTAssertLessThan(began.duration(to: .now), .milliseconds(1500))
            let paths = try String(contentsOf: hits, encoding: .utf8).split(separator: "\n").filter { $0 != "/ready" }
            XCTAssertEqual(paths, ["/outside", "/affected/delay", "/affected/recovered",
                                   "/parallel", "/affected/pending"])
        } catch {
            await proxy.stop()
            throw error
        }
        await proxy.stop()
    }

    private func waitForClient(_ client: Process) async throws {
        for _ in 0..<350 {
            if !client.isRunning { return }
            try await Task.sleep(for: .milliseconds(20))
        }
        if client.isRunning { client.terminate() }
        throw URLError(.timedOut)
    }

    private func checkTrafficOperations(_ proxy: MitmproxyService, _ ports: Ports, _ dir: URL,
                                        _ get: (String) throws -> (status: Int32, output: String)) async throws {
        let match = TrafficRuleMatcher(hostContains: "127.0.0.1", pathContains: "/edit")
        var rule = BreakpointRule(name: "pause", phase: .both, matcher: match)
        var rules = TrafficRuleSet(rewriteRules: [
            RewriteRule(name: "mark", matcher: match, setHeaders: [.init(name: "X-Test", value: "before")]),
            RewriteRule(name: "answer", phase: .response, matcher: match, bodyFind: "test", bodyReplace: "verified")
        ], breakpointRules: [rule])
        try await proxy.syncRules(rules)
        func launch(_ path: String) throws -> (Process, Pipe) {
            let client = Process(), output = Pipe()
            client.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
            client.arguments = ["--disable", "-s", "--max-time", "6", "--proxy", "http://127.0.0.1:\(ports.proxy)",
                                "--noproxy", "", "-w", "|%{http_code}", "http://127.0.0.1:\(ports.http)" + path]
            client.standardOutput = output
            try client.run()
            return (client, output)
        }
        func pause(_ phase: RulePhase) async throws -> PausedMessage {
            for _ in 0..<100 {
                if let item = await proxy.pausedMessages.first(where: { $0.phase == phase }) { return item }
                try await Task.sleep(for: .milliseconds(20))
            }
            throw URLError(.timedOut)
        }
        let normal = "NetworkISPR loopback fixture|200"
        let (client, output) = try launch("/edit")
        let request = try await pause(.request)
        XCTAssertTrue(request.headers.contains(.init(name: "X-Test", value: "before")))
        XCTAssertEqual(try get("/outside").output, normal)
        XCTAssertTrue(client.isRunning)
        let headers = request.headers.filter { $0.name != "X-Test" } + [HTTPHeader(name: "X-Test", value: "after")]
        try await proxy.resolve(request.id, action: .resumeEdited(headers: headers, body: Data("test".utf8), statusCode: nil))
        let response = try await pause(.response)
        XCTAssertEqual(response.body, Data("after:verified".utf8))
        try await proxy.resolve(response.id, action: .resumeEdited(headers: response.headers, body: Data("edited".utf8), statusCode: 201))
        try await waitForClient(client)
        XCTAssertEqual(String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self), "edited|201")
        let (aborted, _) = try launch("/edit/abort")
        let stopped = try await pause(.request)
        try await proxy.resolve(stopped.id, action: .abort)
        try await waitForClient(aborted)
        XCTAssertTrue([52, 56].contains(aborted.terminationStatus))
        let (released, _) = try launch("/edit/release")
        _ = try await pause(.request)
        rules.breakpointRules = []
        try await proxy.syncRules(rules)
        try await waitForClient(released)
        XCTAssertEqual(released.terminationStatus, 0)
        rule.phase = .response
        rule.timeoutSeconds = 1
        rules.breakpointRules = [rule]
        try await proxy.syncRules(rules)
        let start = ContinuousClock.now
        XCTAssertEqual(try get("/edit/timeout").output, normal)
        XCTAssertGreaterThanOrEqual(start.duration(to: .now), .seconds(1))

        let file = dir.appendingPathComponent("local.json")
        try Data(#"{"kind":"local","n":123}"#.utf8).write(to: file)
        var rewrite = RewriteRule(name: "regex", phase: .response, matcher: match,
                                  bodyFind: "[0-9]+", bodyReplace: "42", statusCodeOverride: 202)
        rewrite.bodyRegex = true
        rewrite.jsonKey = "kind"
        rewrite.jsonValue = "local"
        rules = TrafficRuleSet(rewriteRules: [rewrite],
                               mapLocalRules: [.init(name: "local", matcher: match, localFilePath: file.path)],
                               mapRemoteRules: [.init(name: "remote", matcher: match, destinationScheme: "http",
                                                      destinationHost: "127.0.0.1", destinationPort: Int(ports.http),
                                                      destinationPathPrefix: "/remote")])
        try await proxy.syncRules(rules)
        XCTAssertEqual(try get("/edit").output, #"{"kind":"local","n":42}|202"#)
        XCTAssertEqual(try get("/outside").output, normal)
        rules.rewriteRules[0].jsonValue = "different"
        try await proxy.syncRules(rules)
        XCTAssertEqual(try get("/edit").output, #"{"kind":"local","n":123}|200"#)
        rules.mapLocalRules = []
        try await proxy.syncRules(rules)
        XCTAssertEqual(try get("/edit").output, "/remote/edit:1|200")
        rules.mapRemoteRules[0].destinationPathPrefix = nil
        try await proxy.syncRules(rules)
        XCTAssertEqual(try get("/edit/self").output, normal)
        var first = RewriteRule(name: "first", priority: 1, matcher: match)
        first.pathReplacement = "/step"
        var second = RewriteRule(name: "second", priority: 2, matcher: .init(pathContains: "/step"))
        second.pathReplacement = "/remote/final?q=1"
        rules = TrafficRuleSet(rewriteRules: [second, first])
        try await proxy.syncRules(rules)
        XCTAssertEqual(try get("/edit").output, "/remote/final?q=1:|200")
        rules = TrafficRuleSet(throttle: .init(enabled: true, preset: .custom, latencyMs: 50,
                                               downstreamKBps: 1, upstreamKBps: 1))
        rules.throttle.matcher = match
        try await proxy.syncRules(rules)
        let began = ContinuousClock.now
        let (slow, _) = try launch("/edit/slow")
        try await Task.sleep(for: .milliseconds(180))
        XCTAssertEqual(try get("/outside").output, normal)
        XCTAssertTrue(slow.isRunning)
        try await waitForClient(slow)
        XCTAssertEqual(slow.terminationStatus, 0)
        XCTAssertGreaterThanOrEqual(began.duration(to: .now), .seconds(1))
    }

    func testLocalHTTPHTTPSAndWebSocketFlowsSurviveProxyStop() async throws {
        guard let executable = ProcessInfo.processInfo.environment["NETWORKISPR_SMOKE_MITMDUMP"] else {
            throw XCTSkip("Set NETWORKISPR_SMOKE_MITMDUMP to run the opt-in loopback test.")
        }
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let ca = directory.appendingPathComponent("origin-ca.pem")
        let key = directory.appendingPathComponent("origin-key.pem")
        let requestConfig = directory.appendingPathComponent("request.cnf")
        try """
        [req]
        distinguished_name = dn
        prompt = no
        x509_extensions = extensions
        [dn]
        CN = 127.0.0.1
        [extensions]
        subjectAltName = IP:127.0.0.1
        basicConstraints = critical,CA:TRUE
        keyUsage = critical,digitalSignature,keyEncipherment,keyCertSign
        """.write(to: requestConfig, atomically: true, encoding: .utf8)
        let openssl = try run("/usr/bin/openssl", [
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-config", requestConfig.path, "-keyout", key.path, "-out", ca.path
        ])
        XCTAssertEqual(openssl.status, 0, openssl.output)
        guard openssl.status == 0 else { return }

        let origin = Process()
        let stdout = Pipe()
        origin.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        origin.arguments = ["-I", "-u", "-c", Self.webSocketFixture + Self.originSource, ca.path, key.path]
        origin.standardOutput = stdout
        try origin.run()
        defer {
            if origin.isRunning { origin.terminate() }
            origin.waitUntilExit()
        }
        let ports = try JSONDecoder().decode(Ports.self, from: stdout.fileHandleForReading.availableData)

        let h2Origin = Process()
        defer {
            if h2Origin.isRunning {
                h2Origin.terminate()
                h2Origin.waitUntilExit()
            }
        }
        let h2Port: Int?
        if let node = ProcessInfo.processInfo.environment["NETWORKISPR_SMOKE_NODE"] {
            let output = Pipe()
            h2Origin.executableURL = URL(fileURLWithPath: node)
            h2Origin.arguments = ["--eval", Self.http2OriginSource, "--", ca.path, key.path]
            h2Origin.environment = ["PATH": "/usr/bin:/bin"]
            h2Origin.standardOutput = output
            try h2Origin.run()
            let announcement = String(decoding: output.fileHandleForReading.availableData, as: UTF8.self)
            h2Port = try XCTUnwrap(Int(announcement.trimmingCharacters(in: .whitespacesAndNewlines)),
                                  "The HTTP/2-only origin did not publish its port.")
        } else {
            h2Port = nil
        }
        var expectedPaths: Set<String> = ["/verify-http", "/verify-tls", "/verify-wss"]
        if h2Port != nil { expectedPaths.insert("/verify-h2") }

        let configDirectory = directory.appendingPathComponent("proxy", isDirectory: true)
        try FileManager.default.createDirectory(at: configDirectory, withIntermediateDirectories: false)
        try "ssl_verify_upstream_trusted_ca: \"\(ca.path)\"\n"
            .write(to: configDirectory.appendingPathComponent("config.yaml"), atomically: true, encoding: .utf8)
        let policyURL = directory.appendingPathComponent("policy.json")
        let administrator = SecurityPolicyEngine(fileURL: policyURL, administratorAuthorizer: Administrator())
        try await administrator.setActiveProfile(.testing)
        _ = try await administrator.grantApproval(for: .networkConfiguration,
            scope: "proxy regular 127.0.0.1:\(ports.proxy)", expiresAt: Date().addingTimeInterval(180), oneShot: false)
        try await administrator.setDisposition(.allow, for: .manageCertificates, in: .testing)
        let policy = SecurityPolicyEngine(fileURL: policyURL)
        let database = try FlowDatabase(fileURL: directory.appendingPathComponent("flows.sqlite"), securityPolicy: policy)
        let service = MitmproxyService(database: database, securityPolicy: policy)
        let config = MitmproxyConfig(
            listenPort: ports.proxy, configDirectory: configDirectory, binaryPathOverride: executable
        )
        try await service.start(config: config)

        let proxy = ["--proxy", "http://127.0.0.1:\(ports.proxy)", "--noproxy", ""]
        let http = "http://127.0.0.1:\(ports.http)/verify-http"
        let https = "https://127.0.0.1:\(ports.https)/verify-tls"
        let caManager = ProxyCAManager(configDirectory: configDirectory)
        let proxyCA = directory.appendingPathComponent("exported-proxy-ca.pem")

        do {
            var response = (status: Int32(-1), output: "")
            for _ in 0..<50 {
                response = try curl(proxy + [http])
                if response.status == 0 { break }
                try await Task.sleep(for: .milliseconds(100))
            }
            XCTAssertEqual(response.status, 0, response.output)
            XCTAssertEqual(response.output, "NetworkISPR loopback fixture")

            try await caManager.exportCertificate(to: proxyCA, securityPolicy: policy)
            for key in [caManager.caKeyAndCertificateURL, configDirectory.appendingPathComponent("mitmproxy-ca.p12")] {
                XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: key.path)[.posixPermissions] as? Int, 0o600)
            }
            let tlsResponse = try curl(proxy + ["--cacert", proxyCA.path, https])
            XCTAssertEqual(tlsResponse.status, 0, tlsResponse.output)
            XCTAssertEqual(tlsResponse.output, "NetworkISPR loopback fixture")
            let websocket = try run("/usr/bin/python3", [
                "-I", "-c", Self.webSocketFixture + Self.clientSource, String(ports.proxy), String(ports.https), proxyCA.path
            ])
            XCTAssertEqual(websocket.status, 0, websocket.output)
            XCTAssertEqual(websocket.output, "WebSocket echo verified\n")

            if let h2Port {
                let h2Response = try curl(proxy + [
                    "--cacert", proxyCA.path, "--http2", "--write-out", "\n%{http_version}",
                    "https://127.0.0.1:\(h2Port)/verify-h2"
                ])
                XCTAssertEqual(h2Response.status, 0, h2Response.output)
                XCTAssertEqual(h2Response.output, "NetworkISPR HTTP/2 fixture\n2")
            }

            var flows: [HTTPFlow] = []
            for _ in 0..<50 {
                flows = try await database.fetchFlows(query: FlowQuery())
                if expectedPaths.isSubset(of: Set(flows.map(\.path))),
                   flows.contains(where: { $0.path == "/verify-wss" && $0.webSocketFrames.count == 2 }) { break }
                try await Task.sleep(for: .milliseconds(50))
            }
            XCTAssertTrue(flows.contains { $0.path == "/verify-http" && $0.statusCode == 200 })
            let tlsFlow = try XCTUnwrap(flows.first { $0.path == "/verify-tls" })
            XCTAssertEqual(tlsFlow.statusCode, 200)
            switch tlsFlow.tlsState {
            case .decrypted(_, let version, let chain):
                XCTAssertNotNil(version)
                XCTAssertEqual(chain?.first?.sha256.count, 64)
            default: XCTFail("The HTTPS response must be recorded as decrypted.")
            }
            let wsFlow = try XCTUnwrap(flows.first { $0.path == "/verify-wss" })
            XCTAssertEqual(wsFlow.statusCode, 101)
            XCTAssertTrue(wsFlow.isWebSocket)
            XCTAssertTrue(wsFlow.tlsState.isDecrypted)
            XCTAssertEqual(wsFlow.webSocketFrames.map(\.direction), [.clientToServer, .serverToClient])
            XCTAssertEqual(wsFlow.webSocketFrames.map(\.payloadPreview), ["loopback websocket", "loopback websocket"])
            if h2Port != nil {
                let h2Flow = try XCTUnwrap(flows.first { $0.path == "/verify-h2" })
                XCTAssertEqual(h2Flow.statusCode, 200)
                XCTAssertTrue(h2Flow.httpVersion.hasPrefix("HTTP/2"))
                switch h2Flow.tlsState {
                case .decrypted(let alpn, _, _): XCTAssertEqual(alpn, "h2")
                default: XCTFail("The HTTP/2 response must be recorded as decrypted.")
                }
            }
        } catch {
            await service.stop()
            throw error
        }
        await service.stop()
        let oldFingerprint = try XCTUnwrap(caManager.inspect().sha256Fingerprint)
        let archive = try await service.archiveLocalCA()
        XCTAssertEqual(caManager.inspect().state, .notGenerated)
        XCTAssertEqual(ProxyCAManager(configDirectory: archive).inspect().sha256Fingerprint, oldFingerprint)
        XCTAssertTrue(FileManager.default.fileExists(atPath: archive.appendingPathComponent("mitmproxy-ca.p12").path))
        let stopped = await service.status()
        XCTAssertFalse(stopped.isRunning)
        XCTAssertNil(stopped.lastError)
        let persisted = try await database.fetchFlows(query: FlowQuery())
        XCTAssertEqual(Set(persisted.map(\.path)), expectedPaths)
        XCTAssertEqual(persisted.first { $0.path == "/verify-wss" }?.webSocketFrames.count, 2)
        XCTAssertEqual(try curl(proxy + [http]).status, 7)
        XCTAssertEqual(try curl(["--proxy", "", "--noproxy", "*", http]).output, "NetworkISPR loopback fixture")

        let exportedHAR = try await HARCodec.exportHAR(flows: persisted, securityPolicy: policy)
        let harURL = directory.appendingPathComponent("loopback.har")
        try exportedHAR.write(to: harURL)
        let validation = try run("/usr/bin/python3", [
            "-I", "-c", Self.verifyHARSource, harURL.path, h2Port == nil ? "http1" : "http2"
        ])
        XCTAssertEqual(validation.status, 0, validation.output)

        let policyProbe = "http://127.0.0.1:\(ports.http)/verify-policy-stop"
        try await service.start(config: config)
        do {
            var response = (status: Int32(-1), output: "")
            for _ in 0..<50 {
                response = try curl(proxy + [policyProbe])
                if response.status == 0 { break }
                try await Task.sleep(for: .milliseconds(100))
            }
            XCTAssertEqual(response.status, 0, response.output)
            XCTAssertEqual(response.output, "NetworkISPR loopback fixture")

            var recorded = false
            for _ in 0..<50 {
                recorded = try await database.fetchFlows().contains { $0.path == "/verify-policy-stop" && $0.statusCode == 200 }
                if recorded { break }
                try await Task.sleep(for: .milliseconds(50))
            }
            XCTAssertTrue(recorded, "The proxied request must reach storage before the policy changes.")
            let replacementFingerprint = try XCTUnwrap(caManager.inspect().sha256Fingerprint)
            XCTAssertNotEqual(replacementFingerprint, oldFingerprint)
            do {
                try await service.restoreLocalCA(from: archive)
                XCTFail("Restoring a CA must be refused while the proxy is running.")
            } catch MitmproxyError.alreadyRunning {}

            try await administrator.setDisposition(.deny, for: .trafficAnalysis, in: .testing)
            for _ in 0..<60 {
                if await service.status().isRunning == false { break }
                try await Task.sleep(for: .milliseconds(50))
            }
            let policyStopped = await service.status()
            XCTAssertFalse(policyStopped.isRunning)
            XCTAssertEqual(policyStopped.lastError, Localization.current.text(
                "The proxy stopped because the security policy denied an active operation."
            ))
            XCTAssertEqual(try curl(proxy + [policyProbe]).status, 7)
            XCTAssertEqual(try curl(["--proxy", "", "--noproxy", "*", policyProbe]).output, "NetworkISPR loopback fixture")
            let afterPolicyStop = try await database.fetchFlows()
            XCTAssertEqual(Set(afterPolicyStop.map(\.path)), expectedPaths.union(["/verify-policy-stop"]))
        } catch {
            await service.stop()
            throw error
        }
        await service.stop()

        do {
            try await service.restoreLocalCA(from: archive)
            XCTFail("Restoration must not replace the active CA files.")
        } catch {
            XCTAssertEqual(error.localizedDescription, Localization.current.text("Archive the current proxy CA before restoring another CA."))
            XCTAssertNotEqual(caManager.inspect().sha256Fingerprint, oldFingerprint)
        }
        let replacementArchive = try await service.archiveLocalCA()
        try await administrator.setDisposition(.ask, for: .manageCertificates, in: .testing)
        do {
            try await service.restoreLocalCA(from: archive)
            XCTFail("Restore must require its own policy approval.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .manageCertificates, scope: "CA certificate restore"))
            XCTAssertEqual(ProxyCAManager(configDirectory: archive).inspect().sha256Fingerprint, oldFingerprint)
            XCTAssertEqual(caManager.inspect().state, .notGenerated)
        }
        try await administrator.grantApproval(
            for: .manageCertificates, scope: "CA certificate restore", expiresAt: Date().addingTimeInterval(60), oneShot: true
        )
        try await service.restoreLocalCA(from: archive)
        XCTAssertEqual(caManager.inspect().sha256Fingerprint, oldFingerprint)
        XCTAssertNotEqual(ProxyCAManager(configDirectory: replacementArchive).inspect().sha256Fingerprint, oldFingerprint)

        try await administrator.setDisposition(.allow, for: .trafficAnalysis, in: .testing)
        try await service.start(config: config)
        do {
            var response = (status: Int32(-1), output: "")
            for _ in 0..<50 {
                response = try curl(proxy + ["--cacert", proxyCA.path, https])
                if response.status == 0 { break }
                try await Task.sleep(for: .milliseconds(100))
            }
            XCTAssertEqual(response.status, 0, response.output)
            XCTAssertEqual(response.output, "NetworkISPR loopback fixture")
        } catch {
            await service.stop()
            throw error
        }
        await service.stop()
    }

    private func curl(_ arguments: [String]) throws -> (status: Int32, output: String) {
        try run("/usr/bin/curl", ["--disable", "--fail", "--silent", "--show-error", "--max-time", "2"] + arguments)
    }

    private func run(_ executable: String, _ arguments: [String]) throws -> (status: Int32, output: String) {
        let process = Process()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardOutput = output
        process.standardError = output
        try process.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    private static let webSocketFixture = #"""

    import base64, hashlib, os, socket, ssl, sys

    def accept_token(key):
        guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        return base64.b64encode(hashlib.sha1((key + guid).encode("ascii")).digest()).decode("ascii")

    def read_exact(stream, length):
        data = stream.read(length)
        assert len(data) == length, "Incomplete fixture frame"
        return data

    def transform(payload, key):
        return bytes(byte ^ key[index % 4] for index, byte in enumerate(payload))

    def read_frame(stream, masked):
        opcode, length = read_exact(stream, 2)
        assert bool(length & 128) == masked and length & 127 < 126, "Invalid fixture frame"
        key = read_exact(stream, 4) if masked else b""
        payload = read_exact(stream, length & 127)
        return opcode, transform(payload, key) if masked else payload

    def frame(opcode, payload, masked):
        assert len(payload) < 126
        if not masked:
            return bytes((opcode, len(payload))) + payload
        key = os.urandom(4)
        return bytes((opcode, 128 | len(payload))) + key + transform(payload, key)

    """# + "\n"

    private static let originSource = """
    import http.server as http_server
    import json, signal, threading

    class Handler(http_server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            if sys.argv[1] in ("--isolation", "--faults"):
                with open(sys.argv[2], "a") as log:
                    print(self.path, file=log)
                if self.path == "/redirect":
                    self.send_response(307)
                    self.send_header("Location", "/must-not-receive")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
            if self.path == "/verify-wss":
                self.echo_websocket()
                return
            body = b"NetworkISPR loopback fixture"
            if self.path == "/edit":
                body = self.headers.get("X-Test", "").encode() + b":" + self.rfile.read(int(self.headers.get("Content-Length", "0")))
            elif self.path.startswith("/remote/"):
                body = (self.path + ":" + self.headers.get("X-NetworkISPR-Map-Hops", "")).encode()
            elif self.path == "/edit/slow":
                body = b"x" * 1024
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def echo_websocket(self):
            self.connection.settimeout(4)
            self.close_connection = True
            assert self.headers["Upgrade"].lower() == "websocket"
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept_token(self.headers["Sec-WebSocket-Key"]))
            self.end_headers()
            for expected in (0x81, 0x88):
                opcode, payload = read_frame(self.rfile, masked=True)
                assert opcode == expected
                self.wfile.write(frame(opcode, payload, masked=False))

        def log_message(self, *args):
            pass

    http = http_server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if sys.argv[1] == "--faults":
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            print(json.dumps(dict(http=http.server_port, https=0, proxy=reserved.getsockname()[1])), flush=True)
        http.serve_forever()
        sys.exit()
    if sys.argv[1] == "--isolation":
        print(http.server_port, flush=True)
        http.serve_forever()
        sys.exit()
    https = http_server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(sys.argv[1], sys.argv[2])
    https.socket = context.wrap_socket(https.socket, server_side=True)
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        proxy_port = reserved.getsockname()[1]
    for server in (http, https):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print(json.dumps(dict(http=http.server_port, https=https.server_port, proxy=proxy_port)), flush=True)
    signal.pause()
    """
    private static let clientSource = #"""
    def read_headers(stream, status):
        assert stream.readline().split()[1] == status, "Unexpected WebSocket fixture status"
        headers = {}
        for line in stream:
            if line == b"\r\n":
                return headers
            name, value = line.decode("ascii").split(":", 1)
            headers[name.lower()] = value.strip()
        raise AssertionError("Incomplete fixture response")

    proxy_port, origin_port = int(sys.argv[1]), int(sys.argv[2])
    host = f"127.0.0.1:{origin_port}"
    payload = b"loopback websocket"
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=4) as connection:
        tunnel = f"CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n"
        connection.sendall(tunnel.encode("ascii"))
        with connection.makefile("rb") as stream:
            read_headers(stream, b"200")
        context = ssl.create_default_context(cafile=sys.argv[3])
        with context.wrap_socket(connection, server_hostname="127.0.0.1") as tls:
            key = base64.b64encode(os.urandom(16)).decode("ascii")
            upgrade = (
                f"GET /verify-wss HTTP/1.1\r\nHost: {host}\r\n"
                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                "Authorization: Bearer fixture-authorization-token\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            tls.sendall(upgrade.encode("ascii"))
            with tls.makefile("rb") as stream:
                headers = read_headers(stream, b"101")
                assert headers["sec-websocket-accept"] == accept_token(key)
                tls.sendall(frame(0x81, payload, masked=True))
                assert read_frame(stream, masked=False) == (0x81, payload)
                close = b"\x03\xe8"
                tls.sendall(frame(0x88, close, masked=True))
                assert read_frame(stream, masked=False) == (0x88, close)
    print("WebSocket echo verified")
    """#

    private static let http2OriginSource = """
    const { createSecureServer } = require("node:http2");
    const { readFileSync } = require("node:fs");
    const [, certificate, key] = process.argv;
    const server = createSecureServer({
        cert: readFileSync(certificate),
        key: readFileSync(key),
        allowHTTP1: false
    });
    server.on("stream", (stream) => {
        stream.respond({ ":status": 200, "content-type": "text/plain" });
        stream.end("NetworkISPR HTTP/2 fixture");
    });
    server.listen(0, "127.0.0.1", () => console.log(server.address().port));
    """

    private static let verifyHARSource = #"""
    import json, math, sys
    from datetime import datetime
    from urllib.parse import urlsplit

    with open(sys.argv[1], encoding="utf-8") as file:
        raw = file.read()
    log = json.loads(raw)["log"]
    assert log["version"] == "1.2"
    assert log["creator"]["name"] and log["creator"]["version"]
    expected = {"/verify-http": 200, "/verify-tls": 200, "/verify-wss": 101}
    if sys.argv[2] == "http2":
        expected["/verify-h2"] = 200
    for entry in log["entries"]:
        url = urlsplit(entry["request"]["url"])
        assert url.hostname == "127.0.0.1" and url.port > 1023
        assert entry["request"]["method"] == "GET"
        assert entry["response"]["status"] == expected.pop(url.path)
        assert entry["request"]["headersSize"] >= -1 and entry["response"]["bodySize"] >= 0
        assert isinstance(entry["cache"], dict)
        assert datetime.fromisoformat(entry["startedDateTime"].replace("Z", "+00:00")).tzinfo
        assert math.isclose(entry["time"], sum(entry["timings"][field] for field in ("send", "wait", "receive")))
        if url.path == "/verify-h2":
            assert entry["request"]["httpVersion"].startswith("HTTP/2")
            assert entry["response"]["httpVersion"].startswith("HTTP/2")
            assert entry["_networkisprTLS"]["decrypted"]["alpn"] == "h2"
        if url.path == "/verify-wss":
            headers = {item["name"].lower(): item["value"] for item in entry["request"]["headers"]}
            assert headers["authorization"] == "[REDACTED]"
            frames = entry["_networkisprWebSocketFrames"]
            assert [f["direction"] for f in frames] == ["client_to_server", "server_to_client"]
            assert [f["payloadPreview"] for f in frames] == ["[REDACTED]", "[REDACTED]"]
    assert not expected, "Missing expected HAR entries"
    assert "fixture-authorization-token" not in raw and "loopback websocket" not in raw
    """#

}

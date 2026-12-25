import XCTest
@testable import NetworkISPRCore

private struct TestGrantingAdminAuthorizer: SecurityPolicyAdminAuthorizing {
    func authorizePolicyChange() async -> Bool { true }
}

final class SimpleAuditSummaryTests: XCTestCase {
    func testIdleWhenNoFlowsOrPackets() {
        let summary = SimpleAuditSummaryBuilder.build(flows: [], packets: [], baselines: [])
        XCTAssertEqual(summary.level, .idle)
        XCTAssertEqual(summary.attentionItemCount, 0)
        XCTAssertTrue(summary.headline(japanese: true).contains("待機中"))
        XCTAssertTrue(summary.headline(japanese: false).contains("Ready"))
    }

    func testGoodWhenCleanHTTPSFlowsOnly() {
        let clean = HTTPFlow(
            id: "clean-1",
            method: "GET",
            scheme: "https",
            host: "safe.example",
            port: 443,
            path: "/ok",
            statusCode: 200,
            responseHeaders: [
                HTTPHeader(name: "Strict-Transport-Security", value: "max-age=31536000")
            ],
            tlsState: .decrypted(alpn: "h2", tlsVersion: "TLSv1.3")
        )
        let summary = SimpleAuditSummaryBuilder.build(flows: [clean], packets: [], baselines: [])
        XCTAssertEqual(summary.level, .good)
        XCTAssertEqual(summary.topDestinations.first?.host, "safe.example")
        XCTAssertEqual(summary.unencryptedHTTPCount, 0)
        XCTAssertEqual(summary.tlsIssueCount, 0)
        XCTAssertTrue(summary.headline(japanese: true).contains("異常なし"))
    }

    func testCautionWhenUnencryptedHTTPOrTLSFailurePresent() {
        let plain = HTTPFlow(
            id: "plain-1",
            method: "GET",
            scheme: "http",
            host: "legacy.example",
            port: 80,
            path: "/info",
            statusCode: 200,
            tlsState: .plaintext
        )
        let tlsFail = HTTPFlow(
            id: "tls-1",
            method: "CONNECT",
            scheme: "https",
            host: "pinned.example",
            port: 443,
            path: "/",
            tlsState: .failed(reason: "SSL alert: bad_certificate")
        )
        let summary = SimpleAuditSummaryBuilder.build(flows: [plain, tlsFail], packets: [], baselines: [])
        XCTAssertEqual(summary.level, .caution)
        XCTAssertEqual(summary.unencryptedHTTPCount, 1)
        XCTAssertEqual(summary.tlsIssueCount, 1)
        XCTAssertEqual(summary.pinningSuspectCount, 1)
        XCTAssertTrue(summary.safetySummary(japanese: true).contains("暗号化されていない通信"))
    }

    func testAlertWhenHighSeverityFindingPresent() {
        let leaked = HTTPFlow(
            id: "leak-1",
            method: "POST",
            scheme: "http",
            host: "insecure.example",
            port: 80,
            path: "/login",
            requestHeaders: [HTTPHeader(name: "Authorization", value: "Bearer secret")],
            statusCode: 200,
            tlsState: .plaintext
        )
        let summary = SimpleAuditSummaryBuilder.build(flows: [leaked], packets: [], baselines: [])
        XCTAssertEqual(summary.level, .alert)
        XCTAssertGreaterThanOrEqual(summary.highSeverityFindingCount, 1)
        XCTAssertTrue(summary.headline(japanese: true).contains("注意が必要"))
    }

    func testRecommendedCaptureInterfacePrefersBridgeThenWiFiThenPrimary() {
        let wifi = InterfaceObservation(name: "en0", displayName: "Wi-Fi", kind: .wifi, addresses: ["192.168.1.5"], isUp: true)
        let bridge = InterfaceObservation(name: "bridge100", displayName: "Bridge", kind: .bridge, addresses: ["192.168.2.1"], isUp: true)
        let snapshot = NetworkSnapshot(interfaces: [wifi, bridge], primaryIPv4Interface: "en0")

        XCTAssertEqual(SimpleAuditSummaryBuilder.recommendedCaptureInterface(from: snapshot, observedBridge: "bridge101"), "bridge101")
        XCTAssertEqual(SimpleAuditSummaryBuilder.recommendedCaptureInterface(from: snapshot, observedBridge: nil), "bridge100")

        let wifiOnly = NetworkSnapshot(interfaces: [wifi], primaryIPv4Interface: "en0")
        XCTAssertEqual(SimpleAuditSummaryBuilder.recommendedCaptureInterface(from: wifiOnly, observedBridge: nil), "en0")
    }

    func testPortProbeDetectsBusyPortAndSuggestsFreeAlternative() throws {
        // Bind a real ephemeral loopback listening socket
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { Darwin.close(fd) }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(bindRes, 0)
        XCTAssertEqual(Darwin.listen(fd, 1), 0)

        var boundAddr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &len)
            }
        }
        let busyPort = Int(UInt16(bigEndian: boundAddr.sin_port))

        XCTAssertFalse(MitmproxyPortProbe.isPortAvailable(host: "127.0.0.1", port: busyPort))
        let suggested = MitmproxyPortProbe.suggestAvailablePort(host: "127.0.0.1", excluding: busyPort)
        XCTAssertNotNil(suggested)
        XCTAssertNotEqual(suggested, busyPort)
    }

    func testMitmproxyPortConflictDoesNotConsumeOneShotApproval() async throws {
        // Bind a real listening socket so start(config:) hits portInUse
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { Darwin.close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        _ = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(Darwin.listen(fd, 1), 0)
        var boundAddr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &len)
            }
        }
        let busyPort = Int(UInt16(bigEndian: boundAddr.sin_port))

        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        // Create a dummy executable so binaryNotFound does not trigger first
        let fakeBin = dir.appendingPathComponent("mitmdump")
        try Data("#!/bin/sh\nexit 0\n".utf8).write(to: fakeBin)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fakeBin.path)

        let db = try FlowDatabase(fileURL: nil)
        let policy = SecurityPolicyEngine(
            fileURL: dir.appendingPathComponent("policy.json"),
            administratorAuthorizer: TestGrantingAdminAuthorizer()
        )
        // Configure secure profile: allow non-TLS requirements, require Ask + one-shot approval on tlsDecryption
        try await policy.setDisposition(.allow, for: .trafficAnalysis, in: .secure)
        try await policy.setDisposition(.allow, for: .manageCertificates, in: .secure)
        try await policy.setDisposition(.allow, for: .networkConfiguration, in: .secure)
        try await policy.setDisposition(.ask, for: .tlsDecryption, in: .secure)
        let scope = "127.0.0.1:\(busyPort)"
        let approval = try await policy.grantApproval(
            for: .tlsDecryption,
            scope: scope,
            expiresAt: Date().addingTimeInterval(300),
            oneShot: true
        )

        let service = MitmproxyService(database: db, securityPolicy: policy)
        let config = MitmproxyConfig(
            mode: .regular,
            listenHost: "127.0.0.1",
            listenPort: busyPort,
            configDirectory: dir.appendingPathComponent("mitm"),
            binaryPathOverride: fakeBin.path,
            forcePortPrecheck: true
        )

        do {
            try await service.start(config: config)
            XCTFail("Expected portInUse error")
        } catch MitmproxyError.portInUse(_, let port, let suggested) {
            XCTAssertEqual(port, busyPort)
            XCTAssertNotNil(suggested)
        }

        // One-shot approval MUST still be intact (not consumed on port conflict!)
        let snap = await policy.snapshot()
        XCTAssertTrue(snap.approvals.contains { $0.id == approval.id })
    }

    func testFaultSimulationApplyActiveDefaultsIfNeeded() {
        var config = FaultSimulationConfig.disabled
        XCTAssertFalse(config.enabled)
        XCTAssertEqual(config.mode, .none)
        XCTAssertEqual(config.probabilityPercent, 0)

        // Turning ON from disabled should auto-populate drop502 / 100%
        config.enabled = true
        config.applyActiveDefaultsIfNeeded()
        XCTAssertEqual(config.mode, .drop502)
        XCTAssertEqual(config.probabilityPercent, 100)

        // Existing explicit choices must be preserved
        config.mode = .jitterDelay
        config.probabilityPercent = 40
        config.applyActiveDefaultsIfNeeded()
        XCTAssertEqual(config.mode, .jitterDelay)
        XCTAssertEqual(config.probabilityPercent, 40)
    }
}

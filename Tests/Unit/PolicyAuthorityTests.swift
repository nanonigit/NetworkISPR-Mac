import XCTest
import CryptoKit
import Security
@testable import NetworkISPRCore

private struct RuntimeChannel: PolicyChannel {
    let store: ProtectedPolicyStore
    func send(_ request: PolicyEnvelope) throws -> Data {
        let bytes = try JSONEncoder().encode(request)
        return try store.apply(JSONDecoder().decode(PolicyEnvelope.self, from: bytes), administrator: false)
    }
}

final class PolicyAuthorityTests: XCTestCase, @unchecked Sendable {
    private let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    private var store: ProtectedPolicyStore { .init(directory: root, owner: geteuid()) }
    private var live: URL { root.appendingPathComponent("policy.json") }
    private let scope = "proxy regular 127.0.0.1:48081"
    private var grant: SecurityPolicyApproval {
        .init(operation: .networkConfiguration, scope: scope, createdAt: Date(),
              expiresAt: Date().addingTimeInterval(600), oneShot: true)
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: root)
        super.tearDown()
    }

    private func engine() -> SecurityPolicyEngine {
        SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: MacOSAdministratorAuthorizer(),
                             channel: RuntimeChannel(store: store))
    }

    func testSharedXPCDenialAcrossConsoleMCPAndAI() async throws {
        var settings = SecurityPolicySnapshot()
        settings.profileRules[.secure]?[.authenticateAndAuthorize] = .allow
        settings.profileRules[.secure]?[.mcpServerAccess] = .deny
        settings.profileRules[.secure]?[.localLLMUse] = .deny
        _ = try store.apply(.init(command: .migrate, payload: JSONEncoder().encode(settings)), administrator: true)
        let delegate = TestListener(store: store)
        let listener = NSXPCListener.anonymous()
        listener.delegate = delegate
        listener.resume()
        defer { listener.invalidate(); withExtendedLifetime(delegate) {} }
        let channel = TestChannel(endpoint: listener.endpoint)
        let console = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: MacOSAdministratorAuthorizer(), channel: channel)
        let ai = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: MacOSAdministratorAuthorizer(), channel: channel)
        let request = #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_flows","arguments":{}}}"#
        let response = try await MCPServer.runConsoleRequest(
            request, securityPolicy: console, database: { try FlowDatabase(fileURL: nil, securityPolicy: console) },
            governance: MCPGovernanceStore(securityPolicy: console)
        )
        XCTAssertTrue(response?.contains("\"isError\":true") == true)
        do {
            _ = try await AIClient(transport: NoRequests(), securityPolicy: ai)
                .complete(systemPrompt: "", userPrompt: "fixture", config: AIProviderConfig())
            XCTFail("AI request should be denied")
        } catch SecurityPolicyError.operationDenied(.localLLMUse, _) {}
        let audit = await console.snapshot().auditEvents
        XCTAssertTrue(audit.contains { $0.operation == .mcpServerAccess && $0.disposition == .deny })
        XCTAssertTrue(audit.contains { $0.operation == .localLLMUse && $0.disposition == .deny })
    }

    func testAnonymousXPCTransportsReadsAndRejectsUnauthorizedChanges() throws {
        let data = try JSONEncoder().encode(SecurityPolicySnapshot())
        _ = try store.apply(.init(command: .migrate, payload: data), administrator: true)
        let delegate = TestListener(store: store)
        let listener = NSXPCListener.anonymous()
        listener.delegate = delegate
        listener.resume()
        defer { listener.invalidate(); withExtendedLifetime(delegate) {} }
        func send(_ request: PolicyEnvelope) throws -> Data {
            try SignedPolicyChannel.exchange(request, over: NSXPCConnection(listenerEndpoint: listener.endpoint))
        }
        XCTAssertEqual(try send(.init(command: .read)), data)
        let change = try JSONEncoder().encode(SecurityPolicySnapshot(activeProfile: .testing))
        let request = PolicyEnvelope(command: .commit, revision: Data(SHA256.hash(data: data)), payload: change)
        XCTAssertThrowsError(try send(request))
        XCTAssertEqual(try send(.init(command: .read)), data)
    }

    func testXPCRejectsUnprivilegedAndInvalidatedAuthorizationForms() throws {
        let initial = try JSONEncoder().encode(SecurityPolicySnapshot())
        _ = try store.apply(.init(command: .migrate, payload: initial), administrator: true)
        let delegate = TestListener(store: store)
        let listener = NSXPCListener.anonymous()
        listener.delegate = delegate
        listener.resume()
        defer { listener.invalidate(); withExtendedLifetime(delegate) {} }
        let channel = TestChannel(endpoint: listener.endpoint)
        let change = try JSONEncoder().encode(SecurityPolicySnapshot(activeProfile: .testing))
        for invalidated in [false, true] {
            var ref: AuthorizationRef?
            guard AuthorizationCreate(nil, nil, [], &ref) == errAuthorizationSuccess, let ref else {
                throw SecurityPolicyError.administratorAuthorizationRequired
            }
            var released = false
            defer { if !released { AuthorizationFree(ref, [.destroyRights]) } }
            var form = AuthorizationExternalForm()
            guard AuthorizationMakeExternalForm(ref, &form) == errAuthorizationSuccess else {
                throw SecurityPolicyError.administratorAuthorizationRequired
            }
            if invalidated {
                let result = AuthorizationFree(ref, [.destroyRights])
                released = true
                XCTAssertEqual(result, errAuthorizationSuccess)
            }
            let request = PolicyEnvelope(command: .commit, revision: Data(SHA256.hash(data: initial)),
                                         payload: change, credential: withUnsafeBytes(of: &form) { Data($0) })
            XCTAssertThrowsError(try channel.send(request))
            XCTAssertEqual(try channel.send(.init(command: .read)), initial)
        }
    }

    func testRecoveryPreservesNewerPolicyVersionAndOriginalBackup() throws {
        let initial = try JSONEncoder().encode(SecurityPolicySnapshot(activeProfile: .custom))
        _ = try store.apply(.init(command: .migrate, payload: initial), administrator: true)
        let future = try JSONSerialization.data(withJSONObject: [
            "schemaVersion": SecurityPolicySnapshot.currentSchemaVersion + 1,
            "activeProfile": "testing",
            "futureSetting": "keep"
        ])
        try future.write(to: live)
        XCTAssertThrowsError(try store.apply(.init(command: .read), administrator: false))
        XCTAssertThrowsError(try store.apply(.init(command: .recover), administrator: true))
        XCTAssertEqual(try Data(contentsOf: live), future)
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent("original.json")), initial)
    }

    func testMigrationAndRecoveryNeverOverwriteHealthyPolicyOrReplayGrants() throws {
        let snapshot = SecurityPolicySnapshot(activeProfile: .custom, approvals: [grant])
        let data = try JSONEncoder().encode(snapshot)
        let request = PolicyEnvelope(command: .migrate, payload: data)
        XCTAssertThrowsError(try store.apply(request, administrator: false))
        XCTAssertThrowsError(try store.apply(.init(command: .migrate, payload: Data("bad".utf8)), administrator: true))
        _ = try store.apply(request, administrator: true)
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent("original.json")), data)
        XCTAssertEqual(try store.apply(.init(command: .read), administrator: false), data)
        XCTAssertThrowsError(try store.apply(request, administrator: true))
        XCTAssertThrowsError(try store.apply(.init(command: .recover), administrator: true))
        try FileManager.default.removeItem(at: live)
        XCTAssertThrowsError(try store.apply(request, administrator: true))
        try Data().write(to: live)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: live.path)
        XCTAssertThrowsError(try store.apply(.init(command: .recover), administrator: false))
        _ = try store.apply(.init(command: .recover), administrator: true)
        let restored = try ProtectedPolicyStore.decode(Data(contentsOf: live))
        XCTAssertEqual(restored.activeProfile, .custom)
        XCTAssertTrue(restored.approvals.isEmpty)
    }

    func testIndependentClientsConsumeOnceAndFailClosedOnLoss() async throws {
        let original = SecurityPolicySnapshot(approvals: [grant])
        let bytes = try JSONEncoder().encode(original)
        _ = try store.apply(.init(command: .migrate, payload: bytes), administrator: true)
        let app = engine(), other = engine()
        try await app.require(.networkConfiguration, scope: scope)
        let decision = try await other.evaluate(.networkConfiguration, scope: scope)
        XCTAssertEqual(decision, .approvalRequired)
        let snapshot = await other.snapshot()
        XCTAssertEqual(snapshot.auditEvents.count, 2)
        XCTAssertTrue(snapshot.approvals.isEmpty)
        let stale = PolicyEnvelope(command: .commit, revision: Data(SHA256.hash(data: bytes)), payload: bytes)
        XCTAssertThrowsError(try store.apply(stale, administrator: true))
        try FileManager.default.removeItem(at: live)
        do {
            _ = try await FlowStorageConfiguration.load(
                securityPolicy: other, environment: ["NETWORKISPR_FLOW_DB": root.appendingPathComponent("override.sqlite").path]
            )
            XCTFail("A database override cannot bypass policy availability")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .configurationUnreadable)
        }
        let lost = await app.snapshot()
        XCTAssertEqual(lost.configurationIssue, SecurityPolicyEngine.authorityUnavailable)
        do {
            try await other.require(.packetCapture, scope: "en0")
            XCTFail("An unavailable authority must not use local defaults")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .configurationUnreadable)
        }
        try await app.require(.automaticStopAndRecovery, scope: "stop")
    }

    func testUnauthorizedProfileGrantAndAuditChangesRejected() throws {
        let before = SecurityPolicySnapshot()
        let data = try JSONEncoder().encode(before)
        _ = try store.apply(.init(command: .migrate, payload: data), administrator: true)
        for attempted in [SecurityPolicySnapshot(activeProfile: .testing),
                          SecurityPolicySnapshot(approvals: [grant]),
                          SecurityPolicySnapshot(auditLoggingEnabled: false)] {
            let request = PolicyEnvelope(command: .commit, revision: Data(SHA256.hash(data: data)),
                                         payload: try JSONEncoder().encode(attempted))
            XCTAssertThrowsError(try store.apply(request, administrator: false))
        }
        XCTAssertEqual(try Data(contentsOf: live), data)
        XCTAssertFalse(PolicyAdminRight.verify(Data([0])))
    }

    func testLegacyInputBackupRetryAndUnsafePaths() throws {
        let data = Data(#"{"schemaVersion":1,"activeProfile":"testing"}"#.utf8)
        let request = PolicyEnvelope(command: .migrate, payload: data)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                               attributes: [.posixPermissions: 0o700])
        let backup = root.appendingPathComponent("original.json")
        try data.write(to: backup)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: backup.path)
        XCTAssertEqual(try PolicyMigration.source(at: backup), data)
        XCTAssertThrowsError(try store.apply(.init(command: .migrate, payload: Data("{}".utf8)), administrator: true))
        _ = try store.apply(request, administrator: true)
        XCTAssertEqual(try ProtectedPolicyStore.decode(Data(contentsOf: live)).activeProfile, .testing)
        try FileManager.default.removeItem(at: live)
        try FileManager.default.createSymbolicLink(at: live, withDestinationURL: backup)
        XCTAssertThrowsError(try store.apply(.init(command: .read), administrator: false))
        XCTAssertThrowsError(try PolicyMigration.source(at: live))
        XCTAssertThrowsError(try store.apply(request, administrator: true))
        XCTAssertEqual(try Data(contentsOf: backup), data)
    }
}

private final class TestListener: NSObject, NSXPCListenerDelegate {
    let store: ProtectedPolicyStore
    init(store: ProtectedPolicyStore) { self.store = store }
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: PolicyAuthorityXPC.self)
        connection.exportedObject = PolicyEndpoint(store: store)
        connection.resume()
        return true
    }
}

private struct TestChannel: PolicyChannel, @unchecked Sendable {
    let endpoint: NSXPCListenerEndpoint
    func send(_ request: PolicyEnvelope) throws -> Data {
        try SignedPolicyChannel.exchange(request, over: NSXPCConnection(listenerEndpoint: endpoint))
    }
}

private struct NoRequests: HTTPTransport {
    func send(_ request: HTTPExecutionRequest) async throws -> HTTPExecutionResponse {
        XCTFail("Policy denial must precede transport")
        throw CancellationError()
    }
}

extension PolicyAuthorityTests {
    func testAnonymousXPCChecksBothLiveCodeHashes() throws {
        var code: SecCode?
        XCTAssertEqual(SecCodeCopySelf([], &code), errSecSuccess)
        var disk: SecStaticCode?
        XCTAssertEqual(SecCodeCopyStaticCode(try XCTUnwrap(code), [], &disk), errSecSuccess)
        var info: CFDictionary?
        XCTAssertEqual(SecCodeCopySigningInformation(try XCTUnwrap(disk), SecCSFlags(rawValue: kSecCSSigningInformation), &info), errSecSuccess)
        let details = try XCTUnwrap(info as NSDictionary?)
        let hash = try XCTUnwrap(details[kSecCodeInfoUnique] as? Data).map { String(format: "%02x", $0) }.joined()
        let identifier = try XCTUnwrap(details[kSecCodeInfoIdentifier] as? String)
        let wrong = String(repeating: "0", count: 40)
        let pins = PersonalPolicyPins(app: hash, mcp: wrong, helper: String(repeating: "1", count: 40))
        let valid = try pins.requirement(identifier: identifier, hash: hash)
        let invalid = try pins.requirement(identifier: identifier, hash: wrong)
        let initial = try JSONEncoder().encode(SecurityPolicySnapshot())
        _ = try store.apply(.init(command: .migrate, payload: initial), administrator: true)
        func read(client: String, server: String) throws -> Data {
            let delegate = TestListener(store: store)
            let listener = NSXPCListener.anonymous()
            listener.setConnectionCodeSigningRequirement(client)
            listener.delegate = delegate
            listener.resume()
            defer { listener.invalidate(); withExtendedLifetime(delegate) {} }
            let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
            connection.setCodeSigningRequirement(server)
            return try SignedPolicyChannel.exchange(.init(command: .read), over: connection)
        }
        XCTAssertEqual(try read(client: valid, server: valid), initial)
        XCTAssertThrowsError(try read(client: invalid, server: valid))
        XCTAssertThrowsError(try read(client: valid, server: invalid))
    }
}

extension PolicyAuthorityTests {
    func testInstalledPolicyRejectsUnpinnedTestProcess() throws {
        guard ProcessInfo.processInfo.environment["NETWORKISPR_TEST_INSTALLED_POLICY"] == "1" else {
            throw XCTSkip("Requires the registered personal helper and a verified positive control")
        }
        // A stopped service must not count as a successful rejection.
        let bundle = URL(fileURLWithPath: "/Library/Application Support/NetworkISPR-Protected")
            .appendingPathComponent("NetworkISPR Mac.app/Contents/Helpers/NetworkISPRMCP.app")
        try HelperTrustConfiguration(pins: .installed()).verifyMCP(at: bundle)
        func checkTrustedClient() throws {
            let process = Process()
            process.executableURL = bundle.appendingPathComponent("Contents/MacOS/NetworkISPRMCP")
            process.arguments = ["--mcp-audit-retention"]
            process.standardOutput = FileHandle.nullDevice
            try process.run()
            process.waitUntilExit()
            XCTAssertEqual(process.terminationStatus, 0)
        }
        try checkTrustedClient()
        // An invalid revision
        // ensures the commit cannot modify protected state even if peer checks regress.
        let data = try JSONEncoder().encode(SecurityPolicySnapshot())
        for request in [PolicyEnvelope(command: .read),
                        PolicyEnvelope(command: .commit, revision: Data(), payload: data)] {
            let connection = NSXPCConnection(machServiceName: PolicyListener.service, options: .privileged)
            XCTAssertThrowsError(try SignedPolicyChannel.exchange(request, over: connection))
        }
        try checkTrustedClient()
    }
}

extension PolicyAuthorityTests {
    func testIsolatedRecoveryThroughXPCWithMacAdministrator() throws {
        guard ProcessInfo.processInfo.environment["NETWORKISPR_TEST_RECOVERY_AUTH"] == "1" else {
            throw XCTSkip("Interactive authorization in a temporary policy store")
        }
        var policy = SecurityPolicySnapshot(activeProfile: .custom, approvals: [grant])
        policy.profileRules[.custom]?[.networkSharing] = .deny
        let original = try JSONEncoder().encode(policy)
        _ = try store.apply(.init(command: .migrate, payload: original), administrator: true)
        let backup = root.appendingPathComponent("original.json")
        XCTAssertEqual(try Data(contentsOf: backup), original)
        let delegate = TestListener(store: store)
        let listener = NSXPCListener.anonymous()
        listener.delegate = delegate
        listener.resume()
        defer { listener.invalidate(); withExtendedLifetime(delegate) {} }
        let channel = TestChannel(endpoint: listener.endpoint)
        var changed = policy
        changed.profileRules[.custom]?[.networkSharing] = .allow
        let revision = Data(SHA256.hash(data: original))
        XCTAssertThrowsError(try channel.send(.init(command: .commit, revision: revision,
                                                   payload: JSONEncoder().encode(changed))))
        XCTAssertEqual(try channel.send(.init(command: .read)), original)

        try Data("broken".utf8).write(to: live)
        XCTAssertThrowsError(try channel.send(.init(command: .read)))
        XCTAssertThrowsError(try channel.send(.init(command: .recover)))
        XCTAssertEqual(try Data(contentsOf: live), Data("broken".utf8))
        let right = try PolicyAdminRight.acquire()
        try withExtendedLifetime(right) {
            _ = try channel.send(.init(command: .recover, credential: right.export()))
        }
        let restored = try ProtectedPolicyStore.decode(channel.send(.init(command: .read)))
        XCTAssertEqual(restored.activeProfile, .custom)
        XCTAssertEqual(restored.disposition(for: .networkSharing), .deny)
        XCTAssertTrue(restored.approvals.isEmpty)
        XCTAssertEqual(try Data(contentsOf: backup), original)
    }
}

private actor PolicyProbeTransport: ExternalMCPTransport, HTTPTransport {
    private(set) var mcpCalls = 0
    private(set) var aiCalls = 0
    func callTool(server: ExternalMCPServerConfig, toolName: String, argumentsJSON: String) async throws -> String {
        mcpCalls += 1
        return "fixture"
    }
    func send(_ request: HTTPExecutionRequest) async throws -> HTTPExecutionResponse {
        aiCalls += 1
        throw CancellationError() // Stop at the transport boundary without an external request.
    }
}

extension PolicyAuthorityTests {
    @MainActor
    func testSharedPolicyMatrixAcrossXPCClients() async throws {
        let server = ExternalMCPServerConfig(name: "fixture", command: "/usr/bin/true", enabled: true,
                                             allowedTools: ["read_symbol"], requireHumanApproval: false)
        let delegate = TestListener(store: store)
        let listener = NSXPCListener.anonymous()
        listener.delegate = delegate
        listener.resume()
        defer { listener.invalidate(); withExtendedLifetime(delegate) {} }
        let channel = TestChannel(endpoint: listener.endpoint)
        func client() -> SecurityPolicyEngine {
            SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: MacOSAdministratorAuthorizer(), channel: channel)
        }
        let ui = client(), api = client(), console = client(), external = client(), ai = client()
        let transport = PolicyProbeTransport()
        let mcp = ExternalMCPClient(governance: MCPGovernanceStore(securityPolicy: external),
                                    transport: transport, securityPolicy: external)
        let operations: [SecurityOperation] = [.networkSharing, .trafficAnalysis, .mcpServerAccess,
                                                .externalMCPCall, .localLLMUse]
        let grants = operations.map { SecurityPolicyApproval(operation: $0, scope: "*", createdAt: Date(),
                                                            expiresAt: Date().addingTimeInterval(120), oneShot: true) }
        var expectedCalls = 0
        for (rule, approved) in [(SecurityDisposition.deny, false), (.ask, false), (.ask, true), (.allow, false)] {
            var snapshot = SecurityPolicySnapshot(approvals: approved ? grants : [])
            snapshot.profileRules[.secure]?[.networkConfiguration] = .allow
            snapshot.profileRules[.secure]?[.networkIsolation] = .allow
            snapshot.profileRules[.secure]?[.authenticateAndAuthorize] = .allow
            for operation in operations { snapshot.profileRules[.secure]?[operation] = rule }
            let encoder = JSONEncoder()
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: encoder.encode(snapshot)) as? [String: Any])
            object["externalMCPServers"] = try JSONSerialization.jsonObject(with: encoder.encode([server.registration()]))
            let bytes = try JSONSerialization.data(withJSONObject: object)
            if rule == .deny {
                _ = try store.apply(.init(command: .migrate, payload: bytes), administrator: true)
            } else {
                let current = try channel.send(.init(command: .read))
                _ = try store.apply(.init(command: .commit, revision: Data(SHA256.hash(data: current)),
                                          payload: bytes), administrator: true)
            }
            if rule == .deny {
                let current = try channel.send(.init(command: .read))
                for operation in operations {
                    var forged = try JSONDecoder().decode(SecurityPolicySnapshot.self, from: current)
                    forged.profileRules[.secure]?[operation] = .allow
                    let request = PolicyEnvelope(command: .commit, revision: Data(SHA256.hash(data: current)),
                                                 payload: try encoder.encode(forged))
                    XCTAssertThrowsError(try channel.send(request))
                    XCTAssertEqual(try channel.send(.init(command: .read)), current)
                }
            }
            let allowed = rule == .allow || approved
            if allowed { expectedCalls += 1 }
            var opened = false
            try? await SharingSetup.openSettings(uplink: "", policy: ui, currentSelection: { "" }) { opened = true }
            XCTAssertEqual(opened, allowed)
            let decision = try await api.evaluate(.trafficAnalysis, scope: "fixture")
            let expected: SecurityPolicyDecision = approved ? .allowedByApproval(approvalID: grants[1].id)
                : (rule == .allow ? .allowedByPolicy : (rule == .deny ? .denied : .approvalRequired))
            XCTAssertEqual(decision, expected)
            let request = #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_flows","arguments":{}}}"#
            let response = try await MCPServer.runConsoleRequest(
                request, securityPolicy: console, database: { try FlowDatabase(fileURL: nil, securityPolicy: console) },
                governance: MCPGovernanceStore(securityPolicy: console))
            XCTAssertEqual(response?.contains("\"isError\":true"), !allowed)
            _ = try? await mcp.callTool(server: server, toolName: "read_symbol", argumentsJSON: "{}", sessionID: "fixture")
            _ = try? await AIClient(transport: transport, securityPolicy: ai)
                .complete(systemPrompt: "", userPrompt: "fixture", config: AIProviderConfig())
            let outbound = await transport.mcpCalls, completions = await transport.aiCalls
            XCTAssertEqual(outbound, expectedCalls)
            XCTAssertEqual(completions, expectedCalls)
            let saved = await ui.snapshot()
            XCTAssertTrue(saved.approvals.isEmpty)
            for operation in operations {
                let event = try XCTUnwrap(saved.auditEvents.last { $0.operation == operation })
                XCTAssertEqual(event.disposition, rule)
                XCTAssertEqual(event.approvalID, approved ? grants.first { $0.operation == operation }?.id : nil)
            }
        }
    }
}

#if NETWORKISPR_UID_PROBE
extension PolicyAuthorityTests {
    func testUIDProbeRequiresControlCommitAndExplicitReply() throws {
        let delegate = TestListener(store: store)
        let listener = NSXPCListener.anonymous()
        listener.delegate = delegate
        listener.resume()
        defer { listener.invalidate(); withExtendedLifetime(delegate) {} }
        let channel = TestChannel(endpoint: listener.endpoint)
        XCTAssertThrowsError(try UIDPolicyProbe.verify(channel))
        _ = try store.apply(.init(command: .migrate, payload: UIDPolicyProbe.fixture), administrator: true)
        try UIDPolicyProbe.verify(channel)
        XCTAssertEqual(try Data(contentsOf: live), UIDPolicyProbe.fixture)
    }
}
#endif

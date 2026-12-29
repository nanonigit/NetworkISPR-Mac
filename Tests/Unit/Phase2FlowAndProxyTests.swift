import CryptoKit
import SQLite3
import XCTest
@testable import NetworkISPRCore

private struct ProxyPolicyTestAuthorizer: SecurityPolicyAdminAuthorizing {
    func authorizePolicyChange() async -> Bool { true }
}

private final class TestFlowPayloadKeyStore: FlowPayloadKeyStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [UUID: SymmetricKey] = [:]

    func createKey(id: UUID) throws -> SymmetricKey {
        lock.lock()
        defer { lock.unlock() }
        let key = SymmetricKey(size: .bits256)
        keys[id] = key
        return key
    }

    func loadKey(id: UUID) throws -> SymmetricKey {
        lock.lock()
        defer { lock.unlock() }
        guard let key = keys[id] else { throw FlowDatabaseError.payloadProtection("Missing test key.") }
        return key
    }

    func deleteKey(id: UUID) throws {
        lock.withLock { _ = keys.removeValue(forKey: id) }
    }

    var keyCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return keys.count
    }
}

final class Phase2FlowAndProxyTests: XCTestCase {
    func testHARImportWithDuplicateIDsPreservesSavedFlowsAndRelinksFrames() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let policy = try await policyAllowing(.exportTrafficData)
        let db = try FlowDatabase(fileURL: nil, payloadKey: SymmetricKey(size: .bits256))
        let originalFrame = WebSocketFrameRecord(
            id: "same-frame", flowID: "same-flow", direction: .serverToClient, opcode: .text,
            payloadPreview: "saved frame", byteCount: 11
        )
        let original = HTTPFlow(id: "same-flow", method: "GET", scheme: "wss", host: "example.test", port: 443,
                                path: "/existing", webSocketFrames: [originalFrame])
        let imported = HTTPFlow(id: original.id, method: "GET", scheme: "wss", host: "example.test", port: 443,
                                path: "/imported", webSocketFrames: [originalFrame, originalFrame])
        try await db.upsert(original)
        let originalRow = try await db.fetchFlow(id: original.id)
        XCTAssertNotNil(originalRow)
        let har = try await HARCodec.exportHAR(flows: [imported, imported], securityPolicy: policy, maskSensitive: false)
        try har.write(to: url)
        let decoded = try await HARCodec.importHAR(from: url, securityPolicy: policy)
        try await db.insertImportedFlows(decoded)

        let saved = try await db.fetchFlow(id: original.id)
        XCTAssertEqual(saved, originalRow)
        let added = try await db.fetchFlows(query: FlowQuery(searchText: "/imported"))
        XCTAssertEqual(added.count, 2)
        XCTAssertEqual(Set(added.map(\.id)).count, 2)
        XCTAssertTrue(added.allSatisfy { row in
            row.id != original.id && row.webSocketFrames.count == 2 &&
                row.webSocketFrames.allSatisfy { $0.flowID == row.id && $0.id != originalFrame.id }
        })
        XCTAssertEqual(Set(added.flatMap(\.webSocketFrames).map(\.id)).count, 4)

        let invalidFrame = WebSocketFrameRecord(
            flowID: imported.id, direction: .serverToClient, opcode: .text,
            payloadPreview: "", byteCount: Int.max
        )
        let invalid = HTTPFlow(id: imported.id, method: "GET", scheme: "wss", host: "example.test", port: 443,
                               path: "/invalid", webSocketFrames: [invalidFrame])
        do {
            try await db.insertImportedFlows([imported, invalid])
            XCTFail("An invalid frame count must reject the full import.")
        } catch FlowDatabaseError.corruptRecord {
        }
        let afterFailure = try await db.statistics()
        XCTAssertEqual(afterFailure.flowCount, 3)
        XCTAssertEqual(afterFailure.webSocketFrameCount, 5)
    }

    func testFlowCapacityRollsBackAnEntireBatchWithoutEvictingSavedData() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let url = folder.appendingPathComponent("limit.sqlite")
        for fileURL in [nil, url] {
            let db = try FlowDatabase(fileURL: fileURL, maxBytes: 64 * 1024)
            let saved = HTTPFlow(id: "saved", method: "GET", scheme: "https", host: "test.local",
                                 port: 443, path: "/", requestBody: Data("original".utf8))
            let changed = HTTPFlow(id: saved.id, method: "GET", scheme: "https", host: "test.local",
                                   port: 443, path: "/", requestBody: Data("changed".utf8))
            let oversized = HTTPFlow(id: "too-large", method: "POST", scheme: "https", host: "test.local",
                                     port: 443, path: "/", requestBody: Data(repeating: 1, count: 128 * 1024))
            try await db.upsert(saved)
            do {
                try await db.upsertBatch([changed, oversized])
                XCTFail("A batch that exceeds the SQLite page budget must fail.")
            } catch FlowDatabaseError.storageFull {
            }
            let original = try await db.fetchFlow(id: saved.id)
            let rejected = try await db.fetchFlow(id: oversized.id)
            XCTAssertEqual(original?.requestBody, saved.requestBody)
            XCTAssertNil(rejected)
            try await db.upsert(changed)
            let retried = try await db.fetchFlow(id: saved.id)
            XCTAssertEqual(retried?.requestBody, changed.requestBody)
        }
    }

    func testPersonalKeychainRoundTrip() throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["NETWORKISPR_TEST_PERSONAL_KEYCHAIN"] == "1")
        let id = UUID()
        let store = KeychainFlowPayloadKeyStore.personal
        let key = try store.createKey(id: id)
        defer { XCTAssertNoThrow(try store.deleteKey(id: id)) }
        XCTAssertEqual(try store.loadKey(id: id), key)
    }

    func testPersonalEncryptedCopySelectionAndMissingKey() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("source.sqlite")
        let destination = root.appendingPathComponent("encrypted.sqlite")
        let policy = try await policyAllowing(.configureFlowStorage)
        try await policy.setDisposition(.allow, for: .exportTrafficData, in: .secure)
        let keys = TestFlowPayloadKeyStore()
        let source = try FlowStorageConfiguration(environment: ["NETWORKISPR_FLOW_DB": file.path],
                                                  selectedEncryptedPath: nil, personalStore: keys)
        let db = try source.open(securityPolicy: policy)
        let data = Data("personal-copy-738902".utf8)
        try await db.upsertBatch([HTTPFlow(id: "sample", method: "POST", scheme: "https", host: "test.local",
                                           port: 443, path: "/", requestBody: data)])
        XCTAssertEqual(keys.keyCount, 0)
        let count = try await source.copyToEncrypted(at: destination, securityPolicy: policy)
        XCTAssertEqual(count, 1)
        XCTAssertNil(try Data(contentsOf: destination).range(of: data))
        let settings = try FlowStorageConfiguration(environment: [:], selectedEncryptedPath: nil, personalStore: keys)
        try await settings.saveEncryptedDatabaseSelection(at: destination, securityPolicy: policy)
        let selected = await policy.snapshot().encryptedFlowDatabasePath
        XCTAssertEqual(selected, destination.path)
        let reopened = try FlowStorageConfiguration(environment: [:], selectedEncryptedPath: selected, personalStore: keys)
        let rows = try await reopened.open(securityPolicy: policy).fetchFlows()
        XCTAssertEqual(rows.first?.requestBody, data)
        let second = root.appendingPathComponent("second.sqlite")
        let copied = try await reopened.copyToEncrypted(at: second, securityPolicy: policy)
        XCTAssertEqual(copied, 1)
        XCTAssertEqual(keys.keyCount, 2)
        let selectionAfterCopy = await policy.snapshot().encryptedFlowDatabasePath
        XCTAssertEqual(selectionAfterCopy, selected)
        let secondConfig = try FlowStorageConfiguration(environment: [:], selectedEncryptedPath: second.path,
                                                        personalStore: keys)
        let restored = try await secondConfig.open(securityPolicy: policy).fetchFlows()
        XCTAssertEqual(restored, rows)
        XCTAssertNil(try Data(contentsOf: second).range(of: data))
        let lost = TestFlowPayloadKeyStore()
        let missing = try FlowStorageConfiguration(environment: [:], selectedEncryptedPath: selected, personalStore: lost)
        XCTAssertThrowsError(try missing.open(securityPolicy: policy))
        let rejected = root.appendingPathComponent("rejected.sqlite")
        do {
            _ = try await missing.copyToEncrypted(at: rejected, securityPolicy: policy)
            XCTFail("A missing key must not produce a replacement database")
        } catch FlowDatabaseError.payloadProtection {}
        XCTAssertFalse(FileManager.default.fileExists(atPath: rejected.path))
        XCTAssertEqual(lost.keyCount, 0)
        let shared = try FlowStorageConfiguration(environment: ["NETWORKISPR_FLOW_KEYCHAIN_GROUP": "fixture.group"],
                                                  selectedEncryptedPath: selected, personalStore: keys)
        XCTAssertFalse(shared.usesPersonalKeychain)
    }

    func testSavedEncryptedDatabaseSelectionUsesConfiguredKeychainAndRequiresAnExistingFile() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let path = root.appendingPathComponent("move-or-delete.sqlite").path
        let policy = try await policyAllowing(.configureFlowStorage)
        try await policy.setEncryptedFlowDatabasePath(path) {}
        let keychain = ["NETWORKISPR_FLOW_KEYCHAIN_GROUP": "fixture.access.group"]
        let fromSettings = try await FlowStorageConfiguration.load(securityPolicy: policy, environment: keychain)
        XCTAssertEqual(fromSettings.databaseURL.path, path)
        XCTAssertThrowsError(try fromSettings.open(securityPolicy: policy)) { error in
            guard case FlowDatabaseError.openFailed = error else { return XCTFail("Unexpected error: \(error)") }
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: path))

        let plaintextURL = root.appendingPathComponent("plaintext.sqlite")
        let plaintext = try FlowDatabase(fileURL: plaintextURL, securityPolicy: policy)
        try await plaintext.upsert(HTTPFlow(id: "source", method: "GET", scheme: "https",
                                            host: "device.test", port: 443, path: "/"))
        do {
            try await fromSettings.saveEncryptedDatabaseSelection(at: plaintextURL, securityPolicy: policy)
            XCTFail("The selection must contain an encrypted database.")
        } catch FlowDatabaseError.payloadProtection {}
        let afterPlaintext = await policy.snapshot()
        XCTAssertEqual(afterPlaintext.encryptedFlowDatabasePath, path)
        let emptyURL = root.appendingPathComponent("empty.sqlite")
        try Data().write(to: emptyURL)
        do {
            try await fromSettings.saveEncryptedDatabaseSelection(at: emptyURL, securityPolicy: policy)
            XCTFail("An empty existing file must not be initialized during selection.")
        } catch FlowDatabaseError.payloadProtection {}
        XCTAssertTrue(try Data(contentsOf: emptyURL).isEmpty)

        do {
            _ = try await FlowStorageConfiguration.load(securityPolicy: policy, environment: [:])
            XCTFail("Missing shared keychain settings must not fall back to plaintext.")
        } catch FlowDatabaseError.payloadProtection {}

        let explicitPath = root.appendingPathComponent("override.sqlite").path
        let explicit = try await FlowStorageConfiguration.load(
            securityPolicy: policy, environment: ["NETWORKISPR_FLOW_DB": explicitPath]
        )
        XCTAssertEqual(explicit.databaseURL.path, explicitPath)
    }

    func testConfiguredCopyProtectsLegacyManagedNotesWithSingleApprovals() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("saved.sqlite")
        let destination = root.appendingPathComponent("new.sqlite")
        let keys = TestFlowPayloadKeyStore()
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        let db = try FlowDatabase(fileURL: source, keyStore: keys, securityPolicy: policy)
        try await db.upsert(HTTPFlow(id: "legacy", method: "GET", scheme: "https", host: "test.local",
                                     port: 443, path: "/"))
        var connection: OpaquePointer?
        XCTAssertEqual(sqlite3_open_v2(source.path, &connection, SQLITE_OPEN_READWRITE, nil), SQLITE_OK)
        defer { sqlite3_close(connection) }
        XCTAssertEqual(sqlite3_exec(connection, """
            DROP TRIGGER require_protected_metadata_INSERT;
            DROP TRIGGER require_protected_metadata_UPDATE;
            UPDATE http_flows SET note = 'legacy-note-721', tags_json = '[]', tls_state_json = '{"plaintext":{}}';
            PRAGMA user_version = 3;
            """, nil, nil, nil), SQLITE_OK)
        let storage = try FlowStorageConfiguration(environment: [:], selectedEncryptedPath: source.path,
                                                   personalStore: keys)
        for operation in [SecurityOperation.exportTrafficData, .configureFlowStorage] {
            try await policy.setDisposition(.ask, for: operation, in: .secure)
            _ = try await policy.grantApproval(for: operation, scope: "encrypted flow database copy",
                                               expiresAt: Date().addingTimeInterval(60), oneShot: true)
        }
        let count = try await storage.copyToEncrypted(at: destination, securityPolicy: policy)
        XCTAssertEqual(count, 1)
        let state = await policy.snapshot()
        XCTAssertTrue(state.approvals.isEmpty)
        XCTAssertNil(try Data(contentsOf: destination).range(of: Data("legacy-note-721".utf8)))
        let copy = try FlowDatabase(fileURL: destination, keyStore: keys, securityPolicy: policy)
        let row = try await copy.fetchFlow(id: "legacy")
        let original = try await db.fetchFlow(id: "legacy")
        var version: OpaquePointer?
        XCTAssertEqual(sqlite3_prepare_v2(connection, "PRAGMA user_version", -1, &version, nil), SQLITE_OK)
        defer { sqlite3_finalize(version) }
        XCTAssertEqual(sqlite3_step(version), SQLITE_ROW)
        XCTAssertEqual(sqlite3_column_int(version, 0), 3)
        XCTAssertEqual(row?.note, "legacy-note-721")
        XCTAssertEqual(row, original)
    }

    func testEncryptedCopyRejectsEmptyAndPlaintextSavedSelections() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("source.sqlite")
        let destination = root.appendingPathComponent("copy.sqlite")
        let keys = TestFlowPayloadKeyStore()
        let policy = try await policyAllowing(.configureFlowStorage)
        try await policy.setDisposition(.allow, for: .exportTrafficData, in: .secure)
        let storage = try FlowStorageConfiguration(environment: [:], selectedEncryptedPath: source.path,
                                                   personalStore: keys)
        try Data().write(to: source)
        let override = try FlowStorageConfiguration(environment: ["NETWORKISPR_FLOW_DB": source.path],
                                                     selectedEncryptedPath: nil, personalStore: keys)
        do {
            _ = try await override.copyToEncrypted(at: destination, securityPolicy: policy)
            XCTFail("An empty source must not be initialized")
        } catch FlowDatabaseError.openFailed {}
        XCTAssertTrue(try Data(contentsOf: source).isEmpty)
        _ = try FlowDatabase(fileURL: source, securityPolicy: policy)
        do {
            _ = try await storage.copyToEncrypted(at: destination, securityPolicy: policy)
            XCTFail("A saved encrypted selection cannot fall back to plaintext")
        } catch FlowDatabaseError.payloadProtection {}
        XCTAssertEqual(keys.keyCount, 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: destination.path))
    }

    func testConfiguredEncryptedCopyChecksPolicyBeforeOpeningSource() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let sourceURL = root.appendingPathComponent("source.sqlite")
        let destination = root.appendingPathComponent("encrypted.sqlite")
        let configuration = try FlowStorageConfiguration(environment: [
            "NETWORKISPR_FLOW_DB": sourceURL.path,
            "NETWORKISPR_FLOW_KEYCHAIN_GROUP": "fixture.access.group"
        ])
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        do {
            _ = try await configuration.copyToEncrypted(at: destination, securityPolicy: policy)
            XCTFail("Copy must check permission before opening the source.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .exportTrafficData, scope: "encrypted flow database copy"))
        }
        let scope = "encrypted flow database copy"
        let grant = try await policy.grantApproval(for: .exportTrafficData, scope: scope,
                                                   expiresAt: Date().addingTimeInterval(60), oneShot: true)
        for rule in [SecurityDisposition.deny, .ask] {
            try await policy.setDisposition(rule, for: .configureFlowStorage, in: .secure)
            do {
                _ = try await configuration.copyToEncrypted(at: destination, securityPolicy: policy)
                XCTFail("Storage policy must prevent access to source and destination")
            } catch let error as SecurityPolicyError {
                XCTAssertEqual(error, rule == .deny ? .operationDenied(operation: .configureFlowStorage, scope: scope)
                                                     : .approvalRequired(operation: .configureFlowStorage, scope: scope))
            }
            let state = await policy.snapshot()
            XCTAssertEqual(state.approvals.map(\.id), [grant.id])
            XCTAssertFalse(FileManager.default.fileExists(atPath: root.path))
        }
        try await policy.setDisposition(.allow, for: .configureFlowStorage, in: .secure)
        do {
            _ = try await configuration.copyToEncrypted(at: destination, securityPolicy: policy)
            XCTFail("Copy must not create a missing source.")
        } catch FlowDatabaseError.openFailed {}
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.path))
    }

    func testEncryptedCopyPublishesAllBatchesWithoutReplacingSourceOrDestination() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let sourceURL = root.appendingPathComponent("source.sqlite")
        let targetURL = root.appendingPathComponent("encrypted.sqlite")
        let policy = try await policyAllowing(.exportTrafficData)
        try await policy.setDisposition(.allow, for: .configureFlowStorage, in: .secure)
        let source = try FlowDatabase(fileURL: sourceURL, securityPolicy: policy)
        let keyStore = TestFlowPayloadKeyStore()
        let payload = Data("snapshot-secret-942".utf8)
        let rows: [HTTPFlow] = (0..<130).map { index in
            HTTPFlow(id: "flow-\(index)", method: "POST", scheme: "https", host: "test.local",
                     port: 443, path: "/", requestBody: payload)
        }
        try await source.upsertBatch(rows)
        let result = try await source.copyToProtectedDatabase(at: targetURL, keyStore: keyStore)
        XCTAssertEqual(result, rows.count)
        XCTAssertNil(try Data(contentsOf: targetURL).range(of: payload))
        let copied = try FlowDatabase(fileURL: targetURL, keyStore: keyStore)
        let copiedRows = try await copied.fetchFlows()
        XCTAssertEqual(Set(copiedRows.map(\.id)), Set(rows.map(\.id)))
        XCTAssertTrue(copiedRows.allSatisfy { $0.requestBody == payload })
        let original = try await source.fetchFlow(id: rows[0].id)
        XCTAssertEqual(original?.requestBody, payload)
        do {
            _ = try await source.copyToProtectedDatabase(at: targetURL, keyStore: keyStore)
            XCTFail("A published destination must not be replaced.")
        } catch FlowDatabaseError.payloadProtection {
            XCTAssertEqual(keyStore.keyCount, 1)
        }
    }

    func testFailedEncryptedCopyRollsBackOnlyItsOwnKeyAndCanRetry() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let sourceURL = root.appendingPathComponent("source.sqlite")
        let targetURL = root.appendingPathComponent("encrypted.sqlite")
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        let source = try FlowDatabase(fileURL: sourceURL, securityPolicy: policy)
        let keyStore = TestFlowPayloadKeyStore()
        let unrelatedKeyID = UUID()
        _ = try keyStore.createKey(id: unrelatedKeyID)
        do {
            _ = try await source.copyToProtectedDatabase(at: targetURL, keyStore: keyStore)
            XCTFail("A copy must pass export policy first.")
        } catch SecurityPolicyError.approvalRequired(let operation, let scope) {
            XCTAssertEqual(operation, .exportTrafficData)
            XCTAssertEqual(scope, "encrypted flow database copy")
        }
        XCTAssertEqual(keyStore.keyCount, 1)
        try await policy.setDisposition(.allow, for: .exportTrafficData, in: .secure)
        try await policy.setDisposition(.allow, for: .configureFlowStorage, in: .secure)
        let rows = (0..<65).map { index in
            HTTPFlow(id: String(format: "%03d", index), method: "GET", scheme: "https",
                     host: "test.local", port: 443, path: "/")
        }
        try await source.upsertBatch(rows)
        var connection: OpaquePointer?
        XCTAssertEqual(sqlite3_open_v2(sourceURL.path, &connection, SQLITE_OPEN_READWRITE, nil), SQLITE_OK)
        defer { sqlite3_close(connection) }
        let corruptLastRow = "UPDATE http_flows SET request_headers_json = 'broken' WHERE id = '064';"
        XCTAssertEqual(sqlite3_exec(connection, corruptLastRow, nil, nil, nil), SQLITE_OK)
        do {
            _ = try await source.copyToProtectedDatabase(at: targetURL, keyStore: keyStore)
            XCTFail("A failure after the first batch must not publish the partial copy.")
        } catch is DecodingError {
            XCTAssertEqual(keyStore.keyCount, 1)
        }
        let files = try FileManager.default.contentsOfDirectory(atPath: root.path)
        XCTAssertFalse(files.contains(targetURL.lastPathComponent))
        XCTAssertFalse(files.contains { $0.hasPrefix(".networkispr-copy-") })
        XCTAssertNoThrow(try keyStore.loadKey(id: unrelatedKeyID))

        try await source.upsert(try XCTUnwrap(rows.last))
        let copied = try await source.copyToProtectedDatabase(at: targetURL, keyStore: keyStore)
        XCTAssertEqual(copied, rows.count)
        XCTAssertEqual(keyStore.keyCount, 2)
        let reopened = try FlowDatabase(fileURL: targetURL, keyStore: keyStore)
        let reopenedRows = try await reopened.fetchFlows()
        XCTAssertEqual(Set(reopenedRows.map(\.id)), Set(rows.map(\.id)))
    }

    func testConcurrentEncryptedCopiesKeepOnlyThePublishedKey() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let sourceURL = root.appendingPathComponent("source.sqlite")
        let targetURL = root.appendingPathComponent("encrypted.sqlite")
        let policy = try await policyAllowing(.exportTrafficData)
        try await policy.setDisposition(.allow, for: .configureFlowStorage, in: .secure)
        let source = try FlowDatabase(fileURL: sourceURL, securityPolicy: policy)
        let keyStore = TestFlowPayloadKeyStore()
        let flow = HTTPFlow(id: "fixture", method: "GET", scheme: "https", host: "device.test", port: 443, path: "/")
        try await source.upsert(flow)

        let copies = (0..<2).map { _ in
            Task { try await source.copyToProtectedDatabase(at: targetURL, keyStore: keyStore) }
        }
        var successfulCopies = 0
        for copy in copies {
            switch await copy.result {
            case .success(let count):
                XCTAssertEqual(count, 1)
                successfulCopies += 1
            case .failure(FlowDatabaseError.payloadProtection):
                break
            case .failure(let error):
                XCTFail("Unexpected copy failure: \(error)")
            }
        }

        XCTAssertEqual(successfulCopies, 1)
        XCTAssertEqual(keyStore.keyCount, 1)
        let reopened = try FlowDatabase(fileURL: targetURL, keyStore: keyStore)
        let saved = try await reopened.fetchFlow(id: flow.id)
        XCTAssertEqual(saved?.id, flow.id)
    }

    func testManagedFlowKeyFollowsDatabaseIdentifierAndNeverRegeneratesOnLookupFailure() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("test.sqlite")
        let renamed = directory.appendingPathComponent("renamed.sqlite")
        let store = TestFlowPayloadKeyStore()
        let flow = HTTPFlow(id: "test", method: "POST", scheme: "https", host: "device.test",
                            port: 443, path: "/", requestBody: Data("protected".utf8))
        try await writeManagedFlow(flow, to: url, store: store)
        try FileManager.default.moveItem(at: url, to: renamed)

        let emptyStore = TestFlowPayloadKeyStore()
        XCTAssertThrowsError(try FlowDatabase(fileURL: renamed, keyStore: emptyStore))
        XCTAssertEqual(emptyStore.keyCount, 0)
        let reopened = try FlowDatabase(fileURL: renamed, keyStore: store)
        let saved = try await reopened.fetchFlow(id: flow.id)
        XCTAssertEqual(saved?.requestBody, flow.requestBody)
        XCTAssertEqual(store.keyCount, 1)

        let legacyURL = directory.appendingPathComponent("legacy.sqlite")
        let legacy = try FlowDatabase(fileURL: legacyURL)
        try await legacy.upsert(flow)
        let openedWithStore = try FlowDatabase(fileURL: legacyURL, keyStore: store)
        let savedLegacy = try await openedWithStore.fetchFlow(id: flow.id)
        XCTAssertEqual(savedLegacy?.requestBody, flow.requestBody)
        XCTAssertThrowsError(try FlowDatabase(fileURL: legacyURL, keyStore: store, requireManagedProtection: true))
        XCTAssertEqual(store.keyCount, 1)
    }

    func testFlowStorageLaunchConfigurationRejectsInvalidOverrides() throws {
        let defaults = try FlowStorageConfiguration(environment: [:])
        XCTAssertTrue(defaults.databaseURL.path.hasSuffix("/NetworkISPR Mac/flows.sqlite"))
        XCTAssertNil(defaults.keychainAccessGroup)
        let configured = try FlowStorageConfiguration(environment: [
            "NETWORKISPR_FLOW_DB": "/tmp/flows-encrypted.sqlite",
            "NETWORKISPR_FLOW_KEYCHAIN_GROUP": "TEAMID.example.flows"
        ])
        XCTAssertEqual(configured.databaseURL.path, "/tmp/flows-encrypted.sqlite")
        XCTAssertEqual(configured.keychainAccessGroup, "TEAMID.example.flows")
        XCTAssertThrowsError(try FlowStorageConfiguration(environment: ["NETWORKISPR_FLOW_DB": ""]))
        XCTAssertThrowsError(try FlowStorageConfiguration(environment: ["NETWORKISPR_FLOW_KEYCHAIN_GROUP": " "]))
    }

    private func writeManagedFlow(_ flow: HTTPFlow, to url: URL, store: TestFlowPayloadKeyStore) async throws {
        let database = try FlowDatabase(fileURL: url, keyStore: store)
        try await database.upsert(flow)
    }

    func testProtectedDatabaseEncryptsPayloadsAndRequiresTheOriginalKey() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("protected.sqlite")
        let key = SymmetricKey(size: .bits256)
        let flow = HTTPFlow(
            id: "protected-flow", method: "POST", scheme: "https", host: "iot.test", port: 443,
            path: "/device/status?token=query-private-sample#fragment-private-sample",
            requestHeaders: [.init(name: "Authorization", value: "header-private-sample")],
            requestBody: Data("request-private-sample".utf8),
            reasonPhrase: "reason-private-sample",
            responseHeaders: [.init(name: "Set-Cookie", value: "cookie-private-sample")],
            responseBody: Data("response-private-sample".utf8),
            tlsState: .failed(reason: "tls-private-sample"),
            webSocketFrames: [.init(flowID: "protected-flow", direction: .serverToClient, opcode: .text,
                                    payloadPreview: "websocket-private-sample", byteCount: 24)],
            tags: ["tag-private-sample"], note: "note-private-sample"
        )
        let writer = try FlowDatabase(fileURL: url, payloadKey: key)
        try await writer.upsert(flow)
        let walURL = URL(fileURLWithPath: url.path + "-wal")
        let diskData = try Data(contentsOf: url) + Data(contentsOf: walURL)
        for secret in ["header", "request", "cookie", "response", "websocket", "query", "fragment", "reason", "tls", "tag", "note"] {
            XCTAssertNil(diskData.range(of: Data("\(secret)-private-sample".utf8)))
        }
        XCTAssertThrowsError(try FlowDatabase(fileURL: url))
        XCTAssertThrowsError(try FlowDatabase(fileURL: url, payloadKey: SymmetricKey(size: .bits256)))
        let reopened = try FlowDatabase(fileURL: url, payloadKey: key)
        let row = try await reopened.fetchFlow(id: flow.id)
        XCTAssertEqual(row?.requestHeaders, flow.requestHeaders)
        XCTAssertEqual(row?.requestBody, flow.requestBody)
        XCTAssertEqual(row?.responseHeaders, flow.responseHeaders)
        XCTAssertEqual(row?.responseBody, flow.responseBody)
        XCTAssertEqual(row?.path, flow.path)
        XCTAssertEqual(row?.reasonPhrase, flow.reasonPhrase)
        XCTAssertEqual(row?.tlsState, flow.tlsState)
        XCTAssertEqual(row?.tags, flow.tags)
        XCTAssertEqual(row?.note, flow.note)
        XCTAssertEqual(row?.webSocketFrames.first?.payloadPreview, flow.webSocketFrames.first?.payloadPreview)
        let byPath = try await reopened.fetchFlows(query: FlowQuery(searchText: "/device/status"))
        XCTAssertEqual(byPath.map(\.id), [flow.id])
        let byQuery = try await reopened.fetchFlows(query: FlowQuery(searchText: "query-private-sample"))
        XCTAssertTrue(byQuery.isEmpty)
        try await reopened.upsert(flow)
        let samples = try await reopened.fetchBaselineSamples(deviceIdentifier: "ALL", limit: 10)
        XCTAssertEqual(samples.map(\.payloadBytes), [flow.requestBody.count + flow.responseBody.count])

        // Swapping authenticated fields must fail even though both fields use the same key.
        var connection: OpaquePointer?
        XCTAssertEqual(sqlite3_open_v2(url.path, &connection, SQLITE_OPEN_READWRITE, nil), SQLITE_OK)
        defer { sqlite3_close(connection) }
        XCTAssertEqual(sqlite3_exec(connection, "UPDATE http_flows SET note = 'legacy writer';", nil, nil, nil),
                       SQLITE_CONSTRAINT)
        XCTAssertEqual(sqlite3_exec(connection, "UPDATE http_flows SET path = '/old-writer';", nil, nil, nil),
                       SQLITE_CONSTRAINT)
        XCTAssertEqual(sqlite3_exec(connection, "UPDATE http_flows SET request_body = response_body;", nil, nil, nil), SQLITE_OK)
        do {
            _ = try await reopened.fetchFlow(id: flow.id)
            XCTFail("A payload from another field must fail authentication.")
        } catch FlowDatabaseError.payloadProtection {
        }
        let metadataAfterSwap = try await reopened.fetchBaselineSamples(deviceIdentifier: "ALL", limit: 10)
        XCTAssertEqual(metadataAfterSwap.map(\.payloadBytes), [2 * flow.responseBody.count])
        withExtendedLifetime(writer) {}
    }

    func testVersionOneProtectedDatabaseKeepsLegacyTargetAndProtectsNewWrites() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("schema-v1.sqlite")
        let key = SymmetricKey(size: .bits256)
        let writer = try FlowDatabase(fileURL: url, payloadKey: key)
        let legacy = HTTPFlow(id: "legacy", method: "GET", scheme: "https", host: "iot.test", port: 443,
                              path: "/legacy?query=old")
        try await writer.upsert(legacy)
        var connection: OpaquePointer?
        XCTAssertEqual(sqlite3_open_v2(url.path, &connection, SQLITE_OPEN_READWRITE, nil), SQLITE_OK)
        defer { sqlite3_close(connection) }
        let fixtureSQL = """
        DROP TRIGGER require_protected_metadata_INSERT;
        DROP TRIGGER require_protected_metadata_UPDATE;
        UPDATE http_flows SET note = 'old note', tags_json = '["old tag"]', reason_phrase = 'legacy',
            tls_state_json = '{"failed":{"reason":"old diagnostic"}}';
        DROP TRIGGER require_protected_request_target_insert;
        DROP TRIGGER require_protected_request_target_update;
        ALTER TABLE http_flows DROP COLUMN protected_request_target;
        UPDATE http_flows SET path = '/legacy?query=old' WHERE id = 'legacy';
        PRAGMA user_version = 1;
        """
        XCTAssertEqual(sqlite3_exec(connection, fixtureSQL, nil, nil, nil), SQLITE_OK)
        let policy = try await policyAllowing(.exportTrafficData)
        try await policy.setDisposition(.allow, for: .configureFlowStorage, in: .secure)
        let legacyReader = try FlowDatabase(fileURL: url, payloadKey: key, keyStore: nil,
                                            createIfMissing: false, copySourceOnly: true, securityPolicy: policy)
        let directCopy = directory.appendingPathComponent("direct-copy.sqlite")
        let directKeys = TestFlowPayloadKeyStore()
        let directCount = try await legacyReader.copyToProtectedDatabase(at: directCopy, keyStore: directKeys)
        XCTAssertEqual(directCount, 1)
        let directDB = try FlowDatabase(fileURL: directCopy, keyStore: directKeys, securityPolicy: policy)
        let directRow = try await directDB.fetchFlow(id: legacy.id)
        XCTAssertEqual(directRow?.path, legacy.path)
        let upgraded = try FlowDatabase(fileURL: url, payloadKey: key, securityPolicy: policy)
        let old = try await upgraded.fetchFlow(id: legacy.id)
        XCTAssertEqual(old?.path, legacy.path)
        XCTAssertEqual(old?.note, "old note")
        XCTAssertEqual(old?.tags, ["old tag"])
        XCTAssertEqual(old?.reasonPhrase, "legacy")
        XCTAssertEqual(old?.tlsState, .failed(reason: "old diagnostic"))
        let fresh = HTTPFlow(id: "fresh", method: "GET", scheme: "https", host: "iot.test", port: 443,
                             path: "/fresh?query=new-private-value")
        try await upgraded.upsert(fresh)
        let new = try await upgraded.fetchFlow(id: fresh.id)
        XCTAssertEqual(new?.path, fresh.path)
        let querySearch = try await upgraded.fetchFlows(query: FlowQuery(searchText: "new-private-value"))
        XCTAssertTrue(querySearch.isEmpty)

        let destination = directory.appendingPathComponent("protected-copy.sqlite")
        let keys = TestFlowPayloadKeyStore()
        let count = try await upgraded.copyToProtectedDatabase(at: destination, keyStore: keys)
        XCTAssertEqual(count, 2)
        let bytes = try Data(contentsOf: destination)
        for marker in ["old note", "old tag", "old diagnostic", "query=old"] {
            XCTAssertNil(bytes.range(of: Data(marker.utf8)))
        }
        let copy = try FlowDatabase(fileURL: destination, keyStore: keys)
        let restored = try await copy.fetchFlow(id: legacy.id)
        XCTAssertEqual(restored, old)
        let original = try await upgraded.fetchFlow(id: legacy.id)
        XCTAssertEqual(original, old)
        withExtendedLifetime(writer) {}
    }

    func testEnablingProtectionOnAnExistingPlaintextDatabasePreservesItsData() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("legacy.sqlite")
        let legacy = try FlowDatabase(fileURL: url)
        let flow = HTTPFlow(id: "old", method: "POST", scheme: "https", host: "iot.test", port: 443, path: "/",
                            requestBody: Data("legacy data".utf8))
        try await legacy.upsert(flow)
        XCTAssertThrowsError(try FlowDatabase(fileURL: url, payloadKey: SymmetricKey(size: .bits256)))
        let reopened = try FlowDatabase(fileURL: url)
        let stored = try await reopened.fetchFlow(id: flow.id)
        XCTAssertEqual(stored?.requestBody, flow.requestBody)
    }

    func testFileBackedFlowDatabaseProtectsDatabaseAndWALFiles() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("flows.sqlite")
        let db = try FlowDatabase(fileURL: url)
        let flow = HTTPFlow(id: "private-flow", method: "GET", scheme: "https",
                            host: "device.test", port: 443, path: "/")
        try await db.upsert(flow)
        let files = [url, URL(fileURLWithPath: url.path + "-wal"), URL(fileURLWithPath: url.path + "-shm")]
        let directoryAttributes = try FileManager.default.attributesOfItem(atPath: directory.path)
        XCTAssertEqual((directoryAttributes[.posixPermissions] as? NSNumber)?.intValue, 0o700)
        for file in files {
            let attributes = try FileManager.default.attributesOfItem(atPath: file.path)
            XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o600, file.lastPathComponent)
            try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: file.path)
        }
        let reopened = try FlowDatabase(fileURL: url)
        let stored = try await reopened.fetchFlow(id: flow.id)
        XCTAssertEqual(stored?.id, flow.id)
        for file in files {
            let attributes = try FileManager.default.attributesOfItem(atPath: file.path)
            XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o600, file.lastPathComponent)
        }
        withExtendedLifetime(db) {}
    }

    func testFlowDatabaseRefusesLinksToOtherFiles() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let target = directory.appendingPathComponent("keep.txt")
        let contents = Data("preserve".utf8)
        try contents.write(to: target)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: target.path)
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let url = directory.appendingPathComponent("flows.sqlite")
            let link = URL(fileURLWithPath: url.path + suffix)
            try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
            XCTAssertThrowsError(try FlowDatabase(fileURL: url))
            try FileManager.default.removeItem(at: link)
        }
        let hardLink = directory.appendingPathComponent("hardlink.sqlite")
        try FileManager.default.linkItem(at: target, to: hardLink)
        XCTAssertThrowsError(try FlowDatabase(fileURL: hardLink))
        XCTAssertEqual(try Data(contentsOf: target), contents)
        let attributes = try FileManager.default.attributesOfItem(atPath: target.path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o644)
    }

    func testSQLiteFlowPersistenceFilteringAndReopen() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let dbURL = dir.appendingPathComponent("flows.sqlite")

        let wsFrame = WebSocketFrameRecord(
            flowID: "flow-ws-1",
            direction: .clientToServer,
            opcode: .text,
            payloadPreview: #"{"ping":1}"#,
            byteCount: 10
        )
        let flow1 = HTTPFlow(
            id: "flow-https-1",
            startedAt: Date(timeIntervalSince1970: 1_700_000_100),
            durationMs: 42.5,
            method: "POST",
            scheme: "https",
            host: "api.example.test",
            port: 443,
            path: "/v1/telemetry",
            httpVersion: "HTTP/2",
            requestHeaders: [HTTPHeader(name: "Authorization", value: "Bearer supersecret")],
            requestBody: Data(#"{"temp":24}"#.utf8),
            statusCode: 201,
            reasonPhrase: "Created",
            responseHeaders: [HTTPHeader(name: "Content-Type", value: "application/json")],
            responseBody: Data(#"{"ok":true}"#.utf8),
            tlsState: .decrypted(alpn: "h2", tlsVersion: "TLSv1.3")
        )
        let flow2 = HTTPFlow(
            id: "flow-ws-1",
            startedAt: Date(timeIntervalSince1970: 1_700_000_200),
            durationMs: 120.0,
            method: "GET",
            scheme: "wss",
            host: "stream.example.test",
            port: 443,
            path: "/events",
            httpVersion: "HTTP/1.1",
            statusCode: 101,
            reasonPhrase: "Switching Protocols",
            tlsState: .decrypted(alpn: "http/1.1", tlsVersion: "TLSv1.3"),
            webSocketFrames: [wsFrame]
        )

        do {
            let db = try FlowDatabase(fileURL: dbURL)
            try await db.upsertBatch([flow1, flow2])
            let stats = try await db.statistics()
            XCTAssertEqual(stats.flowCount, 2)
            XCTAssertEqual(stats.webSocketFrameCount, 1)
            XCTAssertGreaterThan(stats.databaseBytes, 0)
        }

        // Reopen from disk to verify persistence across restarts
        let deletionPolicy = try await policyAllowing(.deleteTrafficData)
        let reopened = try FlowDatabase(fileURL: dbURL, securityPolicy: deletionPolicy)
        let all = try await reopened.fetchFlows()
        XCTAssertEqual(all.count, 2)
        XCTAssertEqual(all.first?.id, "flow-ws-1") // sorted newest first

        let wsOnly = try await reopened.fetchFlows(query: FlowQuery(webSocketOnly: true))
        XCTAssertEqual(wsOnly.map(\.id), ["flow-ws-1"])
        XCTAssertEqual(wsOnly.first?.webSocketFrames.count, 1)
        XCTAssertEqual(wsOnly.first?.webSocketFrames.first?.payloadPreview, #"{"ping":1}"#)

        let post2xx = try await reopened.fetchFlows(query: FlowQuery(method: "POST", statusClass: 2))
        XCTAssertEqual(post2xx.map(\.id), ["flow-https-1"])

        try await reopened.deleteFlow(id: "flow-ws-1")
        let remaining = try await reopened.fetchFlows()
        XCTAssertEqual(remaining.map(\.id), ["flow-https-1"])
        let statsAfterDelete = try await reopened.statistics()
        XCTAssertEqual(statsAfterDelete.webSocketFrameCount, 0) // CASCADE delete
    }

    func testSQLiteRetentionPruningDeletesOldFlows() async throws {
        let policy = try await policyAllowing(.deleteTrafficData)
        let db = try FlowDatabase(fileURL: nil, retentionDays: 7, securityPolicy: policy)
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        let oldFlow = HTTPFlow(
            id: "old",
            startedAt: now.addingTimeInterval(-10 * 86_400),
            method: "GET",
            scheme: "http",
            host: "old.example.test",
            port: 80,
            path: "/"
        )
        let freshFlow = HTTPFlow(
            id: "fresh",
            startedAt: now.addingTimeInterval(-1 * 86_400),
            method: "GET",
            scheme: "http",
            host: "fresh.example.test",
            port: 80,
            path: "/"
        )
        let boundary = HTTPFlow(id: "boundary", startedAt: now.addingTimeInterval(-7 * 86_400),
                                method: "GET", scheme: "http", host: "boundary.test", port: 80, path: "/")
        try await db.upsertBatch([oldFlow, freshFlow, boundary])
        let preview = try await db.expiredFlowCount(now: now)
        let before = try await db.statistics()
        XCTAssertEqual(preview, 1)
        XCTAssertEqual(before.flowCount, 3)
        let deleted = try await db.pruneExpired(now: now)
        XCTAssertEqual(deleted, 1)
        let remaining = try await db.fetchFlows()
        XCTAssertEqual(remaining.map(\.id), ["fresh", "boundary"])
    }

    func testRetentionPreviewKeepsItsCutoffAndRejectsChangedCountsAcrossConnections() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("flows.sqlite")
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        let database = try FlowDatabase(fileURL: url, securityPolicy: policy)
        let writer = try FlowDatabase(fileURL: url, securityPolicy: policy)
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        func flow(_ id: String, daysAgo: Double) -> HTTPFlow {
            HTTPFlow(id: id, startedAt: now.addingTimeInterval(-daysAgo * 86_400), method: "GET",
                     scheme: "http", host: "fixture.example.test", port: 80, path: "/")
        }
        try await database.upsertBatch([flow("old", daysAgo: 10), flow("boundary", daysAgo: 7)])
        let preview = try await database.previewExpiredFlows(retentionDays: 7, now: now)
        XCTAssertEqual(preview.retentionDays, 7)
        XCTAssertEqual(preview.cutoff, now.addingTimeInterval(-7 * 86_400))
        XCTAssertEqual(preview.count, 1)

        let approval = try await policy.grantApproval(
            for: .deleteTrafficData, scope: "expired HTTP flow retention",
            expiresAt: Date().addingTimeInterval(60), oneShot: true
        )
        try await writer.upsert(flow("imported-old", daysAgo: 8))
        do {
            _ = try await database.pruneExpired(matching: preview)
            XCTFail("A changed count must require a fresh preview.")
        } catch FlowDatabaseError.retentionPreviewChanged {}
        let retained = try await database.fetchFlows()
        XCTAssertEqual(Set(retained.map(\.id)), ["old", "imported-old", "boundary"])
        let afterStale = await policy.snapshot()
        XCTAssertTrue(afterStale.approvals.contains { $0.id == approval.id })

        let refreshed = try await database.previewExpiredFlows(retentionDays: 7, now: now)
        do {
            _ = try await writer.pruneExpired(matching: refreshed)
            XCTFail("A preview must be used with the database instance that generated it.")
        } catch FlowDatabaseError.retentionPreviewChanged {}
        try await writer.upsert(flow("fresh", daysAgo: 0))
        let removed = try await database.pruneExpired(matching: refreshed)
        XCTAssertEqual(removed, 2)
        let remaining = try await writer.fetchFlows()
        XCTAssertEqual(Set(remaining.map(\.id)), ["fresh", "boundary"])
    }

    func testSavedFlowRetentionIsScopedToItsDatabaseAndAutomaticCleanupRequiresAllow() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("flows.sqlite")
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        let db = try FlowDatabase(fileURL: url, securityPolicy: policy)
        let other = try FlowDatabase(fileURL: directory.appendingPathComponent("other.sqlite"), securityPolicy: policy)
        let now = Date(timeIntervalSince1970: 1_750_000_000)

        let initial = try await db.flowRetentionSettings()
        XCTAssertFalse(initial.automaticCleanup)
        let approval = try await policy.grantApproval(
            for: .deleteTrafficData, scope: "HTTP flow retention configuration",
            expiresAt: Date().addingTimeInterval(60), oneShot: true
        )
        try await db.setFlowRetention(days: 7, automaticCleanup: true)
        let reopened = try FlowDatabase(fileURL: url, securityPolicy: policy)
        let saved = try await reopened.flowRetentionSettings()
        let unrelated = try await other.flowRetentionSettings()
        XCTAssertEqual(saved.days, 7)
        XCTAssertTrue(saved.automaticCleanup)
        XCTAssertFalse(unrelated.automaticCleanup)

        let old = HTTPFlow(id: "old-auto", startedAt: now.addingTimeInterval(-9 * 86_400),
                           method: "GET", scheme: "http", host: "test.example", port: 80, path: "/")
        let boundary = HTTPFlow(id: "boundary", startedAt: now.addingTimeInterval(-7 * 86_400),
                                method: "GET", scheme: "http", host: "test.example", port: 80, path: "/")
        try await db.upsertBatch([old, boundary])
        let preview = try await reopened.previewExpiredFlows(now: now)
        XCTAssertEqual(preview.retentionDays, 7)
        XCTAssertEqual(preview.count, 1)
        let blocked = try await reopened.runAutomaticRetentionIfDue(now: now)
        XCTAssertEqual(blocked, 0)
        let savedPolicy = await policy.snapshot()
        XCTAssertFalse(savedPolicy.approvals.contains { $0.id == approval.id })

        try await policy.setDisposition(.allow, for: .deleteTrafficData, in: .secure)
        let removed = try await reopened.runAutomaticRetentionIfDue(now: now)
        XCTAssertEqual(removed, 1)
        let remaining = try await db.fetchFlows()
        XCTAssertEqual(remaining.map(\.id), ["boundary"])

        try await db.upsert(old)
        let sameDay = try await db.runAutomaticRetentionIfDue(now: now.addingTimeInterval(60))
        XCTAssertEqual(sameDay, 0)
        let nextDay = try await db.runAutomaticRetentionIfDue(now: now.addingTimeInterval(86_400))
        XCTAssertEqual(nextDay, 2)
        try await reopened.setFlowRetention(days: 7, automaticCleanup: false)
        try await db.upsert(old)
        let off = try await db.runAutomaticRetentionIfDue(now: now.addingTimeInterval(2 * 86_400))
        XCTAssertEqual(off, 0)
    }

    func testProxyIngestionTriggersConfiguredRetentionAndKeepsNewFlow() async throws {
        let policy = try await policyAllowing(.deleteTrafficData)
        let database = try FlowDatabase(fileURL: nil, securityPolicy: policy)
        try await database.setFlowRetention(days: 7, automaticCleanup: true)
        let expired = HTTPFlow(id: "old", startedAt: Date().addingTimeInterval(-10 * 86_400),
                               method: "GET", scheme: "https", host: "fixture.test", port: 443, path: "/old")
        try await database.upsert(expired)

        let service = MitmproxyService(database: database, securityPolicy: policy)
        await service.ingestLine(#"{"type":"http_flow","flow_id":"new","host":"fixture.test","path":"/new","status_code":200}"#)
        let remaining = try await database.fetchFlows()
        XCTAssertEqual(remaining.map(\.id), ["new"])
        let policyState = await policy.snapshot()
        XCTAssertTrue(policyState.auditEvents.contains { $0.scope == "automatic HTTP flow retention" && $0.outcome == .allowed })
    }

    func testRetentionPruningAskAndDenyPreserveExpiredFlows() async throws {
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        let oldFlow = HTTPFlow(
            id: "retention-policy-old",
            startedAt: now.addingTimeInterval(-10 * 86_400),
            method: "GET",
            scheme: "http",
            host: "old.example.test",
            port: 80,
            path: "/"
        )

        for (disposition, expectedError) in [
            (SecurityDisposition.ask, SecurityPolicyError.approvalRequired(operation: .deleteTrafficData, scope: "expired HTTP flow retention")),
            (SecurityDisposition.deny, SecurityPolicyError.operationDenied(operation: .deleteTrafficData, scope: "expired HTTP flow retention"))
        ] {
            let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
            try await policy.setDisposition(disposition, for: .deleteTrafficData, in: .secure)
            let db = try FlowDatabase(fileURL: nil, retentionDays: 7, securityPolicy: policy)
            try await db.upsert(oldFlow)
            let preview = try await db.expiredFlowCount(now: now)
            XCTAssertEqual(preview, 1)

            do {
                _ = try await db.pruneExpired(now: now)
                XCTFail("Retention deletion must stop for Ask and Deny policies.")
            } catch let error as SecurityPolicyError {
                XCTAssertEqual(error, expectedError)
            }
            let flows = try await db.fetchFlows()
            XCTAssertEqual(flows.map(\.id), [oldFlow.id])
        }
    }

    func testRetentionLaunchSettingsAndMaintenanceDoNotCreateMissingDatabase() throws {
        let missing = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let configuration = try FlowStorageConfiguration(environment: [
            "NETWORKISPR_FLOW_DB": missing.path,
            "NETWORKISPR_FLOW_RETENTION_DAYS": "7"
        ])
        XCTAssertEqual(configuration.retentionDays, 7)
        XCTAssertThrowsError(try configuration.open(
            securityPolicy: SecurityPolicyEngine(fileURL: nil), createIfMissing: false
        ))
        XCTAssertFalse(FileManager.default.fileExists(atPath: missing.path))
        XCTAssertThrowsError(try FlowStorageConfiguration(environment: ["NETWORKISPR_FLOW_RETENTION_DAYS": "0"]))
    }

    func testHARExportMasksSecretsAndRoundTrips() async throws {
        let flow = HTTPFlow(
            id: "har-flow-1",
            startedAt: Date(timeIntervalSince1970: 1_700_000_500),
            durationMs: 18.4,
            method: "POST",
            scheme: "https",
            host: "device.example.test",
            port: 8443,
            path: "/api/login?mode=fast",
            httpVersion: "HTTP/2",
            requestHeaders: [
                HTTPHeader(name: "Authorization", value: "Bearer top-secret-token"),
                HTTPHeader(name: "X-Device-Model", value: "Sensor-A1")
            ],
            requestBody: Data(#"{"api_key":"secret123","hello":"world"}"#.utf8),
            statusCode: 200,
            reasonPhrase: "OK",
            responseHeaders: [
                HTTPHeader(name: "Set-Cookie", value: "session=xyz"),
                HTTPHeader(name: "Content-Type", value: "application/json")
            ],
            responseBody: Data(#"{"status":"ok"}"#.utf8),
            tlsState: .decrypted(alpn: "h2", tlsVersion: "TLSv1.3", certificates: [
                .init(subject: "secret-cert", issuer: "private-ca", sha256: "fixture", expires: "2030")
            ])
        )

        let exportPolicy = try await policyAllowing(.exportTrafficData)
        let maskedHAR = try await HARCodec.exportHAR(
            flows: [flow],
            securityPolicy: exportPolicy,
            maskSensitive: true
        )
        let harString = try XCTUnwrap(String(data: maskedHAR, encoding: .utf8))
        XCTAssertFalse(harString.contains("secret-cert"))
        XCTAssertFalse(harString.contains("top-secret-token"))
        XCTAssertFalse(harString.contains("secret123"))
        XCTAssertFalse(harString.contains("session=xyz"))
        XCTAssertTrue(harString.contains(SensitiveDataMasker.redactedPlaceholder))
        XCTAssertTrue(harString.contains("Sensor-A1"))

        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        try maskedHAR.write(to: url)
        let imported = try await HARCodec.importHAR(from: url, securityPolicy: exportPolicy)
        XCTAssertEqual(imported.count, 1)
        let roundTripped = try XCTUnwrap(imported.first)
        XCTAssertEqual(roundTripped.id, "har-flow-1")
        XCTAssertEqual(roundTripped.method, "POST")
        XCTAssertEqual(roundTripped.host, "device.example.test")
        XCTAssertEqual(roundTripped.port, 8443)
        XCTAssertEqual(roundTripped.path, "/api/login?mode=fast")
        XCTAssertEqual(roundTripped.statusCode, 200)
        XCTAssertEqual(roundTripped.tlsState, .decrypted(alpn: "h2", tlsVersion: "TLSv1.3"))
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: maskedHAR) as? [String: Any])
        var log = try XCTUnwrap(root["log"] as? [String: Any])
        var entries = try XCTUnwrap(log["entries"] as? [[String: Any]])
        entries[0].removeValue(forKey: "_networkisprTLS")
        log["entries"] = entries
        root["log"] = log
        try JSONSerialization.data(withJSONObject: root).write(to: url)
        let external = try await HARCodec.importHAR(from: url, securityPolicy: exportPolicy)
        XCTAssertEqual(external.first?.tlsState, .unverified)
    }

    func testHARImportChecksPolicyBeforeOpeningAFileAndAuditsOnlyFixedScope() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        let missingURL = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
            .appendingPathComponent("private-capture.har")
        let scope = "offline HAR analysis"
        let cases: [(SecurityDisposition, SecurityPolicyError)] = [
            (.ask, .approvalRequired(operation: .trafficAnalysis, scope: scope)),
            (.deny, .operationDenied(operation: .trafficAnalysis, scope: scope))
        ]
        for (disposition, expectedError) in cases {
            try await policy.setDisposition(disposition, for: .trafficAnalysis, in: .secure)
            do {
                _ = try await HARCodec.importHAR(from: missingURL, securityPolicy: policy)
                XCTFail("HAR import must stop before opening the file.")
            } catch let error as SecurityPolicyError {
                XCTAssertEqual(error, expectedError)
            }
            let event = await policy.snapshot().auditEvents.last
            XCTAssertEqual(event?.operation, .trafficAnalysis)
            XCTAssertEqual(event?.scope, scope)
        }
    }

    func testHARMaskCoversDiagnosticsAndDuplicateHeaderFields() async throws {
        let policy = try await policyAllowing(.exportTrafficData)
        let flows = [TLSInspectionState.failed(reason: "private-failure"),
                     .passthrough(reason: "private-passthrough")].enumerated().map { index, tls in
            HTTPFlow(id: "sample-\(index)", method: "POST", scheme: "https", host: "example.test",
                     port: 443, path: "/login", requestHeaders: [
                        .init(name: "Referer", value: "https://example.test/?session=private-session"),
                        .init(name: "Content-Type", value: "text/plain; token=private-request")],
                     requestBody: Data("test".utf8), statusCode: 302, reasonPhrase: "private-reason",
                     responseHeaders: [
                        .init(name: "Link", value: "</next?sig=private-link>; rel=next"),
                        .init(name: "Refresh", value: "0; url=/next?session=private-refresh"),
                        .init(name: "Content-Location", value: "/local?sessionid=private-local"),
                        .init(name: "LOCATION", value: "https://user:private-user@example.test/next?sig=private-signature&mode=fast#private-fragment"),
                        .init(name: "Content-Type", value: "text/plain; password=private-response")],
                     tlsState: tls, tags: ["private-tag"], note: "private-note")
        }
        let masked = try await HARCodec.exportHAR(flows: flows, securityPolicy: policy)
        let text = String(decoding: masked, as: UTF8.self)
        XCTAssertFalse(text.contains("private-"))
        XCTAssertTrue(text.contains("mode=fast"))
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        try masked.write(to: url)
        let imported = try await HARCodec.importHAR(from: url, securityPolicy: policy)
        XCTAssertEqual(imported.map(\.statusCode), [302, 302])
        XCTAssertEqual(imported.map(\.tlsState), [.failed(reason: SensitiveDataMasker.redactedPlaceholder),
                                                 .passthrough(reason: SensitiveDataMasker.redactedPlaceholder)])
        let raw = try await HARCodec.exportHAR(flows: flows, securityPolicy: policy, maskSensitive: false)
        try raw.write(to: url)
        let original = try await HARCodec.importHAR(from: url, securityPolicy: policy)
        XCTAssertEqual(original.map(\.tlsState), flows.map(\.tlsState))
        XCTAssertEqual(original.first?.reasonPhrase, "private-reason")
        XCTAssertEqual(original.first?.responseHeaders, flows.first?.responseHeaders)
    }

    func testHARExportRedactsQueryCredentialsAndOpaquePayloads() async throws {
        let binary = Data([0xff, 0x00, 0xfe, 0x01])
        let frame = WebSocketFrameRecord(
            flowID: "har", direction: .serverToClient, opcode: .continuation,
            payloadPreview: "opaque-websocket-secret", byteCount: 23
        )
        let flow = HTTPFlow(
            id: "har", method: "POST", scheme: "https", host: "url-user:url-secret@device.example.test",
            port: 443, path: "/ws?mode=fast&access%5Ftoken=query-secret&access_token=second-secret#fragment-secret",
            requestBody: binary, responseBody: binary, webSocketFrames: [frame]
        )
        let policy = try await policyAllowing(.exportTrafficData)
        let maskedData = try await HARCodec.exportHAR(flows: [flow], securityPolicy: policy)
        let masked = try XCTUnwrap(String(data: maskedData, encoding: .utf8))
        for secret in ["url-user", "url-secret", "query-secret", "second-secret", "fragment-secret",
                       frame.payloadPreview, binary.base64EncodedString()] {
            XCTAssertFalse(masked.contains(secret), secret)
        }
        XCTAssertTrue(masked.contains("mode=fast"))
        XCTAssertTrue(masked.contains("device.example.test"))
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        try maskedData.write(to: url)
        let imported = try await HARCodec.importHAR(from: url, securityPolicy: policy)
        let maskedFrame = try XCTUnwrap(imported.first?.webSocketFrames.first)
        XCTAssertEqual(maskedFrame.payloadPreview, SensitiveDataMasker.redactedPlaceholder)
        XCTAssertEqual(maskedFrame.id, frame.id)
        XCTAssertEqual(maskedFrame.byteCount, frame.byteCount)
        XCTAssertEqual(maskedFrame.opcode, frame.opcode)

        let rawData = try await HARCodec.exportHAR(flows: [flow], securityPolicy: policy, maskSensitive: false)
        let raw = try XCTUnwrap(String(data: rawData, encoding: .utf8))
        XCTAssertTrue(raw.contains("query-secret"))
        XCTAssertTrue(raw.contains(frame.payloadPreview))
        XCTAssertTrue(raw.contains(binary.base64EncodedString()))
    }

    func testHARExportRequiresPolicyApprovalBeforeProducingData() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        do {
            _ = try await HARCodec.exportHAR(flows: [], securityPolicy: policy)
            XCTFail("HAR export should require policy approval by default.")
        } catch SecurityPolicyError.approvalRequired(let operation, _) {
            XCTAssertEqual(operation, .exportTrafficData)
        }
        let audit = await policy.snapshot().auditEvents
        XCTAssertEqual(audit.last?.outcome, .approvalRequired)
    }

    func testUnmaskedHARExportRequiresItsOwnScopedApproval() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        let maskedApproval = try await policy.grantApproval(
            for: .exportTrafficData, scope: "HAR export",
            expiresAt: Date().addingTimeInterval(60), oneShot: true
        )
        do {
            _ = try await HARCodec.exportHAR(flows: [], securityPolicy: policy, maskSensitive: false)
            XCTFail("A masked export approval must not authorize unmasked export.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .exportTrafficData, scope: "unmasked HAR export"))
        }
        let afterRejection = await policy.snapshot()
        XCTAssertTrue(afterRejection.approvals.contains { $0.id == maskedApproval.id })
        XCTAssertEqual(afterRejection.auditEvents.last?.scope, "unmasked HAR export")

        let rawApproval = try await policy.grantApproval(
            for: .exportTrafficData, scope: "unmasked HAR export",
            expiresAt: Date().addingTimeInterval(60), oneShot: true
        )
        _ = try await HARCodec.exportHAR(flows: [], securityPolicy: policy, maskSensitive: false)
        let afterExport = await policy.snapshot()
        XCTAssertTrue(afterExport.approvals.contains { $0.id == maskedApproval.id })
        XCTAssertFalse(afterExport.approvals.contains { $0.id == rawApproval.id })
        XCTAssertEqual(afterExport.auditEvents.last?.approvalID, rawApproval.id)
        _ = try await HARCodec.exportHAR(flows: [], securityPolicy: policy)
        let afterMaskedExport = await policy.snapshot()
        XCTAssertFalse(afterMaskedExport.approvals.contains { $0.id == maskedApproval.id })
    }

    func testCurlExportChecksScopeAndMasksRequestSecrets() async throws {
        let flow = HTTPFlow(
            id: "private-flow-id", method: "POST", scheme: "https", host: "user:url-secret@device.example.test",
            port: 443, path: "/ingest?mode=fast&access%5Ftoken=query-secret#fragment-secret",
            requestHeaders: [HTTPHeader(name: "Authorization", value: "Bearer header-secret")],
            requestBody: Data(#"{"password":"body-secret","mode":"fast"}"#.utf8)
        )
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        let expiry = Date().addingTimeInterval(60)
        let approval = try await policy.grantApproval(
            for: .exportTrafficData, scope: "cURL export", expiresAt: expiry, oneShot: true
        )
        do {
            _ = try await flow.exportCurlCommand(securityPolicy: policy, maskSensitive: false)
            XCTFail("A masked approval must not authorize unmasked cURL export.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .exportTrafficData, scope: "unmasked cURL export"))
        }
        let afterAsk = await policy.snapshot()
        XCTAssertTrue(afterAsk.approvals.contains { $0.id == approval.id })
        XCTAssertEqual(afterAsk.auditEvents.last?.scope, "unmasked cURL export")

        let masked = try await flow.exportCurlCommand(securityPolicy: policy)
        for secret in ["user:", "url-secret", "query-secret", "fragment-secret", "header-secret", "body-secret"] {
            XCTAssertFalse(masked.contains(secret), secret)
        }
        XCTAssertTrue(masked.contains("device.example.test/ingest?mode=fast"))
        XCTAssertTrue(masked.contains("Authorization: [REDACTED]"))
        let afterExport = await policy.snapshot()
        XCTAssertFalse(afterExport.approvals.contains { $0.id == approval.id })
        XCTAssertEqual(afterExport.auditEvents.last?.scope, "cURL export")

        try await policy.grantApproval(for: .exportTrafficData, scope: "unmasked cURL export", expiresAt: expiry)
        let unmasked = try await flow.exportCurlCommand(securityPolicy: policy, maskSensitive: false)
        XCTAssertTrue(unmasked.contains("query-secret"))

        try await policy.setDisposition(.deny, for: .exportTrafficData, in: .secure)
        do {
            _ = try await flow.exportCurlCommand(securityPolicy: policy)
            XCTFail("Deny must prevent cURL export.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .operationDenied(operation: .exportTrafficData, scope: "cURL export"))
        }
    }

    func testProxyCAManagerInspectsAndExportsCertificate() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }

        let manager = ProxyCAManager(configDirectory: dir.appendingPathComponent("proxy"))
        XCTAssertEqual(manager.inspect().state, .notGenerated)
        XCTAssertNil(manager.inspect().sha256Fingerprint)

        try manager.ensureConfigDirectory()
        let privateKeyURL = dir.appendingPathComponent("fixture-key.pem")
        let openssl = Process()
        openssl.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        openssl.arguments = ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                             "-subj", "/CN=NetworkISPR test CA", "-keyout", privateKeyURL.path,
                             "-out", manager.certificatePEMURL.path]
        openssl.standardError = FileHandle.nullDevice
        try openssl.run()
        openssl.waitUntilExit()
        XCTAssertEqual(openssl.terminationStatus, 0)
        let original = try Data(contentsOf: manager.certificatePEMURL)

        let status = manager.inspect()
        XCTAssertEqual(status.state, .generated)
        XCTAssertNotNil(status.sha256Fingerprint)
        XCTAssertEqual(status.sha256Fingerprint?.split(separator: ":").count, 32)

        let policy = try await policyAllowing(.manageCertificates)
        let exportedURL = dir.appendingPathComponent("exported-ca.pem")
        try await manager.exportCertificate(to: exportedURL, securityPolicy: policy)
        XCTAssertEqual(try Data(contentsOf: exportedURL), original)

        let managedDestination = manager.caKeyAndCertificateURL
        let testKey = try Data(contentsOf: privateKeyURL)
        try testKey.write(to: managedDestination)
        do {
            try await manager.exportCertificate(to: managedDestination, securityPolicy: policy)
            XCTFail("A CA export must not replace managed proxy files.")
        } catch {
            XCTAssertEqual(try Data(contentsOf: managedDestination), testKey)
        }

        let pemLines = String(decoding: original, as: UTF8.self).split(whereSeparator: \.isNewline)
        let der = try XCTUnwrap(Data(base64Encoded: pemLines.dropFirst().dropLast().joined()))
        let trailingBytes = (der + Data("synthetic trailing bytes".utf8)).base64EncodedString()
        let oversizedPEMBlock = Data("-----BEGIN CERTIFICATE-----\n\(trailingBytes)\n-----END CERTIFICATE-----\n".utf8)
        for invalid in [Data("not a certificate".utf8), original + testKey, oversizedPEMBlock] {
            try invalid.write(to: manager.certificatePEMURL)
            XCTAssertEqual(manager.inspect().state, .invalid)
            do {
                try await manager.exportCertificate(to: exportedURL, securityPolicy: policy)
                XCTFail("Invalid or mixed certificate files must not be exported.")
            } catch {
                XCTAssertEqual(try Data(contentsOf: exportedURL), original)
            }
        }
        try FileManager.default.removeItem(at: manager.certificatePEMURL)
        try FileManager.default.createSymbolicLink(at: manager.certificatePEMURL, withDestinationURL: exportedURL)
        XCTAssertEqual(manager.inspect().state, .invalid)
    }

    func testProxyCAManagerDoesNotExportCertificateWhenPolicyRequiresApproval() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let manager = ProxyCAManager(configDirectory: dir)
        try manager.ensureConfigDirectory()
        try Data("certificate".utf8).write(to: manager.certificatePEMURL)
        let exportedURL = dir.appendingPathComponent("exported-ca.pem")
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())

        do {
            try await manager.exportCertificate(to: exportedURL, securityPolicy: policy)
            XCTFail("Certificate export should require policy approval by default.")
        } catch SecurityPolicyError.approvalRequired(let operation, _) {
            XCTAssertEqual(operation, .manageCertificates)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: exportedURL.path))
    }

    func testFlowDeletionIsControlledByPolicy() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        let db = try FlowDatabase(fileURL: nil, securityPolicy: policy)
        let flow = HTTPFlow(
            id: "delete-policy-flow",
            startedAt: Date(),
            method: "GET",
            scheme: "https",
            host: "device.example.test",
            port: 443,
            path: "/"
        )
        try await db.upsert(flow)

        do {
            try await db.deleteAllFlows()
            XCTFail("Flow deletion should require policy approval by default.")
        } catch SecurityPolicyError.approvalRequired(let operation, _) {
            XCTAssertEqual(operation, .deleteTrafficData)
        }
        let afterApprovalRequired = try await db.statistics()
        XCTAssertEqual(afterApprovalRequired.flowCount, 1)

        try await policy.setDisposition(.deny, for: .deleteTrafficData, in: .secure)
        do {
            try await db.deleteFlow(id: flow.id)
            XCTFail("A denied deletion must not modify flow data.")
        } catch SecurityPolicyError.operationDenied(let operation, _) {
            XCTAssertEqual(operation, .deleteTrafficData)
        }
        let afterDenied = try await db.statistics()
        XCTAssertEqual(afterDenied.flowCount, 1)
        let outcomes = await policy.snapshot().auditEvents.compactMap { event in
            event.operation == .deleteTrafficData ? event.outcome : nil
        }
        XCTAssertEqual(outcomes, [.approvalRequired, .denied])
    }

    func testMitmproxyServiceIngestsFlowWebSocketAndTLSFailureEvents() async throws {
        let db = try FlowDatabase(fileURL: nil)
        let service = MitmproxyService(database: db)

        let flowJSON = #"{"type":"http_flow","flow_id":"f-1","started_at":1700001000,"duration_ms":15.2,"method":"GET","scheme":"wss","host":"iot.example.test","port":443,"path":"/ws","http_version":"HTTP/1.1","status_code":101,"reason_phrase":"Switching Protocols","tls_state":"decrypted","tls_alpn":"http/1.1","tls_version":"TLSv1.3"}"#
        let wsJSON = #"{"type":"ws_frame","flow_id":"f-1","ws_direction":"server_to_client","ws_opcode":"text","ws_preview":"hello-iot","ws_bytes":9,"timestamp":1700001001}"#
        let tlsFailJSON = #"{"type":"tls_failed","flow_id":"tls-fail-1","host":"pinned.example.test","tls_reason":"certificate unknown (pinning)","timestamp":1700001002}"#

        await service.ingestLine(flowJSON)
        await service.ingestLine(wsJSON)
        await service.ingestLine(tlsFailJSON)

        let status = await service.status()
        XCTAssertEqual(status.capturedFlowCount, 2)

        let wsFlow = try await db.fetchFlow(id: "f-1")
        XCTAssertEqual(wsFlow?.webSocketFrames.count, 1)
        XCTAssertEqual(wsFlow?.webSocketFrames.first?.payloadPreview, "hello-iot")

        let failedFlow = try await db.fetchFlow(id: "tls-fail-1")
        XCTAssertEqual(failedFlow?.tlsState, .failed(reason: "certificate unknown (pinning)"))
    }

    func testMitmproxyServiceReportsMissingBinaryHonestly() async throws {
        let db = try FlowDatabase(fileURL: nil)
        let securityPolicy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        try await securityPolicy.setDisposition(.allow, for: .tlsDecryption, in: .secure)
        let service = MitmproxyService(database: db, securityPolicy: securityPolicy)
        let config = MitmproxyConfig(binaryPathOverride: "/nonexistent/path/to/mitmdump")
        do {
            try await service.start(config: config)
            XCTFail("Expected binaryNotFound error")
        } catch MitmproxyError.binaryNotFound {
            // Expected
        }
    }

    func testStoppingPendingProxyStartPreventsLaunchAfterPolicyEvaluation() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        try await policy.setActiveProfile(.testing)
        try await policy.setDisposition(.allow, for: .manageCertificates, in: .testing)
        try await policy.setDisposition(.allow, for: .networkConfiguration, in: .testing)
        let service = MitmproxyService(database: try FlowDatabase(fileURL: nil), securityPolicy: policy)
        let config = MitmproxyConfig(configDirectory: directory, binaryPathOverride: "/usr/bin/true")

        let blocked = expectation(description: "Policy actor is occupied")
        let release = DispatchSemaphore(value: 0)
        defer { release.signal() }
        let policyWork = Task.detached {
            _ = try await policy.recordSupplementalAudit(now: Date(), pruneBefore: nil) {
                blocked.fulfill()
                _ = release.wait(timeout: .now() + 5)
            }
        }
        await fulfillment(of: [blocked], timeout: 2)
        let start = Task { try await service.start(config: config) }
        for _ in 0..<100 {
            if await service.status().isStarting { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        let pending = await service.status()
        XCTAssertTrue(pending.isStarting)

        do {
            try await service.start(config: config)
            XCTFail("A second start must not enter policy evaluation.")
        } catch MitmproxyError.alreadyRunning {}

        await service.stop()
        release.signal()
        try await policyWork.value
        do {
            try await start.value
            XCTFail("A stopped start must not launch a process.")
        } catch is CancellationError {}

        let stopped = await service.status()
        XCTAssertFalse(stopped.isStarting)
        XCTAssertFalse(stopped.isRunning)
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.path))
    }

    func testMitmproxyStartsAndStopsOnlyItsOwnedProcess() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let executable = directory.appendingPathComponent("proxy-test")
        try Data("#!/bin/sh\nexec /bin/sleep 30\n".utf8).write(to: executable)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: executable.path)
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        try await policy.setActiveProfile(.testing)
        try await policy.setDisposition(.allow, for: .manageCertificates, in: .testing)
        try await policy.setDisposition(.allow, for: .networkConfiguration, in: .testing)
        let service = MitmproxyService(database: try FlowDatabase(fileURL: nil), securityPolicy: policy)
        try await service.start(config: MitmproxyConfig(configDirectory: directory, binaryPathOverride: executable.path))
        let running = await service.status()
        XCTAssertTrue(running.isRunning)
        XCTAssertEqual(running.listenAddress, "127.0.0.1:8080")

        await service.stop()
        let stopped = await service.status()
        XCTAssertFalse(stopped.isRunning)
    }

    func testMitmproxyReportsUnexpectedChildExit() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        try await policy.setActiveProfile(.testing)
        try await policy.setDisposition(.allow, for: .manageCertificates, in: .testing)
        try await policy.setDisposition(.allow, for: .networkConfiguration, in: .testing)
        let service = MitmproxyService(database: try FlowDatabase(fileURL: nil), securityPolicy: policy)
        try await service.start(config: MitmproxyConfig(configDirectory: directory, binaryPathOverride: "/usr/bin/false"))

        for _ in 0..<100 {
            if await service.status().lastError != nil { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        let status = await service.status()
        XCTAssertFalse(status.isRunning)
        XCTAssertEqual(status.lastError, Localization.current.format("mitmdumpが終了しました（終了コード %@）。", "1"))
    }

    func testTransparentProxyRequiresTLSDecryptionPolicyBeforeCreatingConfig() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        try await policy.setDisposition(.allow, for: .networkSharing, in: .secure)
        let service = MitmproxyService(database: try FlowDatabase(fileURL: nil), securityPolicy: policy)
        let config = MitmproxyConfig(
            mode: .transparent,
            configDirectory: dir,
            binaryPathOverride: "/usr/bin/true"
        )

        do {
            try await service.start(config: config)
            await service.stop()
            XCTFail("Transparent mode can decrypt TLS and must enforce that policy.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .tlsDecryption, scope: "127.0.0.1:8080"))
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.path))
    }

    func testMitmproxyNetworkConfigurationScopeAndDenial() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let policy = try await policyAllowing(.manageCertificates)
        try await policy.setDisposition(.allow, for: .tlsDecryption, in: .secure)
        let service = MitmproxyService(database: try FlowDatabase(fileURL: nil), securityPolicy: policy)
        let scope = "proxy regular 127.0.0.1:8080"
        let grant = try await policy.grantApproval(
            for: .networkConfiguration, scope: scope, expiresAt: Date().addingTimeInterval(60), oneShot: false
        )
        var config = MitmproxyConfig(listenPort: 8081, configDirectory: directory, binaryPathOverride: "/usr/bin/true")
        do {
            try await service.start(config: config)
            XCTFail("A different port needs its own grant")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .networkConfiguration, scope: "proxy regular 127.0.0.1:8081"))
        }
        config.listenPort = 8080
        try await policy.setDisposition(.deny, for: .networkConfiguration, in: .secure)
        do {
            try await service.start(config: config)
            XCTFail("Deny overrides preapproval")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .operationDenied(operation: .networkConfiguration, scope: scope))
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.path))
        try await policy.setDisposition(.ask, for: .networkConfiguration, in: .secure)
        try await service.start(config: config)
        await service.stop()
        let state = await policy.snapshot()
        XCTAssertTrue(state.approvals.contains { $0.id == grant.id })
    }

    func testMitmproxyChecksNetworkIsolationBeforeNonLoopbackStartup() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let policy = try await policyAllowing(.manageCertificates)
        let service = MitmproxyService(database: try FlowDatabase(fileURL: nil), securityPolicy: policy)
        let config = MitmproxyConfig(listenHost: "192.0.2.5", configDirectory: directory, binaryPathOverride: "/usr/bin/true")
        let scope = "proxy listener 192.0.2.5:8080"
        let expiry = Date().addingTimeInterval(60)
        let tlsApproval = try await policy.grantApproval(
            for: .tlsDecryption, scope: "192.0.2.5:8080", expiresAt: expiry, oneShot: true
        )

        do {
            try await service.start(config: config)
            XCTFail("Ask must prevent a listener outside loopback from starting.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .networkIsolation, scope: scope))
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.path))
        let beforeApproval = await policy.snapshot()
        XCTAssertTrue(beforeApproval.approvals.contains { $0.id == tlsApproval.id })

        let isolationApproval = try await policy.grantApproval(
            for: .networkIsolation, scope: scope, expiresAt: expiry, oneShot: true
        )
        try await policy.setDisposition(.deny, for: .networkIsolation, in: .secure)
        do {
            try await service.start(config: config)
            XCTFail("Deny must override an existing isolation approval.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .operationDenied(operation: .networkIsolation, scope: scope))
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.path))
        let afterDeny = await policy.snapshot()
        XCTAssertEqual(Set(afterDeny.approvals.map(\.id)), Set([tlsApproval.id, isolationApproval.id]))

        try await policy.setDisposition(.ask, for: .networkIsolation, in: .secure)
        try await policy.setDisposition(.allow, for: .networkConfiguration, in: .secure)
        try await service.start(config: config)
        await service.stop()
        let afterStart = await policy.snapshot()
        XCTAssertTrue(afterStart.approvals.isEmpty)
        XCTAssertTrue(FileManager.default.fileExists(atPath: directory.appendingPathComponent("networkispr_bridge.py").path))
    }

    func testMitmproxyStopsRunningListenerWhenIsolationChangesToDeny() async throws {
        try await checkListenerStopsOnDeny(.networkIsolation)
    }

    func testMitmproxyStopsRunningListenerWhenConfigurationChangesToDeny() async throws {
        try await checkListenerStopsOnDeny(.networkConfiguration)
    }

    private func checkListenerStopsOnDeny(_ operation: SecurityOperation) async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let executable = directory.appendingPathComponent("proxy-test")
        try Data("#!/bin/sh\nexec /bin/sleep 30\n".utf8).write(to: executable)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: executable.path)
        let policyURL = directory.appendingPathComponent("policy.json")
        let administrator = SecurityPolicyEngine(fileURL: policyURL, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        let servicePolicy = SecurityPolicyEngine(fileURL: policyURL)
        try await administrator.setDisposition(.allow, for: .tlsDecryption, in: .secure)
        try await administrator.setDisposition(.allow, for: .manageCertificates, in: .secure)
        try await administrator.setDisposition(.allow, for: .networkConfiguration, in: .secure)
        try await administrator.grantApproval(for: .networkIsolation, scope: "proxy listener 192.0.2.5:8080",
                                              expiresAt: Date().addingTimeInterval(60), oneShot: true)
        let service = MitmproxyService(database: try FlowDatabase(fileURL: nil), securityPolicy: servicePolicy)
        let config = MitmproxyConfig(listenHost: "192.0.2.5", configDirectory: directory, binaryPathOverride: executable.path)
        try await service.start(config: config)
        // Allow the monitor to observe Ask after the one-shot approval has been used.
        try await Task.sleep(for: .milliseconds(1200))
        let running = await service.status()
        XCTAssertTrue(running.isRunning)
        XCTAssertNil(running.lastError)

        try await administrator.setDisposition(.deny, for: operation, in: .secure)
        for _ in 0..<60 {
            if await service.status().isRunning == false { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        let stopped = await service.status()
        await service.stop()
        XCTAssertFalse(stopped.isRunning)
        XCTAssertEqual(stopped.lastError, Localization.current.text(
            "The proxy stopped because the security policy denied an active operation."))
        XCTAssertTrue(FileManager.default.fileExists(atPath: directory.appendingPathComponent("networkispr_bridge.py").path))
    }

    func testMitmproxyTimeoutAndDuplicateStop() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let executable = directory.appendingPathComponent("proxy-test")
        let ready = executable.appendingPathExtension("ready")
        try Data("""
        #!/bin/sh
        trap '' TERM
        touch "$0.ready"
        for n in 1 2 3 4 5 6 7 8; do /bin/sleep 1; done
        """.utf8).write(to: executable)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: executable.path)
        let policyURL = directory.appendingPathComponent("policy.json")
        let administrator = SecurityPolicyEngine(fileURL: policyURL, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        try await administrator.setDisposition(.allow, for: .tlsDecryption, in: .secure)
        try await administrator.setDisposition(.allow, for: .manageCertificates, in: .secure)
        try await administrator.setDisposition(.allow, for: .networkConfiguration, in: .secure)
        let service = MitmproxyService(database: try FlowDatabase(fileURL: nil),
                                      securityPolicy: SecurityPolicyEngine(fileURL: policyURL))
        try await service.start(config: MitmproxyConfig(configDirectory: directory, binaryPathOverride: executable.path))
        for _ in 0..<100 {
            if FileManager.default.fileExists(atPath: ready.path) { break }
            try await Task.sleep(for: .milliseconds(30))
        }
        guard FileManager.default.fileExists(atPath: ready.path) else {
            await service.stop()
            return XCTFail("Fixture did not install its signal handler")
        }
        async let first = service.stopAndConfirm()
        try await Task.sleep(for: .milliseconds(150))
        let second = await service.stopAndConfirm()
        let result = await first
        let running = await service.status().isRunning
        print("A04-10 simulated", result, second, "running", running)
        XCTAssertEqual(result, .timeout)
        XCTAssertEqual(second, .unconfirmed)
        XCTAssertFalse(running)
    }

    func testMitmproxyStopsRunningProxyWhenPolicyBecomesUnreadable() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let executable = directory.appendingPathComponent("proxy-test")
        try Data("#!/bin/sh\nexec /bin/sleep 30\n".utf8).write(to: executable)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: executable.path)
        let policyURL = directory.appendingPathComponent("policy.json")
        let administrator = SecurityPolicyEngine(fileURL: policyURL, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        try await administrator.setDisposition(.allow, for: .tlsDecryption, in: .secure)
        try await administrator.setDisposition(.allow, for: .manageCertificates, in: .secure)
        try await administrator.setDisposition(.allow, for: .networkConfiguration, in: .secure)
        let service = MitmproxyService(database: try FlowDatabase(fileURL: nil),
                                      securityPolicy: SecurityPolicyEngine(fileURL: policyURL))
        try await service.start(config: MitmproxyConfig(configDirectory: directory, binaryPathOverride: executable.path))
        let invalidPolicy = Data("invalid policy fixture".utf8)
        try invalidPolicy.write(to: policyURL)
        for _ in 0..<60 {
            if await service.status().isRunning == false { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        let stopped = await service.status()
        await service.stop()
        XCTAssertFalse(stopped.isRunning)
        XCTAssertEqual(stopped.lastError, Localization.current.text(
            "The proxy stopped because the security policy could not be read."))
        XCTAssertEqual(try Data(contentsOf: policyURL), invalidPolicy)
    }

    func testMitmproxyListenerClassificationRequiresApprovalForHostnamesAndWildcardAddresses() {
        for address in ["127.0.0.1", "127.0.0.2", "::1", "0:0:0:0:0:0:0:1"] {
            XCTAssertNil(MitmproxyConfig(listenHost: address).listenerIsolationScope, address)
        }
        for address in ["", "0.0.0.0", "::", "localhost", "127.example.test", "::ffff:127.0.0.1"] {
            XCTAssertNotNil(MitmproxyConfig(listenHost: address).listenerIsolationScope, address)
        }
    }

    func testMitmproxyTrafficAnalysisDenyKeepsTLSApprovalAndPreventsStartup() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        let scope = "127.0.0.1:8080"
        let approval = try await policy.grantApproval(
            for: .tlsDecryption, scope: scope, expiresAt: Date().addingTimeInterval(60), oneShot: true
        )
        try await policy.setDisposition(.deny, for: .trafficAnalysis, in: .secure)
        let service = MitmproxyService(database: try FlowDatabase(fileURL: nil), securityPolicy: policy)
        do {
            try await service.start(config: MitmproxyConfig(configDirectory: dir, binaryPathOverride: "/usr/bin/true"))
            await service.stop()
            XCTFail("Analysis Deny must prevent proxy startup.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .operationDenied(operation: .trafficAnalysis, scope: scope))
        }
        let snapshot = await policy.snapshot()
        XCTAssertTrue(snapshot.approvals.contains { $0.id == approval.id })
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.path))
    }

    func testMitmproxyRejectsLinkedCAKeyWithoutLaunchingOrChangingLinkTarget() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let manager = ProxyCAManager(configDirectory: dir.appendingPathComponent("proxy"))
        try manager.ensureConfigDirectory()
        let other = dir.appendingPathComponent("fixture")
        let marker = Data("unrelated fixture".utf8)
        try marker.write(to: other)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: other.path)
        let policy = try await policyAllowing(.manageCertificates)
        try await policy.setDisposition(.allow, for: .tlsDecryption, in: .secure)
        let service = MitmproxyService(database: try FlowDatabase(fileURL: nil), securityPolicy: policy)
        let config = MitmproxyConfig(configDirectory: manager.configDirectory, binaryPathOverride: "/usr/bin/true")

        for symbolic in [true, false] {
            if symbolic {
                try FileManager.default.createSymbolicLink(at: manager.caKeyAndCertificateURL, withDestinationURL: other)
            } else {
                try FileManager.default.linkItem(at: other, to: manager.caKeyAndCertificateURL)
            }
            do {
                try await service.start(config: config)
                await service.stop()
                XCTFail("A linked CA key must prevent proxy startup.")
            } catch {
                XCTAssertEqual(error.localizedDescription, Localization.current.text(
                    "The proxy CA storage is unsafe or inaccessible. Check the file ownership, links, and permissions."))
            }
            XCTAssertFalse(FileManager.default.fileExists(atPath: manager.configDirectory.appendingPathComponent("networkispr_bridge.py").path))
            XCTAssertEqual(try Data(contentsOf: other), marker)
            XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: other.path)[.posixPermissions] as? Int, 0o644)
            try FileManager.default.removeItem(at: manager.caKeyAndCertificateURL)
        }
    }

    func testCAStorageRestrictsExistingKeysAndRejectsChangedGenerationState() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let manager = ProxyCAManager(configDirectory: directory)
        XCTAssertTrue(try manager.needsGeneration())
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o755])
        let marker = Data("key fixture".utf8)
        let keys = [manager.caKeyAndCertificateURL, directory.appendingPathComponent("mitmproxy-ca.p12")]
        for key in keys {
            try marker.write(to: key)
            try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: key.path)
        }
        XCTAssertFalse(try manager.needsGeneration())
        try manager.prepareForStartup(authorizedGeneration: false)
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: directory.path)[.posixPermissions] as? Int, 0o700)
        for key in keys {
            XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: key.path)[.posixPermissions] as? Int, 0o600)
            XCTAssertEqual(try Data(contentsOf: key), marker)
        }
        try FileManager.default.removeItem(at: manager.caKeyAndCertificateURL)
        XCTAssertThrowsError(try manager.prepareForStartup(authorizedGeneration: false)) { error in
            XCTAssertEqual(error.localizedDescription, Localization.current.text(
                "The proxy CA storage changed during approval. Start the proxy again to reevaluate the policy."))
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: manager.caKeyAndCertificateURL.path))
    }

    func testMitmproxyArchivesLocalCAOnlyAfterStopAndScopedPermission() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let executable = directory.appendingPathComponent("proxy-test")
        try Data("#!/bin/sh\nexec /bin/sleep 30\n".utf8).write(to: executable)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: executable.path)
        let manager = ProxyCAManager(configDirectory: directory)
        let marker = Data("synthetic key and certificate".utf8)
        let files = [manager.caKeyAndCertificateURL, manager.certificatePEMURL]
        for file in files { try marker.write(to: file) }
        let policy = try await policyAllowing(.tlsDecryption)
        try await policy.setDisposition(.allow, for: .networkConfiguration, in: .secure)
        let service = MitmproxyService(database: try FlowDatabase(fileURL: nil), securityPolicy: policy)
        let config = MitmproxyConfig(configDirectory: directory, binaryPathOverride: executable.path)
        try await service.start(config: config)
        do {
            _ = try await service.archiveLocalCA()
            XCTFail("An active proxy must prevent CA retirement.")
        } catch MitmproxyError.alreadyRunning {}
        await service.stop()

        do {
            _ = try await service.archiveLocalCA()
            XCTFail("CA archive must require its own approval.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .manageCertificates, scope: "CA certificate archive"))
        }
        for file in files { XCTAssertEqual(try Data(contentsOf: file), marker) }
        try await policy.grantApproval(for: .manageCertificates, scope: "CA certificate archive",
                                       expiresAt: Date().addingTimeInterval(60), oneShot: true)
        let archive = try await service.archiveLocalCA()
        for file in files {
            XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
            XCTAssertEqual(try Data(contentsOf: archive.appendingPathComponent(file.lastPathComponent)), marker)
        }
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: archive.path)[.posixPermissions] as? Int, 0o700)
        XCTAssertTrue(FileManager.default.fileExists(atPath: executable.path))
        do {
            try await service.start(config: config)
            await service.stop()
            XCTFail("Archiving a CA must not authorize the creation of a new one.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .manageCertificates, scope: "CA certificate generation"))
        }
    }

    func testCAStorageStopsStartupWhileArchiveRecoveryIsPending() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let manager = ProxyCAManager(configDirectory: directory)
        try manager.ensureConfigDirectory()
        let marker = directory.appendingPathComponent(".ca-archive-in-progress")
        let recovery = Data("ca-archive-test".utf8)
        try recovery.write(to: marker)
        XCTAssertThrowsError(try manager.prepareForStartup(authorizedGeneration: true))
        XCTAssertEqual(try Data(contentsOf: marker), recovery)
        XCTAssertFalse(FileManager.default.fileExists(atPath: manager.caKeyAndCertificateURL.path))
    }

    func testMitmproxyRequiresCertificateManagementBeforeFirstCAGeneration() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        try await policy.setDisposition(.allow, for: .tlsDecryption, in: .secure)
        let service = MitmproxyService(database: try FlowDatabase(fileURL: nil), securityPolicy: policy)
        let config = MitmproxyConfig(configDirectory: dir, binaryPathOverride: "/usr/bin/true")

        do {
            try await service.start(config: config)
            await service.stop()
            XCTFail("The first mitmproxy CA generation must require certificate policy approval.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .manageCertificates, scope: "CA certificate generation"))
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.path))
    }

    func testMitmproxyRequiresCertificateManagementWhenOnlyPublicCertificateExists() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let manager = ProxyCAManager(configDirectory: dir)
        try Data("public certificate only".utf8).write(to: manager.certificatePEMURL)
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        try await policy.setDisposition(.allow, for: .tlsDecryption, in: .secure)
        let service = MitmproxyService(database: try FlowDatabase(fileURL: nil), securityPolicy: policy)
        let config = MitmproxyConfig(configDirectory: dir, binaryPathOverride: "/usr/bin/true")

        do {
            try await service.start(config: config)
            await service.stop()
            XCTFail("A public CA certificate without mitmproxy's private CA bundle must not bypass generation policy.")
        } catch let error as SecurityPolicyError {
            XCTAssertEqual(error, .approvalRequired(operation: .manageCertificates, scope: "CA certificate generation"))
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: manager.caKeyAndCertificateURL.path))
    }

    private func policyAllowing(_ operation: SecurityOperation) async throws -> SecurityPolicyEngine {
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: ProxyPolicyTestAuthorizer())
        try await policy.setDisposition(.allow, for: operation, in: .secure)
        return policy
    }
}

extension Phase2FlowAndProxyTests {
    func testG14ToolHistorySurvivesEncryptedCopyAndScopedDeletion() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let policy = try await policyAllowing(.exportTrafficData)
        for op in [SecurityOperation.configureFlowStorage, .deleteTrafficData] {
            try await policy.setDisposition(.allow, for: op, in: .secure)
        }
        let keys = TestFlowPayloadKeyStore()
        let source = try FlowDatabase(fileURL: root.appendingPathComponent("source.sqlite"), securityPolicy: policy)
        let flow = HTTPFlow(method: "GET", scheme: "http", host: "localhost", port: 8080, path: "/demo",
                            requestHeaders: [.init(name: "Cookie", value: "synthetic-G14-secret")])
        try await source.upsert(flow)
        let facts = try await source.analyzeStoredFlows(ids: [flow.id], restore: false)
        XCTAssertFalse(facts.isEmpty)
        try await source.recordReplay(.init(id: "receipt", request: .from(flow: flow), response: nil, errorMessage: nil))
        let target = root.appendingPathComponent("protected.sqlite")
        _ = try await source.copyToProtectedDatabase(at: target, keyStore: keys)
        let copy = try FlowDatabase(fileURL: target, keyStore: keys, securityPolicy: policy)
        let restored = try await copy.analyzeStoredFlows(ids: [flow.id], restore: true)
        XCTAssertEqual(Set(restored.map(\.id)), Set(facts.map(\.id)))
        XCTAssertNil(try Data(contentsOf: target).range(of: Data("synthetic-G14-secret".utf8)))
        try await copy.deleteFlow(id: flow.id)
        let removed = try await copy.analyzeStoredFlows(ids: [flow.id], restore: true)
        XCTAssertTrue(removed.isEmpty)
        let retained = try await copy.replayReceipts()
        XCTAssertEqual(retained.map(\.id), ["receipt"])
        let original = try await source.fetchFlow(id: flow.id)
        XCTAssertEqual(original?.requestHeaders, flow.requestHeaders)
    }
}

extension Phase2FlowAndProxyTests {
    func testG14MaskedExportsHideSessionAndQuotedCredentials() async throws {
        let body = #"{"password":"alpha beta\"tail","session_id":"secret-session","apiKey":"secret-key","ok":"public"}"#
        let flow = HTTPFlow(method: "POST", scheme: "https", host: "example.test", port: 443, path: "/",
            requestHeaders: [.init(name: "X-Session-Token", value: "secret-header")], requestBody: Data(body.utf8))
        let policy = try await policyAllowing(.exportTrafficData)
        let data = try await HARCodec.exportHAR(flows: [flow], securityPolicy: policy, maskSensitive: true)
        for output in [String(decoding: data, as: UTF8.self), flow.curlCommand(maskSensitive: true)] {
            XCTAssertTrue(output.contains("public"))
            for value in ["alpha", "beta", "tail", "secret-session", "secret-key", "secret-header"] {
                XCTAssertFalse(output.contains(value), value)
            }
        }
        XCTAssertTrue(flow.curlCommand(maskSensitive: false).contains("secret-session"))
    }
}

extension Phase2FlowAndProxyTests {
    func testG14DedicatedKeychainRecopyAndRecovery() async throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["NETWORKISPR_TEST_PERSONAL_KEYCHAIN"] == "1")
        guard RuntimeStorage.isTestRunner, RuntimeStorage.root != RuntimeStorage.normalRoot else {
            return XCTFail("Requires isolated test storage")
        }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let first = StagedFlowPayloadKeyStore(backingStore: KeychainFlowPayloadKeyStore.personal)
        let second = StagedFlowPayloadKeyStore(backingStore: KeychainFlowPayloadKeyStore.personal)
        defer {
            XCTAssertNoThrow(try first.rollback())
            XCTAssertNoThrow(try second.rollback())
            try? FileManager.default.removeItem(at: root)
        }
        let policy = try await policyAllowing(.configureFlowStorage)
        try await policy.setDisposition(.allow, for: .exportTrafficData, in: .secure)
        let db = try FlowDatabase(fileURL: root.appendingPathComponent("source.sqlite"), securityPolicy: policy)
        let flow = HTTPFlow(method: "GET", scheme: "https", host: "example.test", port: 443, path: "/",
                            requestHeaders: [.init(name: "Authorization", value: "Bearer test-only")])
        try await db.upsert(flow)
        try await db.recordReplay(.init(id: "receipt", request: .from(flow: flow), response: nil, errorMessage: nil))
        let a = root.appendingPathComponent("a.sqlite"), b = root.appendingPathComponent("b.sqlite")
        _ = try await db.copyToProtectedDatabase(at: a, keyStore: first)
        let active = try FlowStorageConfiguration(environment: [:], selectedEncryptedPath: a.path, personalStore: second)
        try await active.saveEncryptedDatabaseSelection(at: a, securityPolicy: policy)
        _ = try await active.copyToEncrypted(at: b, securityPolicy: policy)
        try first.rollback()
        XCTAssertThrowsError(try active.open(securityPolicy: policy))
        try await active.saveEncryptedDatabaseSelection(at: b, securityPolicy: policy)
        let selected = await policy.snapshot().encryptedFlowDatabasePath
        XCTAssertEqual(selected, b.path)
        let restored = try FlowStorageConfiguration(environment: [:], selectedEncryptedPath: selected,
                                                     personalStore: KeychainFlowPayloadKeyStore.personal)
        let reopened = try restored.open(securityPolicy: policy)
        let row = try await reopened.fetchFlow(id: flow.id)
        let receipts = try await reopened.replayReceipts()
        XCTAssertEqual(row?.requestHeaders, flow.requestHeaders)
        XCTAssertEqual(receipts.map(\.id), ["receipt"])
        try await restored.saveEncryptedDatabaseSelection(at: nil, securityPolicy: policy)
        let cleared = await policy.snapshot().encryptedFlowDatabasePath
        XCTAssertNil(cleared)
    }
}

extension Phase2FlowAndProxyTests {
    func testHTTPPreviewKeepsRawEvidenceAndBoundsBinary() throws {
        let raw = Data(#"{"ok":true,"ids":[1,2]}"#.utf8)
        let bytes = Data(repeating: 0, count: 5000)
        let flow = HTTPFlow(id: "preview", startedAt: Date(), method: "POST", scheme: "http",
            host: "preview.test", port: 80, path: "/", requestBody: raw, responseBody: bytes)
        let formatted = try XCTUnwrap(HTTPFlow.formattedJSONPreview(raw))
        XCTAssertTrue(formatted.contains("\n"))
        XCTAssertEqual(flow.requestBodyPreview, String(decoding: raw, as: UTF8.self))
        XCTAssertNil(HTTPFlow.formattedJSONPreview(Data("{bad}".utf8)))
        XCTAssertTrue(flow.responseBodyPreview.contains("0ff0  00 00"))
        XCTAssertFalse(flow.responseBodyPreview.contains("1000  00"))
        XCTAssertEqual(flow.responseBody, bytes)
        let old = Data(#"{"decrypted":{"alpn":"h2","tlsVersion":"TLSv1.3"}}"#.utf8)
        XCTAssertEqual(try JSONDecoder().decode(TLSInspectionState.self, from: old),
                       .decrypted(alpn: "h2", tlsVersion: "TLSv1.3"))
    }
}

extension Phase2FlowAndProxyTests {
    @MainActor
    func testIsolatedLoopbackStopWithLocalGeneration() async throws {
        let env = ProcessInfo.processInfo.environment
        guard env["NETWORKISPR_A2_LOCAL"] == "1", let binary = env["NETWORKISPR_A2_MITM"] else {
            throw XCTSkip("Requires dedicated loopback Ollama with preinstalled qwen3:4b and mitmdump")
        }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let policy = SecurityPolicyEngine(fileURL: dir.appendingPathComponent("policy.json"),
                                          administratorAuthorizer: ProxyPolicyTestAuthorizer())
        for op: SecurityOperation in [.localLLMUse, .tlsDecryption, .manageCertificates, .networkConfiguration] {
            try await policy.setDisposition(.allow, for: op, in: .secure)
        }
        let db = try FlowDatabase(fileURL: dir.appendingPathComponent("flows.sqlite"), securityPolicy: policy)
        let proxy = MitmproxyService(database: db, securityPolicy: policy)
        let config = MitmproxyConfig(listenHost: "127.0.0.1", listenPort: 18482, configDirectory: dir,
                                     binaryPathOverride: binary, forcePortPrecheck: true)
        let ai = AIClient(securityPolicy: policy)
        let model = AIProviderConfig(kind: .ollama, baseURL: "http://127.0.0.1:11498", model: "qwen3:4b", maxRetries: 0)
        for cycle in 1...2 {
            try await proxy.start(config: config)
            var received = false
            let generation = Task {
                try await ai.complete(systemPrompt: "Use plain text.", userPrompt: "Count from 1 to 5000 in words. /no_think",
                                      config: model, onTextChunk: { if !$0.isEmpty { received = true } })
            }
            for _ in 0..<450 {
                if received && !MitmproxyPortProbe.isPortAvailable(host: config.listenHost, port: config.listenPort) { break }
                try? await Task.sleep(for: .milliseconds(100))
            }
            let pid = await proxy.runningPID
            let listening = !MitmproxyPortProbe.isPortAvailable(host: config.listenHost, port: config.listenPort)
            print("A2 live cycle",cycle,"pid",pid ?? -1,"listener",listening,"stream",received)
            generation.cancel()
            let result = await proxy.stopAndConfirm()
            var cancelled = false
            do { _ = try await generation.value }
            catch { cancelled = error is CancellationError || (error as? URLError)?.code == .cancelled }
            let released = MitmproxyPortProbe.isPortAvailable(host: config.listenHost, port: config.listenPort)
            let exited = pid.map { kill($0, 0) == -1 && errno == ESRCH } ?? false
            print("A2 end", result.rawValue, "exited",exited,"released",released,"cancelled",cancelled)
            XCTAssertTrue(received && listening && exited && released && cancelled)
            XCTAssertEqual(result, .succeeded)
        }
    }
}

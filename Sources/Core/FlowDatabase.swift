import Foundation
import CryptoKit
import Darwin
import SQLite3

public enum FlowDatabaseError: Error, LocalizedError, Sendable {
    case openFailed(String)
    case executeFailed(String)
    case prepareFailed(String)
    case stepFailed(String)
    case corruptRecord(String)
    case payloadProtection(String)
    case storageFull
    case retentionPreviewChanged

    public var errorDescription: String? { localizedErrorDescription(using: .current) }

    func localizedErrorDescription(using localization: Localization) -> String? {
        switch self {
        case .openFailed(let message): return localization.format("SQLite open failed: %@", message)
        case .executeFailed(let message): return localization.format("SQLite execute failed: %@", message)
        case .prepareFailed(let message): return localization.format("SQLite prepare failed: %@", message)
        case .stepFailed(let message): return localization.format("SQLite step failed: %@", message)
        case .corruptRecord(let message): return localization.format("Corrupt flow record: %@", message)
        case .payloadProtection(let message): return localization.format("Flow payload protection: %@", message)
        case .storageFull: return localization.text("Flow storage has reached its limit or the disk is full.")
        case .retentionPreviewChanged: return localization.text("削除対象のフローが変わりました。件数を確認し直してください。")
        }
    }
}

public struct FlowRetentionSettings: Sendable, Equatable {
    public let days: Int
    public let automaticCleanup: Bool
}

public struct FlowRetentionPreview: Sendable {
    public let retentionDays: Int
    public let cutoff: Date
    public let count: Int
    fileprivate let databaseID: UUID
}

public struct FlowQuery: Sendable, Equatable {
    public var searchText: String
    public var host: String?
    public var method: String?
    public var statusClass: Int?
    public var webSocketOnly: Bool
    public var decryptedOnly: Bool
    public var limit: Int
    public var offset: Int

    public init(
        searchText: String = "",
        host: String? = nil,
        method: String? = nil,
        statusClass: Int? = nil,
        webSocketOnly: Bool = false,
        decryptedOnly: Bool = false,
        limit: Int = 500,
        offset: Int = 0
    ) {
        self.searchText = searchText
        self.host = host
        self.method = method
        self.statusClass = statusClass
        self.webSocketOnly = webSocketOnly
        self.decryptedOnly = decryptedOnly
        self.limit = max(1, min(limit, 5_000))
        self.offset = max(0, offset)
    }
}

public struct FlowDatabaseStats: Sendable, Equatable {
    public let flowCount: Int
    public let webSocketFrameCount: Int
    public let databaseBytes: Int64
    public let maxBytes: Int64
    public let retentionDays: Int
    public let automaticRetentionCleanup: Bool

    public init(flowCount: Int, webSocketFrameCount: Int, databaseBytes: Int64, maxBytes: Int64, retentionDays: Int,
                automaticRetentionCleanup: Bool = false) {
        self.flowCount = flowCount
        self.webSocketFrameCount = webSocketFrameCount
        self.databaseBytes = databaseBytes
        self.maxBytes = maxBytes
        self.retentionDays = retentionDays
        self.automaticRetentionCleanup = automaticRetentionCleanup
    }
}

public actor FlowDatabase {
    // One aggregate only. Local writes and commits by other SQLite connections
    // have separate counters. Never cache a moving time window by range name.
    private struct DashboardKey: Equatable {
        let changes: Int64
        let version: Int
        let from, through: Date?
        let device: String?
        let evidence: Set<String>
    }
    private var lastDashboard: (DashboardKey, DashboardHistory)?

    public static let defaultRetentionDays = 30
    private static let currentSchemaVersion: Int32 = 4
    private static let transientDestructor = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    private final class ConnectionBox: @unchecked Sendable {
        let pointer: OpaquePointer
        init(_ pointer: OpaquePointer) { self.pointer = pointer }
        deinit { sqlite3_close(pointer) }
    }

    private let connection: ConnectionBox
    private var db: OpaquePointer? { connection.pointer }
    public let fileURL: URL?
    public let maxBytes: Int64
    private let retentionPreviewID = UUID()
    public let retentionDays: Int
    private let securityPolicy: SecurityPolicyEngine
    private let payloadKey: SymmetricKey?
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    public init(
        fileURL: URL?,
        maxBytes: Int64 = 512 * 1024 * 1024,
        retentionDays: Int = FlowDatabase.defaultRetentionDays,
        payloadKey: SymmetricKey? = nil,
        createIfMissing: Bool = true,
        securityPolicy: SecurityPolicyEngine = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)
    ) throws {
        try self.init(fileURL: fileURL, maxBytes: maxBytes, retentionDays: retentionDays,
                      payloadKey: payloadKey, keyStore: nil, createIfMissing: createIfMissing,
                      securityPolicy: securityPolicy)
    }

    /// Requires a keychain access group authorized by the calling executable's signature.
    public static func openWithManagedPayloadKey(
        fileURL: URL,
        accessGroup: String,
        retentionDays: Int = FlowDatabase.defaultRetentionDays,
        createIfMissing: Bool = true,
        securityPolicy: SecurityPolicyEngine
    ) throws -> FlowDatabase {
        return try FlowDatabase(fileURL: fileURL, retentionDays: retentionDays, payloadKey: nil,
                                keyStore: KeychainFlowPayloadKeyStore(accessGroup: accessGroup),
                                requireManagedProtection: true,
                                createIfMissing: createIfMissing,
                                securityPolicy: securityPolicy)
    }

    init(
        fileURL: URL?,
        maxBytes: Int64 = 512 * 1024 * 1024,
        retentionDays: Int = FlowDatabase.defaultRetentionDays,
        payloadKey: SymmetricKey? = nil,
        keyStore: (any FlowPayloadKeyStoring)?,
        requireManagedProtection: Bool = false,
        createIfMissing: Bool = true,
        copySourceOnly: Bool = false,
        securityPolicy: SecurityPolicyEngine = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)
    ) throws {
        self.fileURL = fileURL
        let storageLimit = max(64 * 1024, maxBytes)
        self.maxBytes = storageLimit
        self.retentionDays = max(1, retentionDays)
        self.securityPolicy = securityPolicy
        if let payloadKey, payloadKey.bitCount != 256 {
            throw FlowDatabaseError.payloadProtection("A 256-bit key is required.")
        }

        let path: String
        if let fileURL {
            let directory = fileURL.deletingLastPathComponent()
            if createIfMissing {
                try FileManager.default.createDirectory(
                    at: directory,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
            }
            // macOS temporary directories can be reached through the /var symlink.
            guard let resolved = realpath(directory.path, nil) else {
                throw FlowDatabaseError.openFailed("Could not resolve the database directory.")
            }
            defer { free(resolved) }
            path = URL(fileURLWithPath: String(cString: resolved), isDirectory: true)
                .appendingPathComponent(fileURL.lastPathComponent).path
            try Self.protectSQLiteFiles(at: path)
        } else {
            path = ":memory:"
        }

        var handle: OpaquePointer?
        let flags = (copySourceOnly ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE) | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW
            | (createIfMissing ? SQLITE_OPEN_CREATE : 0)
        let code = sqlite3_open_v2(path, &handle, flags, nil)
        guard code == SQLITE_OK, let opened = handle else {
            let message = handle.map { String(cString: sqlite3_errmsg($0)) } ?? "code \(code)"
            if let handle { sqlite3_close(handle) }
            throw FlowDatabaseError.openFailed(message)
        }
        let connection = ConnectionBox(opened)
        if requireManagedProtection && !createIfMissing {
            guard let protection = try Self.protectionState(db: opened),
                  protection.hasVerifier, protection.hasKeyReference else {
                throw FlowDatabaseError.payloadProtection("Select an existing database with a managed encryption key.")
            }
        }
        if fileURL != nil {
            try Self.protectSQLiteFiles(at: path)
            // Bound how much reusable WAL space SQLite retains after a reset.
            try Self.exec(db: opened, sql: "PRAGMA journal_size_limit = \(storageLimit / 4);")
        }
        if copySourceOnly {
            // Reject empty or unrelated files before changing journal mode or creating keys.
            var probe: OpaquePointer?
            guard sqlite3_prepare_v2(opened, "SELECT id FROM http_flows LIMIT 0", -1, &probe, nil) == SQLITE_OK else {
                throw FlowDatabaseError.openFailed("The existing file has no readable flow table.")
            }
            sqlite3_finalize(probe)
            self.payloadKey = try Self.configurePayloadProtection(
                db: opened, explicitKey: payloadKey, keyStore: keyStore, requireManagedProtection: requireManagedProtection
            )
            self.connection = connection
            return
        }
        self.payloadKey = try Self.configureAndMigrate(
            db: opened, isFileBacked: fileURL != nil, payloadKey: payloadKey, keyStore: keyStore,
            requireManagedProtection: requireManagedProtection
        )
        self.connection = connection
    }

    public func upsert(_ flow: HTTPFlow) throws {
        try upsertBatch([flow])
    }

    /// Copy a consistent snapshot into a new database. The caller decides when to switch databases.
    public func copyToManagedDatabase(at destination: URL, accessGroup: String) async throws -> Int {
        try await copyToProtectedDatabase(at: destination, keyStore: KeychainFlowPayloadKeyStore(accessGroup: accessGroup))
    }

    private static func authorizeEncryptedCopy(using policy: SecurityPolicyEngine) async throws {
        let scope = "encrypted flow database copy"
        try await policy.requireAll([
            .init(.exportTrafficData, scope: scope),
            .init(.configureFlowStorage, scope: scope)
        ])
    }

    static func copyToManagedDatabase(
        from sourceURL: URL, to destination: URL, keyStore: any FlowPayloadKeyStoring,
        requireEncryptedSource: Bool, securityPolicy: SecurityPolicyEngine
    ) async throws -> Int {
        try await Self.authorizeEncryptedCopy(using: securityPolicy)
        try Task.checkCancellation()
        let source = try FlowDatabase(fileURL: sourceURL, keyStore: keyStore,
                                      requireManagedProtection: requireEncryptedSource,
                                      createIfMissing: false, copySourceOnly: true, securityPolicy: securityPolicy)
        return try await source.copyAuthorizedSnapshot(to: destination, keyStore: keyStore)
    }

    func copyToProtectedDatabase(
        at destination: URL,
        keyStore: any FlowPayloadKeyStoring
    ) async throws -> Int {
        try await Self.authorizeEncryptedCopy(using: securityPolicy)
        return try await copyAuthorizedSnapshot(to: destination, keyStore: keyStore)
    }

    private func copyAuthorizedSnapshot(
        to destination: URL,
        keyStore: any FlowPayloadKeyStoring
    ) async throws -> Int {
        guard fileURL != nil, destination.isFileURL,
              let sourcePath = sqlite3_db_filename(connection.pointer, "main") else {
            throw FlowDatabaseError.payloadProtection("A file-backed source and local destination are required.")
        }
        let source = String(cString: sourcePath)
        try Task.checkCancellation()
        try Self.requireUnusedCopyDestination(destination)
        let stagingDirectory = destination.deletingLastPathComponent()
            .appendingPathComponent(".networkispr-copy-" + UUID().uuidString, isDirectory: true)
        guard mkdir(stagingDirectory.path, 0o700) == 0 else {
            throw FlowDatabaseError.payloadProtection("Could not create the private copy directory.")
        }
        defer { try? FileManager.default.removeItem(at: stagingDirectory) }
        let stagingURL = stagingDirectory.appendingPathComponent("flows.sqlite")
        let stagedKeys = StagedFlowPayloadKeyStore(backingStore: keyStore)
        do {
            let copied: Int
            do {
                let copy = try FlowDatabase(fileURL: stagingURL, keyStore: stagedKeys, requireManagedProtection: true,
                                            securityPolicy: securityPolicy)
                copied = try await copyFlowSnapshot(from: source, to: copy)
                try await copy.sealCopyForPublication()
            }
            try Task.checkCancellation()
            try Self.requireUnusedCopyDestination(destination)
            guard renamex_np(stagingURL.path, destination.path, UInt32(RENAME_EXCL)) == 0 else {
                throw FlowDatabaseError.payloadProtection("Could not publish the encrypted copy without replacing an existing file.")
            }
            return copied
        } catch {
            let copyFailure = error
            do {
                try stagedKeys.rollback()
            } catch {
                throw FlowDatabaseError.payloadProtection(copyFailure.localizedDescription + "\n" + error.localizedDescription)
            }
            throw copyFailure
        }
    }

    private static func requireUnusedCopyDestination(_ url: URL) throws {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            var attributes = stat()
            guard lstat(url.path + suffix, &attributes) != 0, errno == ENOENT else {
                throw FlowDatabaseError.payloadProtection("The destination or a SQLite companion file already exists or cannot be checked.")
            }
        }
    }

    private func copyFlowSnapshot(from path: String, to copy: FlowDatabase) async throws -> Int {
        // A separate read connection keeps the snapshot stable while the source actor serves other requests.
        var reader: OpaquePointer?
        let flags = SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW
        guard sqlite3_open_v2(path, &reader, flags, nil) == SQLITE_OK, let reader else {
            if let reader { sqlite3_close(reader) }
            throw FlowDatabaseError.openFailed("Could not open a read snapshot of the source database.")
        }
        defer { sqlite3_close(reader) }
        try Self.exec(db: reader, sql: "BEGIN")
        // Version 1 stored the full target in path. Read it without upgrading the source.
        var version: OpaquePointer?
        guard sqlite3_prepare_v2(reader, "PRAGMA user_version", -1, &version, nil) == SQLITE_OK else {
            throw FlowDatabaseError.prepareFailed(Self.lastError(reader))
        }
        defer { sqlite3_finalize(version) }
        guard sqlite3_step(version) == SQLITE_ROW else { throw FlowDatabaseError.stepFailed(Self.lastError(reader)) }
        let legacyTarget = sqlite3_column_int(version, 0) == 1
        let sql = """
        SELECT id, started_at, duration_ms, method, scheme, host, port, path, http_version,
               client_address, server_address, request_headers_json, request_body,
               status_code, reason_phrase, response_headers_json, response_body,
               tls_state_json, tags_json, note, \(legacyTarget ? "NULL" : "protected_request_target")
        FROM http_flows ORDER BY id;
        """
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(reader, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw FlowDatabaseError.prepareFailed(Self.lastError(reader))
        }
        defer { sqlite3_finalize(statement) }
        var batch: [HTTPFlow] = []
        var copied = 0
        while true {
            try Task.checkCancellation()
            let result = sqlite3_step(statement)
            if result == SQLITE_DONE {
                try await copy.upsertBatch(batch)
                try await copyToolHistory(from: reader, to: copy)
                return copied + batch.count
            }
            guard result == SQLITE_ROW else { throw FlowDatabaseError.stepFailed(Self.lastError(reader)) }
            batch.append(try readFlowRow(stmt: statement, db: reader))
            if batch.count == 64 {
                try await copy.upsertBatch(batch)
                copied += batch.count
                batch.removeAll(keepingCapacity: true)
            }
        }
    }

    // Keep receipts and scanner evidence in the same read transaction as the flows.
    private func copyToolHistory(from reader: OpaquePointer, to copy: FlowDatabase) async throws {
        var check: OpaquePointer?
        let exists = "SELECT 1 FROM sqlite_master WHERE type='table' AND name='tool_results'"
        guard sqlite3_prepare_v2(reader, exists, -1, &check, nil) == SQLITE_OK else {
            throw FlowDatabaseError.prepareFailed(Self.lastError(reader))
        }
        defer { sqlite3_finalize(check) }
        switch sqlite3_step(check) {
        case SQLITE_DONE: return // Older databases have no tool history.
        case SQLITE_ROW: break
        default: throw FlowDatabaseError.stepFailed(Self.lastError(reader))
        }
        var rows: OpaquePointer?
        let sql = "SELECT id,flow,payload FROM tool_results ORDER BY rowid"
        guard sqlite3_prepare_v2(reader, sql, -1, &rows, nil) == SQLITE_OK, let rows else {
            throw FlowDatabaseError.prepareFailed(Self.lastError(reader))
        }
        defer { sqlite3_finalize(rows) }
        while true {
            try Task.checkCancellation()
            let code = sqlite3_step(rows)
            if code == SQLITE_DONE { return }
            guard code == SQLITE_ROW else { throw FlowDatabaseError.stepFailed(Self.lastError(reader)) }
            let id = columnText(rows, 0)
            let payload = try readProtectedText(rows, 2, domain: ["tool", id])
            try await copy.storeToolPayload(id: id, flow: columnOptionalText(rows, 1), payload: payload)
        }
    }

    private func sealCopyForPublication() throws {
        // Exiting WAL mode checkpoints the staging DB into a single file for atomic publication.
        let db = connection.pointer
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, "PRAGMA journal_mode = DELETE;", -1, &statement, nil) == SQLITE_OK,
              let statement else { throw FlowDatabaseError.prepareFailed(Self.lastError(db)) }
        defer { sqlite3_finalize(statement) }
        guard sqlite3_step(statement) == SQLITE_ROW, columnText(statement, 0) == "delete",
              sqlite3_step(statement) == SQLITE_DONE else {
            throw FlowDatabaseError.payloadProtection("Could not consolidate the copied database into one file.")
        }
    }

    public func upsertBatch(_ flows: [HTTPFlow]) throws {
        try writeBatch(flows, replacingExisting: true)
    }

    /// Give imported data local identities. Even a generated ID collision aborts the import.
    public func insertImportedFlows(_ flows: [HTTPFlow]) throws {
        try writeBatch(flows.map { $0.withFreshImportIdentity() }, replacingExisting: false)
    }

    private func writeBatch(_ flows: [HTTPFlow], replacingExisting: Bool) throws {
        guard !flows.isEmpty, let db else { return }
        try Self.exec(db: db, sql: "BEGIN IMMEDIATE TRANSACTION;")
        do {
            try applyWriteCapacity(to: db)
            let insertFlowSQL = """
            INSERT INTO http_flows (
                id, started_at, duration_ms, method, scheme, host, port, path, http_version,
                client_address, server_address, request_headers_json, request_body,
                status_code, reason_phrase, response_headers_json, response_body,
                tls_state_json, is_websocket, is_decrypted, tags_json, note, protected_request_target
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """
            let updateOnConflictSQL = """

            ON CONFLICT(id) DO UPDATE SET
                started_at = excluded.started_at,
                duration_ms = excluded.duration_ms,
                method = excluded.method,
                scheme = excluded.scheme,
                host = excluded.host,
                port = excluded.port,
                path = excluded.path,
                http_version = excluded.http_version,
                client_address = excluded.client_address,
                server_address = excluded.server_address,
                request_headers_json = excluded.request_headers_json,
                request_body = excluded.request_body,
                status_code = excluded.status_code,
                reason_phrase = excluded.reason_phrase,
                response_headers_json = excluded.response_headers_json,
                response_body = excluded.response_body,
                tls_state_json = excluded.tls_state_json,
                is_websocket = excluded.is_websocket,
                is_decrypted = excluded.is_decrypted,
                tags_json = excluded.tags_json,
                note = excluded.note,
                protected_request_target = excluded.protected_request_target;
            """
            let flowSQL = insertFlowSQL + (replacingExisting ? updateOnConflictSQL : ";")
            var flowStmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, flowSQL, -1, &flowStmt, nil) == SQLITE_OK, let flowStmt else {
                throw FlowDatabaseError.prepareFailed(Self.lastError(db))
            }
            defer { sqlite3_finalize(flowStmt) }

            let deleteFramesSQL = "DELETE FROM websocket_frames WHERE flow_id = ?;"
            var deleteFramesStmt: OpaquePointer?
            if replacingExisting,
               sqlite3_prepare_v2(db, deleteFramesSQL, -1, &deleteFramesStmt, nil) != SQLITE_OK {
                throw FlowDatabaseError.prepareFailed(Self.lastError(db))
            }
            defer { sqlite3_finalize(deleteFramesStmt) }

            let insertFrameSQL = """
            INSERT INTO websocket_frames (id, flow_id, direction, opcode, payload_preview, byte_count, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?);
            """
            var insertFrameStmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, insertFrameSQL, -1, &insertFrameStmt, nil) == SQLITE_OK, let insertFrameStmt else {
                throw FlowDatabaseError.prepareFailed(Self.lastError(db))
            }
            defer { sqlite3_finalize(insertFrameStmt) }

            for flow in flows {
                sqlite3_reset(flowStmt)
                sqlite3_clear_bindings(flowStmt)

                let reqHeaders = try encodeJSON(flow.requestHeaders)
                let resHeaders = try encodeJSON(flow.responseHeaders)
                let tlsState = try encodeJSON(flow.tlsState)
                let tags = try encodeJSON(flow.tags)

                bindText(flowStmt, 1, flow.id)
                sqlite3_bind_double(flowStmt, 2, flow.startedAt.timeIntervalSince1970)
                sqlite3_bind_double(flowStmt, 3, flow.durationMs)
                bindText(flowStmt, 4, flow.method)
                bindText(flowStmt, 5, flow.scheme)
                bindText(flowStmt, 6, flow.host)
                guard let port = Int32(exactly: flow.port) else {
                    throw FlowDatabaseError.corruptRecord("Port is out of range.")
                }
                sqlite3_bind_int(flowStmt, 7, port)
                if payloadKey != nil {
                    let searchablePath = flow.path.unicodeScalars.prefix { $0 != "?" && $0 != "#" }
                    bindText(flowStmt, 8, String(searchablePath))
                    try bindProtectedText(flowStmt, 23, flow.path, domain: ["flow", flow.id, "requestTarget"])
                } else {
                    bindText(flowStmt, 8, flow.path)
                    sqlite3_bind_null(flowStmt, 23)
                }
                bindText(flowStmt, 9, flow.httpVersion)
                bindOptionalText(flowStmt, 10, flow.clientAddress)
                bindOptionalText(flowStmt, 11, flow.serverAddress)
                try bindProtectedText(flowStmt, 12, reqHeaders, domain: ["flow", flow.id, "requestHeaders"])
                bindBlob(flowStmt, 13, try protect(flow.requestBody, domain: ["flow", flow.id, "requestBody"]))
                if let status = flow.statusCode {
                    guard let code = Int32(exactly: status) else {
                        throw FlowDatabaseError.corruptRecord("Status code is out of range.")
                    }
                    sqlite3_bind_int(flowStmt, 14, code)
                } else {
                    sqlite3_bind_null(flowStmt, 14)
                }
                try bindProtectedOptionalText(flowStmt, 15, flow.reasonPhrase, domain: ["flow", flow.id, "reasonPhrase"])
                try bindProtectedText(flowStmt, 16, resHeaders, domain: ["flow", flow.id, "responseHeaders"])
                bindBlob(flowStmt, 17, try protect(flow.responseBody, domain: ["flow", flow.id, "responseBody"]))
                try bindProtectedText(flowStmt, 18, tlsState, domain: ["flow", flow.id, "tlsState"])
                sqlite3_bind_int(flowStmt, 19, flow.isWebSocket ? 1 : 0)
                sqlite3_bind_int(flowStmt, 20, flow.tlsState.isDecrypted ? 1 : 0)
                try bindProtectedText(flowStmt, 21, tags, domain: ["flow", flow.id, "tags"])
                try bindProtectedOptionalText(flowStmt, 22, flow.note, domain: ["flow", flow.id, "note"])

                try Self.finishWrite(flowStmt, db: db)

                if let deleteFramesStmt {
                    sqlite3_reset(deleteFramesStmt)
                    sqlite3_clear_bindings(deleteFramesStmt)
                    bindText(deleteFramesStmt, 1, flow.id)
                    try Self.finishWrite(deleteFramesStmt, db: db)
                }

                for frame in flow.webSocketFrames {
                    sqlite3_reset(insertFrameStmt)
                    sqlite3_clear_bindings(insertFrameStmt)
                    bindText(insertFrameStmt, 1, frame.id)
                    bindText(insertFrameStmt, 2, flow.id)
                    bindText(insertFrameStmt, 3, frame.direction.rawValue)
                    bindText(insertFrameStmt, 4, frame.opcode.rawValue)
                    try bindProtectedText(insertFrameStmt, 5, frame.payloadPreview, domain: ["websocket", flow.id, frame.id])
                    guard let byteCount = Int32(exactly: frame.byteCount), byteCount >= 0 else {
                        throw FlowDatabaseError.corruptRecord("WebSocket frame size is out of range.")
                    }
                    sqlite3_bind_int(insertFrameStmt, 6, byteCount)
                    sqlite3_bind_double(insertFrameStmt, 7, frame.timestamp.timeIntervalSince1970)
                    try Self.finishWrite(insertFrameStmt, db: db)
                }
            }
            try Self.exec(db: db, sql: "COMMIT;")
        } catch {
            try? Self.exec(db: db, sql: "ROLLBACK;")
            throw error
        }
    }

    public func fetchFlows(query: FlowQuery = FlowQuery(), device: String? = nil, from: Date? = nil, through: Date? = nil) throws -> [HTTPFlow] {
        guard let db else { return [] }
        var clauses: [String] = []
        var textBindings: [String] = []
        var intBindings: [Int32] = []
        var bindOrder: [Bool] = [] // true = text, false = int

        if !query.searchText.isEmpty {
            let pattern = "%\(query.searchText)%"
            clauses.append("(host LIKE ? OR path LIKE ? OR method LIKE ? OR id LIKE ?)")
            for _ in 0..<4 {
                textBindings.append(pattern)
                bindOrder.append(true)
            }
        }
        if let device {
            clauses.append("client_address = ?")
            textBindings.append(device)
            bindOrder.append(true)
        }
        if let host = query.host, !host.isEmpty {
            clauses.append("host = ?")
            textBindings.append(host)
            bindOrder.append(true)
        }
        if let method = query.method, !method.isEmpty {
            clauses.append("UPPER(method) = UPPER(?)")
            textBindings.append(method)
            bindOrder.append(true)
        }
        if let statusClass = query.statusClass {
            clauses.append("(status_code >= ? AND status_code < ?)")
            intBindings.append(Int32(statusClass * 100))
            bindOrder.append(false)
            intBindings.append(Int32((statusClass + 1) * 100))
            bindOrder.append(false)
        }
        if query.webSocketOnly {
            clauses.append("is_websocket = 1")
        }
        if query.decryptedOnly {
            clauses.append("is_decrypted = 1")
        }
        if from != nil { clauses.append("started_at >= ?") }
        if through != nil { clauses.append("started_at <= ?") }
        let whereClause = clauses.isEmpty ? "" : "WHERE " + clauses.joined(separator: " AND ")
        let sql = """
        SELECT id, started_at, duration_ms, method, scheme, host, port, path, http_version,
               client_address, server_address, request_headers_json, request_body,
               status_code, reason_phrase, response_headers_json, response_body,
               tls_state_json, tags_json, note, protected_request_target
        FROM http_flows
        \(whereClause)
        ORDER BY started_at DESC, id ASC
        LIMIT ? OFFSET ?;
        """

        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw FlowDatabaseError.prepareFailed(Self.lastError(db))
        }
        defer { sqlite3_finalize(stmt) }

        var paramIndex: Int32 = 1
        var textIdx = 0
        var intIdx = 0
        for isText in bindOrder {
            if isText {
                bindText(stmt, paramIndex, textBindings[textIdx])
                textIdx += 1
            } else {
                sqlite3_bind_int(stmt, paramIndex, intBindings[intIdx])
                intIdx += 1
            }
            paramIndex += 1
        }
        for date in [from, through].compactMap({ $0 }) {
            sqlite3_bind_double(stmt, paramIndex, date.timeIntervalSince1970)
            paramIndex += 1
        }
        sqlite3_bind_int(stmt, paramIndex, Int32(query.limit))
        sqlite3_bind_int(stmt, paramIndex + 1, Int32(query.offset))

        var flows: [HTTPFlow] = []
        while true {
            try Task.checkCancellation()
            let result = sqlite3_step(stmt)
            if result == SQLITE_DONE { return flows }
            guard result == SQLITE_ROW else { throw FlowDatabaseError.stepFailed(Self.lastError(db)) }
            let flow = try readFlowRow(stmt: stmt, db: db)
            flows.append(flow)
        }
    }

    /// Reads only features used for behavior comparison, without opening payloads or frame previews.
    func fetchBaselineSamples(
        deviceIdentifier: String, startedAfter: Date? = nil, through: Date? = nil, limit: Int
    ) throws -> [DeviceTrafficSample] {
        let db = connection.pointer
        let filtersDevice = !deviceIdentifier.isEmpty && deviceIdentifier != "ALL"
        var clauses: [String] = []
        if filtersDevice {
            clauses.append(deviceIdentifier == "unknown"
                ? "(client_address = ? OR client_address IS NULL)" : "client_address = ?")
        }
        if startedAfter != nil { clauses.append("started_at > ?") }
        if through != nil { clauses.append("started_at <= ?") }
        let whereClause = clauses.isEmpty ? "" : "WHERE " + clauses.joined(separator: " AND ")
        let sql = """
        SELECT id, started_at, method, scheme, host, http_version, client_address,
               CASE WHEN typeof(request_body) = 'blob' THEN length(request_body) END,
               CASE WHEN typeof(response_body) = 'blob' THEN length(response_body) END
        FROM http_flows
        \(whereClause)
        ORDER BY started_at DESC, id ASC
        LIMIT ?;
        """
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw FlowDatabaseError.prepareFailed(Self.lastError(db))
        }
        defer { sqlite3_finalize(statement) }
        var index: Int32 = 1
        if filtersDevice {
            bindText(statement, index, deviceIdentifier)
            index += 1
        }
        if let startedAfter {
            sqlite3_bind_double(statement, index, startedAfter.timeIntervalSince1970)
            index += 1
        }
        if let through {
            sqlite3_bind_double(statement, index, through.timeIntervalSince1970)
            index += 1
        }
        sqlite3_bind_int(statement, index, Int32(max(1, min(limit, 5_000))))
        // AES-GCM v1 storage uses a 12-byte nonce and a 16-byte tag per body.
        let overhead: Int64 = payloadKey == nil ? 0 : 12 + 16
        var samples: [DeviceTrafficSample] = []
        while true {
            let result = sqlite3_step(statement)
            if result == SQLITE_DONE { return samples }
            guard result == SQLITE_ROW else { throw FlowDatabaseError.stepFailed(Self.lastError(db)) }
            let requestSize = sqlite3_column_int64(statement, 7)
            let responseSize = sqlite3_column_int64(statement, 8)
            guard sqlite3_column_type(statement, 7) == SQLITE_INTEGER,
                  sqlite3_column_type(statement, 8) == SQLITE_INTEGER,
                  requestSize >= overhead, responseSize >= overhead else {
                throw FlowDatabaseError.corruptRecord("Invalid payload length for baseline analysis.")
            }
            samples.append(DeviceTrafficSample(
                id: columnText(statement, 0),
                startedAt: Date(timeIntervalSince1970: sqlite3_column_double(statement, 1)),
                method: columnText(statement, 2), scheme: columnText(statement, 3),
                host: columnText(statement, 4), httpVersion: columnText(statement, 5),
                clientAddress: columnOptionalText(statement, 6),
                payloadBytes: Int(requestSize + responseSize - 2 * overhead)
            ))
        }
    }

    public func fetchFlow(id: String) throws -> HTTPFlow? {
        guard let db else { return nil }
        let sql = """
        SELECT id, started_at, duration_ms, method, scheme, host, port, path, http_version,
               client_address, server_address, request_headers_json, request_body,
               status_code, reason_phrase, response_headers_json, response_body,
               tls_state_json, tags_json, note, protected_request_target
        FROM http_flows WHERE id = ? LIMIT 1;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw FlowDatabaseError.prepareFailed(Self.lastError(db))
        }
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, 1, id)
        guard sqlite3_step(stmt) == SQLITE_ROW else { return nil }
        return try readFlowRow(stmt: stmt, db: db)
    }

    // Only a compact execution receipt survives a restart. Never archive replay bodies or credentials.
    public func recordReplay(_ entry: RepeaterHistoryEntry) throws {
        guard let db else { throw FlowDatabaseError.openFailed("Database is closed.") }
        try applyWriteCapacity(to: db)
        let receipt = ReplayReceipt(id: entry.id, timestamp: entry.timestamp, method: entry.request.method,
                                    status: entry.response?.statusCode)
        try Self.exec(db: db, sql: "BEGIN IMMEDIATE")
        do {
            try storeToolResult(id: entry.id, flow: nil, value: receipt)
            try Self.exec(db: db, sql: """
                DELETE FROM tool_results WHERE flow IS NULL AND rowid NOT IN
                (SELECT rowid FROM tool_results WHERE flow IS NULL ORDER BY rowid DESC LIMIT 200);
                COMMIT;
                """)
        } catch {
            try? Self.exec(db: db, sql: "ROLLBACK")
            throw error
        }
    }

    public func replayReceipts() throws -> [ReplayReceipt] {
        try toolResults(replays: true)
    }

    public func analyzeStoredFlows(ids: [String], restore: Bool) async throws -> [PassiveFinding] {
        try await PassiveScanner.authorize(using: securityPolicy)
        guard let db else { throw FlowDatabaseError.openFailed("Database is closed.") }
        if restore {
            let results: [[PassiveFinding]] = try toolResults(replays: false, ids: Set(ids))
            return results.flatMap { $0 }.sorted { $0.severity > $1.severity }
        }
        try applyWriteCapacity(to: db)
        try Self.exec(db: db, sql: "BEGIN IMMEDIATE")
        do {
            let flows = try Set(ids).compactMap { try fetchFlow(id: $0) }
            let findings = PassiveScanner.scan(flows)
            let grouped = Dictionary(grouping: findings, by: \.flowID)
            for flow in flows {
                try storeToolResult(id: "scan-" + flow.id, flow: flow.id, value: grouped[flow.id] ?? [])
            }
            try Self.exec(db: db, sql: "COMMIT")
            return findings
        } catch {
            try? Self.exec(db: db, sql: "ROLLBACK")
            throw error
        }
    }

    private func storeToolResult<T: Encodable>(id: String, flow: String?, value: T) throws {
        try storeToolPayload(id: id, flow: flow, payload: encodeJSON(value))
    }

    private func storeToolPayload(id: String, flow: String?, payload: String) throws {
        var statement: OpaquePointer?
        let sql = "INSERT OR REPLACE INTO tool_results(id, flow, payload) VALUES(?,?,?)"
        guard let db, sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw FlowDatabaseError.prepareFailed(sql)
        }
        defer { sqlite3_finalize(statement) }
        bindText(statement, 1, id)
        bindOptionalText(statement, 2, flow)
        try bindProtectedText(statement, 3, payload, domain: ["tool", id])
        try Self.finishWrite(statement, db: db)
    }

    private func toolResults<T: Decodable>(replays: Bool, ids: Set<String> = []) throws -> [T] {
        guard let db else { throw FlowDatabaseError.openFailed("Database is closed.") }
        var statement: OpaquePointer?
        let sql = replays
            ? "SELECT id,payload FROM tool_results WHERE flow IS NULL ORDER BY rowid DESC LIMIT 200"
            : "SELECT id,payload FROM tool_results WHERE flow = ?"
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw FlowDatabaseError.prepareFailed(Self.lastError(db))
        }
        defer { sqlite3_finalize(statement) }
        var output: [T] = []
        for id in replays ? [""] : Array(ids) {
            sqlite3_reset(statement)
            if !replays { bindText(statement, 1, id) }
            var code = sqlite3_step(statement)
            while code == SQLITE_ROW {
                let payload = try readProtectedText(statement, 1, domain: ["tool", columnText(statement, 0)])
                output.append(try decodeJSON(payload))
                code = sqlite3_step(statement)
            }
            guard code == SQLITE_DONE else { throw FlowDatabaseError.stepFailed(Self.lastError(db)) }
        }
        return output
    }

    public func deleteFlow(id: String) async throws {
        try await securityPolicy.require(.deleteTrafficData, scope: "single HTTP flow")
        guard let db else { return }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "DELETE FROM http_flows WHERE id = ?;", -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw FlowDatabaseError.prepareFailed(Self.lastError(db))
        }
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, 1, id)
        guard sqlite3_step(stmt) == SQLITE_DONE else {
            throw FlowDatabaseError.stepFailed(Self.lastError(db))
        }
    }

    public func deleteAllFlows() async throws {
        try await securityPolicy.require(.deleteTrafficData, scope: "all HTTP flows")
        guard let db else { return }
        try Self.exec(db: db, sql: "BEGIN IMMEDIATE")
        do {
            try Self.exec(db: db, sql: "DELETE FROM http_flows; DELETE FROM tool_results; COMMIT;")
        } catch {
            try? Self.exec(db: db, sql: "ROLLBACK")
            throw error
        }
        if fileURL != nil {
            try? Self.exec(db: db, sql: "PRAGMA wal_checkpoint(TRUNCATE);")
            try? Self.exec(db: db, sql: "VACUUM;")
        }
    }

    public func flowRetentionSettings() throws -> FlowRetentionSettings {
        try readRetentionState().settings
    }

    public func setFlowRetention(days: Int, automaticCleanup: Bool) async throws {
        guard (1...3650).contains(days) else { throw POSIXError(.EINVAL) }
        try await securityPolicy.authorizeFlowRetentionConfiguration()
        guard let db else { throw FlowDatabaseError.openFailed("Database is closed.") }
        try applyWriteCapacity(to: db)
        let sql = """
        INSERT INTO flow_retention (id, days, automatic_cleanup, last_run)
        VALUES (1, ?, ?, NULL)
        ON CONFLICT(id) DO UPDATE SET days = excluded.days, automatic_cleanup = excluded.automatic_cleanup, last_run = NULL
        WHERE flow_retention.days != excluded.days OR flow_retention.automatic_cleanup != excluded.automatic_cleanup;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw FlowDatabaseError.prepareFailed(Self.lastError(db))
        }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_int(stmt, 1, Int32(days))
        sqlite3_bind_int(stmt, 2, automaticCleanup ? 1 : 0)
        try Self.finishWrite(stmt, db: db)
    }

    @discardableResult
    public func runAutomaticRetentionIfDue(now: Date = Date()) async throws -> Int {
        guard try retentionIsDue(now), try await securityPolicy.allowsAutomaticFlowRetention(now: now), let db else { return 0 }
        try Task.checkCancellation()
        try Self.exec(db: db, sql: "BEGIN IMMEDIATE TRANSACTION;")
        do {
            let (settings, lastRun) = try readRetentionState()
            guard settings.automaticCleanup, lastRun.map({ now.timeIntervalSince($0) >= 86_400 }) ?? true else {
                try Self.exec(db: db, sql: "ROLLBACK;")
                return 0
            }
            let cutoff = now.addingTimeInterval(-Double(settings.days) * 86_400)
            let removed = try deleteExpired(before: cutoff)
            var stmt: OpaquePointer?
            let sql = "UPDATE flow_retention SET last_run = ? WHERE id = 1;"
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                throw FlowDatabaseError.prepareFailed(Self.lastError(db))
            }
            defer { sqlite3_finalize(stmt) }
            sqlite3_bind_double(stmt, 1, now.timeIntervalSince1970)
            try Self.finishWrite(stmt, db: db)
            try Self.exec(db: db, sql: "COMMIT;")
            return removed
        } catch {
            try? Self.exec(db: db, sql: "ROLLBACK;")
            throw error
        }
    }

    private func retentionIsDue(_ now: Date) throws -> Bool {
        let (settings, lastRun) = try readRetentionState()
        return settings.automaticCleanup && (lastRun.map { now.timeIntervalSince($0) >= 86_400 } ?? true)
    }

    private func readRetentionState() throws -> (settings: FlowRetentionSettings, lastRun: Date?) {
        let fallback = FlowRetentionSettings(days: retentionDays, automaticCleanup: false)
        guard let db else { return (fallback, nil) }
        var stmt: OpaquePointer?
        let sql = "SELECT days, automatic_cleanup, last_run FROM flow_retention WHERE id = 1;"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw FlowDatabaseError.prepareFailed(Self.lastError(db))
        }
        defer { sqlite3_finalize(stmt) }
        switch sqlite3_step(stmt) {
        case SQLITE_ROW:
            let days = Int(sqlite3_column_int(stmt, 0))
            let enabled = sqlite3_column_int(stmt, 1)
            guard (1...3650).contains(days), enabled == 0 || enabled == 1 else {
                throw FlowDatabaseError.corruptRecord("Invalid HTTP flow retention settings.")
            }
            let lastRun = sqlite3_column_type(stmt, 2) == SQLITE_NULL
                ? nil : Date(timeIntervalSince1970: sqlite3_column_double(stmt, 2))
            return (FlowRetentionSettings(days: days, automaticCleanup: enabled == 1), lastRun)
        case SQLITE_DONE:
            return (fallback, nil)
        default:
            throw FlowDatabaseError.stepFailed(Self.lastError(db))
        }
    }

    public func expiredFlowCount(now: Date = Date()) async throws -> Int {
        try await previewExpiredFlows(now: now).count
    }

    public func previewExpiredFlows(retentionDays days: Int? = nil, now: Date = Date()) async throws -> FlowRetentionPreview {
        if let days, !(1...3650).contains(days) { throw POSIXError(.EINVAL) }
        try await securityPolicy.require(.trafficAnalysis, scope: "HTTP flow retention preview")
        let effectiveDays = try days ?? flowRetentionSettings().days
        let cutoff = now.addingTimeInterval(-Double(effectiveDays) * 86_400)
        return FlowRetentionPreview(retentionDays: effectiveDays, cutoff: cutoff,
                                    count: try countExpired(before: cutoff), databaseID: retentionPreviewID)
    }

    @discardableResult
    public func pruneExpired(now: Date = Date()) async throws -> Int {
        try await securityPolicy.require(.deleteTrafficData, scope: "expired HTTP flow retention")
        let days = try flowRetentionSettings().days
        let cutoff = now.addingTimeInterval(-Double(days) * 86_400)
        return try deleteExpired(before: cutoff)
    }

    public func pruneExpired(matching preview: FlowRetentionPreview) async throws -> Int {
        guard preview.databaseID == retentionPreviewID, let db else { throw FlowDatabaseError.retentionPreviewChanged }
        guard preview.count > 0 else { return 0 }
        guard try countExpired(before: preview.cutoff) == preview.count else {
            throw FlowDatabaseError.retentionPreviewChanged
        }
        try await securityPolicy.require(.deleteTrafficData, scope: "expired HTTP flow retention")
        try Task.checkCancellation()
        try Self.exec(db: db, sql: "BEGIN IMMEDIATE TRANSACTION;")
        do {
            guard try countExpired(before: preview.cutoff) == preview.count else {
                throw FlowDatabaseError.retentionPreviewChanged
            }
            let removed = try deleteExpired(before: preview.cutoff)
            try Self.exec(db: db, sql: "COMMIT;")
            return removed
        } catch {
            try? Self.exec(db: db, sql: "ROLLBACK;")
            throw error
        }
    }

    private func countExpired(before cutoff: Date) throws -> Int {
        try retentionQuery("SELECT COUNT(*) FROM http_flows", before: cutoff) { db, statement in
            guard sqlite3_step(statement) == SQLITE_ROW else {
                throw FlowDatabaseError.stepFailed(Self.lastError(db))
            }
            return Int(sqlite3_column_int64(statement, 0))
        }
    }

    private func deleteExpired(before cutoff: Date) throws -> Int {
        try retentionQuery("DELETE FROM http_flows", before: cutoff) { db, statement in
            try Self.finishWrite(statement, db: db)
            return Int(sqlite3_changes(db))
        }
    }

    private func retentionQuery(
        _ sql: String, before cutoff: Date, execute: (OpaquePointer, OpaquePointer) throws -> Int
    ) throws -> Int {
        guard let db else { return 0 }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql + " WHERE started_at < ?;", -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw FlowDatabaseError.prepareFailed(Self.lastError(db))
        }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_double(stmt, 1, cutoff.timeIntervalSince1970)
        return try execute(db, stmt)
    }

    public func statistics() throws -> FlowDatabaseStats {
        guard let db else {
            return FlowDatabaseStats(flowCount: 0, webSocketFrameCount: 0, databaseBytes: 0, maxBytes: maxBytes, retentionDays: retentionDays)
        }
        let flowCount = try scalarInt(db: db, sql: "SELECT COUNT(*) FROM http_flows;")
        let frameCount = try scalarInt(db: db, sql: "SELECT COUNT(*) FROM websocket_frames;")
        let bytes = try currentDatabaseBytes(db: db)
        let retention = try flowRetentionSettings()
        return FlowDatabaseStats(
            flowCount: flowCount,
            webSocketFrameCount: frameCount,
            databaseBytes: bytes,
            maxBytes: maxBytes,
            retentionDays: retention.days,
            automaticRetentionCleanup: retention.automaticCleanup
        )
    }

    // MARK: - Private Helpers

    private static let protectionVerifier = Data("NetworkISPR Flow Payload v1".utf8)

    private static func configurePayloadProtection(
        db: OpaquePointer, explicitKey: SymmetricKey?, keyStore: (any FlowPayloadKeyStoring)?,
        requireManagedProtection: Bool
    ) throws -> SymmetricKey? {
        guard let state = try protectionState(db: db) else {
            throw FlowDatabaseError.payloadProtection("Could not inspect the storage format.")
        }
        if state.hasKeyReference && !state.hasVerifier {
            throw FlowDatabaseError.payloadProtection("The key verifier is missing.")
        }
        var key = explicitKey
        if state.hasVerifier {
            if state.hasKeyReference {
                guard let keyStore else {
                    throw FlowDatabaseError.payloadProtection("The managed database key is required.")
                }
                key = try keyStore.loadKey(id: readManagedKeyID(db: db))
            }
            guard let key else { throw FlowDatabaseError.payloadProtection("The encryption key is required.") }
            var stmt: OpaquePointer?
            let sql = "SELECT verifier FROM flow_payload_protection WHERE id = 1;"
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                throw FlowDatabaseError.payloadProtection("Could not read the key verifier.")
            }
            defer { sqlite3_finalize(stmt) }
            guard sqlite3_step(stmt) == SQLITE_ROW, let bytes = sqlite3_column_blob(stmt, 0) else {
                throw FlowDatabaseError.payloadProtection("The key verifier is missing.")
            }
            let verifier = Data(bytes: bytes, count: Int(sqlite3_column_bytes(stmt, 0)))
            guard (try? openPayload(verifier, key: key, domain: ["verifier"])) == protectionVerifier else {
                throw FlowDatabaseError.payloadProtection("The encryption key or key verifier is invalid.")
            }
            return key
        }

        if state.hasSchema {
            guard !requireManagedProtection else {
                throw FlowDatabaseError.payloadProtection("The selected database is plaintext. Copy it to a new encrypted database first.")
            }
            guard explicitKey == nil else {
                throw FlowDatabaseError.payloadProtection("Encryption can only be enabled for a new database.")
            }
            return nil
        }
        if let keyStore {
            let keyID = UUID()
            key = try keyStore.createKey(id: keyID)
            try exec(db: db, sql: """
                CREATE TABLE flow_payload_key_reference (key_id TEXT NOT NULL);
                INSERT INTO flow_payload_key_reference (key_id) VALUES ('\(keyID.uuidString)');
                """)
        }
        if let key {
            try exec(db: db, sql: """
                CREATE TABLE flow_payload_protection (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    verifier BLOB NOT NULL
                );
                """)
            let verifier = try sealPayload(protectionVerifier, key: key, domain: ["verifier"])
            var stmt: OpaquePointer?
            let sql = "INSERT INTO flow_payload_protection (id, verifier) VALUES (1, ?);"
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                throw FlowDatabaseError.prepareFailed(lastError(db))
            }
            defer { sqlite3_finalize(stmt) }
            let bound = verifier.withUnsafeBytes { bytes in
                sqlite3_bind_blob(stmt, 1, bytes.baseAddress, Int32(verifier.count), transientDestructor)
            }
            guard bound == SQLITE_OK, sqlite3_step(stmt) == SQLITE_DONE else {
                throw FlowDatabaseError.stepFailed(lastError(db))
            }
        }
        return key
    }

    private static func readManagedKeyID(db: OpaquePointer) throws -> UUID {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT key_id FROM flow_payload_key_reference;", -1, &stmt, nil) == SQLITE_OK,
              let stmt else { throw FlowDatabaseError.prepareFailed(lastError(db)) }
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_step(stmt) == SQLITE_ROW,
              let text = sqlite3_column_text(stmt, 0),
              let id = UUID(uuidString: String(cString: text)),
              sqlite3_step(stmt) == SQLITE_DONE else {
            throw FlowDatabaseError.payloadProtection("The database key identifier is invalid.")
        }
        return id
    }

    private static func protectionState(db: OpaquePointer) throws -> (hasVerifier: Bool, hasSchema: Bool, hasKeyReference: Bool)? {
        let sql = """
        SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'flow_payload_protection'),
               EXISTS(SELECT 1 FROM sqlite_master),
               EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'flow_payload_key_reference');
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw FlowDatabaseError.prepareFailed(lastError(db))
        }
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_step(stmt) == SQLITE_ROW else { return nil }
        return (sqlite3_column_int(stmt, 0) != 0, sqlite3_column_int(stmt, 1) != 0, sqlite3_column_int(stmt, 2) != 0)
    }

    private static func sealPayload(_ data: Data, key: SymmetricKey, domain: [String]) throws -> Data {
        let context = try JSONEncoder().encode(["NetworkISPR Flow Payload v1"] + domain)
        guard let combined = try AES.GCM.seal(data, using: key, authenticating: context).combined else {
            throw FlowDatabaseError.payloadProtection("Could not encode the encrypted record.")
        }
        return combined
    }

    private static func openPayload(_ data: Data, key: SymmetricKey, domain: [String]) throws -> Data {
        let context = try JSONEncoder().encode(["NetworkISPR Flow Payload v1"] + domain)
        do {
            return try AES.GCM.open(AES.GCM.SealedBox(combined: data), using: key, authenticating: context)
        } catch {
            throw FlowDatabaseError.payloadProtection("An encrypted record could not be authenticated.")
        }
    }

    private func protect(_ data: Data, domain: [String]) throws -> Data {
        guard let payloadKey else { return data }
        return try Self.sealPayload(data, key: payloadKey, domain: domain)
    }

    private func unprotect(_ data: Data, domain: [String]) throws -> Data {
        guard let payloadKey else { return data }
        return try Self.openPayload(data, key: payloadKey, domain: domain)
    }

    private func bindProtectedOptionalText(_ stmt: OpaquePointer, _ index: Int32, _ value: String?, domain: [String]) throws {
        guard let value else {
            sqlite3_bind_null(stmt, index)
            return
        }
        try bindProtectedText(stmt, index, value, domain: domain)
    }

    private func bindProtectedText(_ stmt: OpaquePointer, _ index: Int32, _ value: String, domain: [String]) throws {
        if payloadKey == nil {
            bindText(stmt, index, value)
        } else {
            bindBlob(stmt, index, try protect(Data(value.utf8), domain: domain))
        }
    }

    private func readProtectedText(_ stmt: OpaquePointer, _ index: Int32, domain: [String]) throws -> String {
        guard payloadKey != nil else { return columnText(stmt, index) }
        let data = try unprotect(columnBlob(stmt, index), domain: domain)
        guard let value = String(data: data, encoding: .utf8) else {
            throw FlowDatabaseError.payloadProtection("An encrypted text record is not UTF-8.")
        }
        return value
    }

    private static func protectSQLiteFiles(at databasePath: String) throws {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let path = databasePath + suffix
            var info = stat()
            guard lstat(path, &info) == 0 else {
                if errno == ENOENT { continue }
                throw FlowDatabaseError.openFailed("Could not inspect the database or a companion file.")
            }
            guard (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == geteuid(), info.st_nlink == 1 else {
                throw FlowDatabaseError.openFailed("The database and its companion files must be regular files owned by the current user, with no additional hard links.")
            }
            if (info.st_mode & 0o7777) != 0o600 {
                // Opening and closing a second descriptor could drop this process's SQLite locks.
                guard fchmodat(AT_FDCWD, path, 0o600, AT_SYMLINK_NOFOLLOW) == 0 || errno == ENOENT else {
                    throw FlowDatabaseError.openFailed("Could not restrict access to the database or a companion file.")
                }
            }
        }
    }

    private static func configureAndMigrate(
        db: OpaquePointer, isFileBacked: Bool, payloadKey: SymmetricKey?, keyStore: (any FlowPayloadKeyStoring)?,
        requireManagedProtection: Bool
    ) throws -> SymmetricKey? {
        try exec(db: db, sql: "PRAGMA foreign_keys = ON;")
        if isFileBacked {
            try exec(db: db, sql: "PRAGMA journal_mode = WAL;")
            try exec(db: db, sql: "PRAGMA synchronous = NORMAL;")
        }
        try exec(db: db, sql: "BEGIN IMMEDIATE;")
        do {
            let key = try configurePayloadProtection(
                db: db, explicitKey: payloadKey, keyStore: keyStore, requireManagedProtection: requireManagedProtection
            )
            try migrateSchema(db: db, protectsPayloads: key != nil)
            try exec(db: db, sql: "COMMIT;")
            return key
        } catch {
            try? exec(db: db, sql: "ROLLBACK;")
            throw error
        }
    }

    private static func migrateSchema(db: OpaquePointer, protectsPayloads: Bool) throws {
        var stmt: OpaquePointer?
        var version: Int32 = 0
        if sqlite3_prepare_v2(db, "PRAGMA user_version;", -1, &stmt, nil) == SQLITE_OK, let stmt {
            defer { sqlite3_finalize(stmt) }
            if sqlite3_step(stmt) == SQLITE_ROW {
                version = sqlite3_column_int(stmt, 0)
            }
        }
        if version < 1 {
            let schema = """
            CREATE TABLE IF NOT EXISTS http_flows (
                id TEXT PRIMARY KEY,
                started_at REAL NOT NULL,
                duration_ms REAL NOT NULL,
                method TEXT NOT NULL,
                scheme TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                path TEXT NOT NULL,
                http_version TEXT NOT NULL,
                client_address TEXT,
                server_address TEXT,
                request_headers_json TEXT NOT NULL,
                request_body BLOB NOT NULL,
                status_code INTEGER,
                reason_phrase TEXT,
                response_headers_json TEXT NOT NULL,
                response_body BLOB NOT NULL,
                tls_state_json TEXT NOT NULL,
                is_websocket INTEGER NOT NULL DEFAULT 0,
                is_decrypted INTEGER NOT NULL DEFAULT 0,
                tags_json TEXT NOT NULL,
                note TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_http_flows_started_at ON http_flows(started_at DESC);
            CREATE INDEX IF NOT EXISTS idx_http_flows_host ON http_flows(host);
            CREATE INDEX IF NOT EXISTS idx_http_flows_status ON http_flows(status_code);
            CREATE TABLE IF NOT EXISTS websocket_frames (
                id TEXT PRIMARY KEY,
                flow_id TEXT NOT NULL REFERENCES http_flows(id) ON DELETE CASCADE,
                direction TEXT NOT NULL,
                opcode TEXT NOT NULL,
                payload_preview TEXT NOT NULL,
                byte_count INTEGER NOT NULL,
                timestamp REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_ws_frames_flow_id ON websocket_frames(flow_id, timestamp ASC);
            """
            try exec(db: db, sql: schema)
        }
        if version < 2 {
            try exec(db: db, sql: "ALTER TABLE http_flows ADD COLUMN protected_request_target BLOB;")
            if protectsPayloads {
                try exec(db: db, sql: """
                    CREATE TRIGGER require_protected_request_target_insert
                    BEFORE INSERT ON http_flows
                    WHEN typeof(NEW.protected_request_target) != 'blob'
                         OR instr(NEW.path, '?') != 0 OR instr(NEW.path, '#') != 0
                    BEGIN
                        SELECT RAISE(ABORT, 'Encrypted request target required');
                    END;
                    CREATE TRIGGER require_protected_request_target_update
                    BEFORE UPDATE OF path, protected_request_target ON http_flows
                    WHEN typeof(NEW.protected_request_target) != 'blob'
                         OR NEW.protected_request_target IS OLD.protected_request_target
                         OR instr(NEW.path, '?') != 0 OR instr(NEW.path, '#') != 0
                    BEGIN
                        SELECT RAISE(ABORT, 'Encrypted request target required');
                    END;
                    """)
            }
        }
        if version < 3 {
            try exec(db: db, sql: """
                CREATE TABLE IF NOT EXISTS flow_retention (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    days INTEGER NOT NULL CHECK (days BETWEEN 1 AND 3650),
                    automatic_cleanup INTEGER NOT NULL CHECK (automatic_cleanup IN (0, 1)),
                    last_run REAL
                );
                """)
        }
        if version < 4 {
            if protectsPayloads {
                for operation in ["INSERT", "UPDATE"] {
                    try exec(db: db, sql: """
                        CREATE TRIGGER IF NOT EXISTS require_protected_metadata_\(operation)
                        BEFORE \(operation) ON http_flows
                        WHEN typeof(NEW.tls_state_json) != 'blob' OR typeof(NEW.tags_json) != 'blob'
                             OR typeof(NEW.reason_phrase) NOT IN ('blob', 'null')
                             OR typeof(NEW.note) NOT IN ('blob', 'null')
                        BEGIN
                            SELECT RAISE(ABORT, 'Encrypted flow metadata required');
                        END;
                        """)
                }
            }
            try exec(db: db, sql: "PRAGMA user_version = \(currentSchemaVersion);")
        }
        try exec(db: db, sql: """
            CREATE TABLE IF NOT EXISTS tool_results (
                id TEXT PRIMARY KEY,
                flow TEXT UNIQUE REFERENCES http_flows(id) ON DELETE CASCADE,
                payload BLOB NOT NULL
            );
            CREATE TRIGGER IF NOT EXISTS invalidate_scan AFTER UPDATE ON http_flows
            BEGIN DELETE FROM tool_results WHERE flow = OLD.id; END;
            """)
    }

    private func readFlowRow(stmt: OpaquePointer, db: OpaquePointer) throws -> HTTPFlow {
        let id = columnText(stmt, 0)
        let startedAt = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 1))
        let durationMs = sqlite3_column_double(stmt, 2)
        let method = columnText(stmt, 3)
        let scheme = columnText(stmt, 4)
        let host = columnText(stmt, 5)
        let port = Int(sqlite3_column_int(stmt, 6))
        let path: String
        if sqlite3_column_type(stmt, 20) != SQLITE_NULL {
            guard payloadKey != nil else {
                throw FlowDatabaseError.payloadProtection("The request target requires the database key.")
            }
            path = try readProtectedText(stmt, 20, domain: ["flow", id, "requestTarget"])
        } else {
            path = columnText(stmt, 7)
        }
        let httpVersion = columnText(stmt, 8)
        let clientAddress = columnOptionalText(stmt, 9)
        let serverAddress = columnOptionalText(stmt, 10)
        let reqHeaders: [HTTPHeader] = try decodeJSON(readProtectedText(stmt, 11, domain: ["flow", id, "requestHeaders"]))
        let reqBody = try unprotect(columnBlob(stmt, 12), domain: ["flow", id, "requestBody"])
        let statusCode: Int? = sqlite3_column_type(stmt, 13) == SQLITE_NULL ? nil : Int(sqlite3_column_int(stmt, 13))
        // Legacy encrypted databases stored these columns as TEXT. Never retry failed BLOB decryption as text.
        func readMetadata(_ row: OpaquePointer, _ index: Int32, field: String) throws -> String? {
            switch sqlite3_column_type(row, index) {
            case SQLITE_NULL: return nil
            case SQLITE_TEXT: return columnText(row, index)
            case SQLITE_BLOB where payloadKey != nil:
                return try readProtectedText(row, index, domain: ["flow", id, field])
            default: throw FlowDatabaseError.payloadProtection("Invalid flow metadata storage type.")
            }
        }
        let reasonPhrase = try readMetadata(stmt, 14, field: "reasonPhrase")
        let resHeaders: [HTTPHeader] = try decodeJSON(readProtectedText(stmt, 15, domain: ["flow", id, "responseHeaders"]))
        let resBody = try unprotect(columnBlob(stmt, 16), domain: ["flow", id, "responseBody"])
        let tlsState: TLSInspectionState = try decodeJSON(readMetadata(stmt, 17, field: "tlsState") ?? "")
        let tags: [String] = try decodeJSON(readMetadata(stmt, 18, field: "tags") ?? "")
        let note = try readMetadata(stmt, 19, field: "note")
        let frames = try fetchWebSocketFrames(flowID: id, db: db)

        return HTTPFlow(
            id: id,
            startedAt: startedAt,
            durationMs: durationMs,
            method: method,
            scheme: scheme,
            host: host,
            port: port,
            path: path,
            httpVersion: httpVersion,
            clientAddress: clientAddress,
            serverAddress: serverAddress,
            requestHeaders: reqHeaders,
            requestBody: reqBody,
            statusCode: statusCode,
            reasonPhrase: reasonPhrase,
            responseHeaders: resHeaders,
            responseBody: resBody,
            tlsState: tlsState,
            webSocketFrames: frames,
            tags: tags,
            note: note
        )
    }

    private func fetchWebSocketFrames(flowID: String, db: OpaquePointer) throws -> [WebSocketFrameRecord] {
        let sql = """
        SELECT id, flow_id, direction, opcode, payload_preview, byte_count, timestamp
        FROM websocket_frames WHERE flow_id = ? ORDER BY timestamp ASC;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw FlowDatabaseError.prepareFailed(Self.lastError(db))
        }
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, 1, flowID)

        var frames: [WebSocketFrameRecord] = []
        while true {
            let result = sqlite3_step(stmt)
            if result == SQLITE_DONE { return frames }
            guard result == SQLITE_ROW else { throw FlowDatabaseError.stepFailed(Self.lastError(db)) }
            frames.append(WebSocketFrameRecord(
                id: columnText(stmt, 0),
                flowID: columnText(stmt, 1),
                direction: WebSocketDirection(rawValue: columnText(stmt, 2)) ?? .clientToServer,
                opcode: WebSocketOpcode(rawValue: columnText(stmt, 3)) ?? .unknown,
                payloadPreview: try readProtectedText(stmt, 4, domain: ["websocket", flowID, columnText(stmt, 0)]),
                byteCount: Int(sqlite3_column_int(stmt, 5)),
                timestamp: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 6))
            ))
        }
    }

    private func currentDatabaseBytes(db: OpaquePointer) throws -> Int64 {
        if let fileURL {
            let mainSize = (try? FileManager.default.attributesOfItem(atPath: fileURL.path)[.size] as? Int64) ?? 0
            let walPath = fileURL.path + "-wal"
            let walSize = (try? FileManager.default.attributesOfItem(atPath: walPath)[.size] as? Int64) ?? 0
            return mainSize + walSize
        }
        let pageCount = Int64(try scalarInt(db: db, sql: "PRAGMA page_count;"))
        let pageSize = Int64(try scalarInt(db: db, sql: "PRAGMA page_size;"))
        return pageCount * pageSize
    }

    private func scalarInt(db: OpaquePointer, sql: String) throws -> Int {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw FlowDatabaseError.prepareFailed(Self.lastError(db))
        }
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_step(stmt) == SQLITE_ROW else { throw FlowDatabaseError.stepFailed(Self.lastError(db)) }
        return Int(sqlite3_column_int64(stmt, 0))
    }

    private func applyWriteCapacity(to db: OpaquePointer) throws {
        let pageSize = try scalarInt(db: db, sql: "PRAGMA page_size;")
        guard pageSize > 0 else { throw FlowDatabaseError.executeFailed("Could not read SQLite page size.") }
        let budget = maxBytes / Int64(pageSize)
        let applied = try scalarInt(db: db, sql: "PRAGMA max_page_count = \(budget);")
        guard applied > 0 else { throw FlowDatabaseError.executeFailed("Could not set SQLite page limit.") }
        // SQLite cannot lower the limit below the current page count of an existing database.
        guard Int64(applied) <= budget else { throw FlowDatabaseError.storageFull }
    }

    private static func finishWrite(_ statement: OpaquePointer, db: OpaquePointer) throws {
        let code = sqlite3_step(statement)
        if code == SQLITE_FULL { throw FlowDatabaseError.storageFull }
        guard code == SQLITE_DONE else { throw FlowDatabaseError.stepFailed(lastError(db)) }
    }

    private static func exec(db: OpaquePointer, sql: String) throws {
        var errorMessage: UnsafeMutablePointer<CChar>?
        let code = sqlite3_exec(db, sql, nil, nil, &errorMessage)
        if code != SQLITE_OK {
            let msg = errorMessage.map { String(cString: $0) } ?? lastError(db)
            sqlite3_free(errorMessage)
            if code == SQLITE_FULL { throw FlowDatabaseError.storageFull }
            throw FlowDatabaseError.executeFailed(msg)
        }
    }

    private static func lastError(_ db: OpaquePointer) -> String {
        String(cString: sqlite3_errmsg(db))
    }

    private func encodeJSON<T: Encodable>(_ value: T) throws -> String {
        let data = try encoder.encode(value)
        return String(decoding: data, as: UTF8.self)
    }

    private func decodeJSON<T: Decodable>(_ text: String) throws -> T {
        guard let data = text.data(using: .utf8) else {
            throw FlowDatabaseError.corruptRecord("Invalid UTF-8 JSON")
        }
        return try decoder.decode(T.self, from: data)
    }

    private func bindText(_ stmt: OpaquePointer, _ index: Int32, _ value: String) {
        sqlite3_bind_text(stmt, index, value, -1, Self.transientDestructor)
    }

    private func bindOptionalText(_ stmt: OpaquePointer, _ index: Int32, _ value: String?) {
        if let value {
            bindText(stmt, index, value)
        } else {
            sqlite3_bind_null(stmt, index)
        }
    }

    private func bindBlob(_ stmt: OpaquePointer, _ index: Int32, _ data: Data) {
        if data.isEmpty {
            sqlite3_bind_zeroblob(stmt, index, 0)
        } else {
            _ = data.withUnsafeBytes { raw in
                sqlite3_bind_blob(stmt, index, raw.baseAddress, Int32(data.count), Self.transientDestructor)
            }
        }
    }

    private func columnText(_ stmt: OpaquePointer, _ index: Int32) -> String {
        guard let pointer = sqlite3_column_text(stmt, index) else { return "" }
        return String(cString: pointer)
    }

    private func columnOptionalText(_ stmt: OpaquePointer, _ index: Int32) -> String? {
        guard sqlite3_column_type(stmt, index) != SQLITE_NULL,
              let pointer = sqlite3_column_text(stmt, index) else { return nil }
        return String(cString: pointer)
    }

    private func columnBlob(_ stmt: OpaquePointer, _ index: Int32) -> Data {
        guard let pointer = sqlite3_column_blob(stmt, index) else { return Data() }
        let count = Int(sqlite3_column_bytes(stmt, index))
        guard count > 0 else { return Data() }
        return Data(bytes: pointer, count: count)
    }
}

// A single SQLite cursor pins one read snapshot. Never fetch headers, bodies or frames.
extension FlowDatabase {
    public func dashboard(base: DashboardMetricsSnapshot, from: Date?, through: Date?,
                          baselines: Set<String>, evidence: Set<String> = []) throws -> DashboardHistory {
        let db = connection.pointer
        try Task.checkCancellation()
        let key = DashboardKey(changes: sqlite3_total_changes64(db),
                               version: try scalarInt(db: db, sql: "PRAGMA data_version"),
                               from: from, through: through, device: base.selectedDevice, evidence: evidence)
        if let (previous, aggregate) = lastDashboard, previous == key {
            var current = aggregate
            current.snapshot = base
            #if NETWORKISPR_VERIFICATION
            current.reusedAggregate = true
            #endif
            current.finish(baselines)
            return current
        }
        let sql = """
        SELECT id,started_at,coalesce(nullif(client_address,''),'unknown'),host,scheme,http_version,
               is_websocket,status_code,tls_state_json,length(request_body),length(response_body),
               (SELECT count(*) FROM http_flows),(SELECT min(started_at) FROM http_flows),
               (SELECT max(started_at) FROM http_flows)
        FROM http_flows WHERE started_at BETWEEN ? AND ? ORDER BY started_at DESC
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            throw FlowDatabaseError.prepareFailed(Self.lastError(db))
        }
        defer { sqlite3_finalize(stmt) }
        let low = from?.timeIntervalSince1970 ?? -Double.greatestFiniteMagnitude
        let high = through?.timeIntervalSince1970 ?? Double.greatestFiniteMagnitude
        sqlite3_bind_double(stmt, 1, low)
        sqlite3_bind_double(stmt, 2, high)
        var history = DashboardHistory(snapshot: base, encrypted: payloadKey != nil)
        let overhead = payloadKey == nil ? 0 : 28
        var rows = 0
        while true {
            if rows % 128 == 0 { try Task.checkCancellation() }
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE { break }
            guard rc == SQLITE_ROW else { throw FlowDatabaseError.stepFailed(Self.lastError(db)) }
            if rows == 0 {
                history.bounds(stmt, offset: 11)
                history.setWindow(from: from, through: through)
            }
            rows += 1
            let client = columnText(stmt, 2)
            history.clients.insert(client)
            if let filter = base.selectedDevice, client != filter { continue }
            let id = columnText(stmt, 0)
            let upload = Int(sqlite3_column_int64(stmt, 9)) - overhead
            let download = Int(sqlite3_column_int64(stmt, 10)) - overhead
            guard upload >= 0, download >= 0, sqlite3_column_type(stmt,9) == SQLITE_INTEGER,
                  sqlite3_column_type(stmt,10) == SQLITE_INTEGER else {
                throw FlowDatabaseError.corruptRecord("Invalid HTTP body length")
            }
            let tls: TLSInspectionState = try decodeJSON(readProtectedText(stmt, 8, domain: ["flow", id, "tlsState"]))
            let kind: DashboardHTTPProtocolKind
            if sqlite3_column_int(stmt, 6) != 0 { kind = .webSocket }
            else if columnText(stmt,5).contains("2") { kind = .http2 }
            else if columnText(stmt,4).lowercased() == "https" { kind = .otherHTTPS }
            else { kind = .otherHTTP }
            history.add(id: id, client: client, host: columnText(stmt,3), kind: kind,
                        date: Date(timeIntervalSince1970: sqlite3_column_double(stmt,1)),
                        status: Int(sqlite3_column_int(stmt,7)), tls: tls, upload: upload,
                        download: download, candidate: evidence.contains(id))
        }
        if rows == 0 {
            var bounds: OpaquePointer?
            guard sqlite3_prepare_v2(db, "SELECT count(*),min(started_at),max(started_at) FROM http_flows", -1, &bounds, nil) == SQLITE_OK else {
                throw FlowDatabaseError.prepareFailed(Self.lastError(db))
            }
            defer { sqlite3_finalize(bounds) }
            guard sqlite3_step(bounds) == SQLITE_ROW else { throw FlowDatabaseError.stepFailed(Self.lastError(db)) }
            history.bounds(bounds, offset: 0)
        }
        lastDashboard = (key, history)
        history.finish(baselines)
        return history
    }
}

public struct DashboardHistory: Sendable {
    #if NETWORKISPR_VERIFICATION
    public fileprivate(set) var reusedAggregate = false
    #endif
    public fileprivate(set) var snapshot: DashboardMetricsSnapshot
    public let encrypted: Bool
    public fileprivate(set) var first: Date?, last: Date?
    public fileprivate(set) var sent = 0, received = 0, total = 0, errors = 0
    public fileprivate(set) var protocolBytes: [String:Int] = [:]
    public fileprivate(set) var volume: [Date:Int] = [:], failures: [Date:Int] = [:], anomalies: [Date:Int] = [:]
    public fileprivate(set) var matches = Set<String>()
    fileprivate var clients = Set<String>()
    fileprivate var hosts: [String:(count:Int,bytes:Int)] = [:]
    fileprivate var devices: [String:(count:Int,bytes:Int,tls:Int,last:Date)] = [:]
    fileprivate var protocols: [DashboardHTTPProtocolKind:Int] = [:]
    fileprivate var groups: [DashboardHTTPStatusGroup:Int] = [:]
    fileprivate var pins = Set<String>()
    fileprivate var events: [DashboardEventItem] = []
    fileprivate var count = 0, origin = Date(), step = 1.0
    public var destinations: Int { hosts.count }
    public var topBytes: [DashboardHostRank] {
        hosts.sorted { $0.value.bytes == $1.value.bytes ? $0.key < $1.key : $0.value.bytes > $1.value.bytes }
            .prefix(8).map { DashboardHostRank(host: $0.key, flowCount: $0.value.count, totalBytes: $0.value.bytes) }
    }

    fileprivate mutating func bounds(_ stmt: OpaquePointer?, offset: Int32) {
        total = Int(sqlite3_column_int64(stmt,offset))
        if total > 0 {
            first = Date(timeIntervalSince1970: sqlite3_column_double(stmt,offset+1))
            last = Date(timeIntervalSince1970: sqlite3_column_double(stmt,offset+2))
        }
    }

    fileprivate mutating func setWindow(from: Date?, through: Date?) {
        origin = from ?? first ?? snapshot.generatedAt
        step = max(1, ceil((through ?? last ?? origin).timeIntervalSince(origin) / 90))
    }

    fileprivate mutating func add(id: String, client: String, host: String, kind: DashboardHTTPProtocolKind,
                                  date: Date, status: Int, tls: TLSInspectionState, upload: Int, download: Int, candidate: Bool) {
        let bytes = upload + download
        count += 1
        sent += upload
        received += download
        protocols[kind,default:0] += 1
        protocolBytes[kind.rawValue,default:0] += bytes
        let bucket = origin.addingTimeInterval(floor(date.timeIntervalSince(origin)/step)*step)
        volume[bucket,default:0] += bytes
        if candidate { matches.insert(id); anomalies[bucket,default:0] += 1 }
        var d = devices[client] ?? (0,0,0,date)
        d.count += 1
        d.bytes += bytes
        let group: DashboardHTTPStatusGroup
        if case .failed(let reason) = tls {
            group = .tlsFailed
            d.tls += 1
            if TLSPinningDetector.pinningIndicators.contains(where: { reason.lowercased().contains($0.keyword) }) { pins.insert(host) }
            if events.count < 20 {
                events.append(.init(id: "tls-"+id, timestamp: date, source: .tlsFailure, severity: .warning,
                                    title: "TLS Failure: "+host, detail: reason, targetFlowID: id))
            }
        } else {
            switch status / 100 {
            case 2: group = .success2xx
            case 3: group = .redirect3xx
            case 4: group = .clientError4xx
            case 5: group = .serverError5xx
            default: group = .pendingOrOther
            }
        }
        groups[group,default:0] += 1
        let error = group == .clientError4xx || group == .serverError5xx
        failures[bucket,default:0] += error ? 1 : 0
        if error { errors += 1 }
        devices[client] = d
        let h = hosts[host] ?? (0,0)
        hosts[host] = (h.count+1,h.bytes+bytes)
    }

    fileprivate mutating func finish(_ baselines: Set<String>) {
        let s = snapshot
        let ranks = hosts.map { DashboardHostRank(host: $0.key, flowCount: $0.value.count, totalBytes: $0.value.bytes) }
            .sorted { a,b in a.flowCount == b.flowCount ? a.host < b.host : a.flowCount > b.flowCount }
        let summaries = devices.map { DashboardDeviceSummary(deviceID: $0.key, flowCount: $0.value.count,
            totalBytes: $0.value.bytes, tlsFailureCount: $0.value.tls,
            hasBaseline: baselines.contains($0.key) || baselines.contains("ALL"), lastSeenAt: $0.value.last) }
        snapshot = DashboardMetricsSnapshot(generatedAt: s.generatedAt, timeRange: s.timeRange,
            selectedDevice: s.selectedDevice, availableDevices: clients.sorted(), totalLoadedFlowCount: total,
            filteredFlowCount: count, totalObservedBytes: sent+received, tlsFailureCount: groups[.tlsFailed,default:0],
            pinningSuspectCount: pins.count, activeRuleCount: s.activeRuleCount, faultSimulationActive: s.faultSimulationActive,
            httpProtocolSlices: DashboardHTTPProtocolKind.allCases.map { .init(kind: $0,count: protocols[$0,default:0]) },
            httpStatusBuckets: DashboardHTTPStatusGroup.allCases.map { .init(group: $0,count: groups[$0,default:0]) },
            topHosts: Array(ranks.prefix(6)), packetBreakdown: s.packetBreakdown,
            devices: summaries.sorted { $0.flowCount > $1.flowCount },
            recentEvents: Array((events+s.recentEvents).sorted { $0.timestamp > $1.timestamp }.prefix(20)))
    }
}

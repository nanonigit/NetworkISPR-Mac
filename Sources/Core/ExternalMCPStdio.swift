import CryptoKit
import Darwin
import Foundation

public struct MCPLaunchSettings: Codable, Sendable {
    public let arguments: [String]
    public let environment: [String: String]

    public init(arguments: [String], environment: [String: String]) {
        self.arguments = arguments
        self.environment = environment
    }

    private static var store: KeychainSecretStore {
        KeychainSecretStore(service: "com.nanonigit.NetworkISPRMac.externalMCP")
    }

    private static func account(_ server: ExternalMCPServerConfig) -> String {
        let identity = server.id + "\n" + server.command
        return SHA256.hash(data: Data(identity.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    public func save(for server: ExternalMCPServerConfig) throws {
        let secret = String(decoding: try JSONEncoder().encode(self), as: UTF8.self)
        try Self.store.save(secret: secret, account: Self.account(server))
    }

    public static func remove(for server: ExternalMCPServerConfig) throws {
        try store.delete(account: account(server))
    }

    static func load(for server: ExternalMCPServerConfig) throws -> Self {
        guard server.hasLaunchSettings == true else {
            return Self(arguments: server.arguments, environment: [:])
        }
        guard let value = store.load(account: account(server)) else {
            throw ExternalMCPError.executionFailed("Keychain settings unavailable")
        }
        return try JSONDecoder().decode(Self.self, from: Data(value.utf8))
    }
}

public struct ExternalMCPTool: Decodable, Sendable, Identifiable {
    public let name: String
    public let description: String?
    public var id: String { name }
}

actor ExternalMCPStdio: ExternalMCPTransport {
    private var process: Process?
    private var input: FileHandle?
    private var output: FileHandle?
    private var buffer = Data()
    private var launchingServer: ExternalMCPServerConfig?
    private var connectedServer: ExternalMCPServerConfig?
    private var environmentValues: [String] = []
    private var serial = 0
    private var busy = false
    private let securityPolicy: SecurityPolicyEngine?
    private var nextPolicyCheck = ContinuousClock.now
    private let timeout: Duration
    private let maxFrame = 8 * 1024 * 1024

    init(timeout: Duration = .seconds(20), securityPolicy: SecurityPolicyEngine? = nil) {
        self.securityPolicy = securityPolicy
        self.timeout = timeout
    }

    deinit {
        if let process, process.isRunning { process.terminate() }
    }

    func disconnect() {
        launchingServer = nil
        connectedServer = nil
        try? input?.close()
        try? output?.close()
        input = nil
        output = nil
        buffer.removeAll()
        environmentValues.removeAll()
        if let child = process, child.isRunning {
            child.terminate()
            Task.detached {
                try? await Task.sleep(for: .seconds(1))
                if child.isRunning { kill(child.processIdentifier, SIGKILL) }
            }
        }
        process = nil
    }

    func isConnected(to server: ExternalMCPServerConfig) -> Bool {
        connectedServer == server && process?.isRunning == true
    }

    func connect(_ server: ExternalMCPServerConfig, settings: MCPLaunchSettings) async throws -> [ExternalMCPTool] {
        guard !busy else { throw ExternalMCPError.executionFailed("Busy") }
        busy = true
        defer { busy = false }
        disconnect()
        try Task.checkCancellation()
        let child = Process()
        let incoming = Pipe()
        let outgoing = Pipe()
        child.executableURL = URL(fileURLWithPath: server.command)
        child.arguments = settings.arguments
        var environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin",
                           "HOME": NSHomeDirectory(), "LANG": "en_US.UTF-8"]
        environment.merge(settings.environment) { _, value in value }
        child.environment = environment
        environmentValues = settings.environment.values.filter { !$0.isEmpty }.sorted { $0.count > $1.count }
        child.standardInput = incoming
        child.standardOutput = outgoing
        child.standardError = FileHandle.nullDevice
        do {
            launchingServer = server
            try await verifyAccess()
            try child.run()
            process = child
            input = incoming.fileHandleForWriting
            output = outgoing.fileHandleForReading
            guard fcntl(incoming.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1) == 0 else {
                throw ExternalMCPError.executionFailed("Pipe setup failed")
            }
            for handle in [incoming.fileHandleForWriting, outgoing.fileHandleForReading] {
                let fd = handle.fileDescriptor
                guard fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) == 0 else {
                    throw ExternalMCPError.executionFailed("Pipe setup failed")
                }
            }
            let deadline = ContinuousClock.now + timeout
            let hello = try await request("initialize", params: [
                "protocolVersion": MCPServer.protocolVersion, "capabilities": [:] as [String: String],
                "clientInfo": ["name": "NetworkISPR", "version": "1.0"]
            ], deadline: deadline)
            guard let version = hello["protocolVersion"] as? String,
                  [MCPServer.protocolVersion, "2025-03-26", "2025-06-18", "2025-11-25"].contains(version),
                  let capabilities = hello["capabilities"] as? [String: Any], capabilities["tools"] != nil else {
                throw ExternalMCPError.executionFailed("Unsupported MCP server or missing tools capability")
            }
            try await send(["jsonrpc": "2.0", "method": "notifications/initialized"], deadline: deadline)
            var tools: [ExternalMCPTool] = []
            var cursor: String?
            var seen = Set<String>()
            repeat {
                let page = try await request("tools/list", params: cursor.map { ["cursor": $0] } ?? [:], deadline: deadline)
                guard let entries = page["tools"] as? [[String: Any]] else {
                    throw ExternalMCPError.executionFailed("Invalid tool list")
                }
                tools += try JSONDecoder().decode([ExternalMCPTool].self, from: JSONSerialization.data(withJSONObject: entries))
                cursor = page["nextCursor"] as? String
                if let cursor, !seen.insert(cursor).inserted {
                    throw ExternalMCPError.executionFailed("Repeated list cursor")
                }
            } while cursor != nil
            guard Set(tools.map(\.name)).count == tools.count else {
                throw ExternalMCPError.executionFailed("Duplicate tool name")
            }
            launchingServer = nil
            connectedServer = server
            return tools
        } catch {
            disconnect()
            throw error
        }
    }

    func callTool(server: ExternalMCPServerConfig, toolName: String, argumentsJSON: String) async throws -> String {
        guard !busy, isConnected(to: server) else { throw ExternalMCPError.executionFailed("Disconnected or busy") }
        busy = true
        defer { busy = false }
        do {
            let args = try JSONSerialization.jsonObject(with: Data(argumentsJSON.utf8))
            let result = try await request("tools/call", params: ["name": toolName, "arguments": args],
                                           deadline: .now + timeout)
            guard let blocks = result["content"] as? [[String: Any]],
                  blocks.allSatisfy({ block in
                      guard let type = block["type"] as? String, !type.isEmpty else { return false }
                      return type != "text" || block["text"] is String
                  }), result["isError"] == nil || result["isError"] is Bool else {
                throw ExternalMCPError.executionFailed("Invalid tool response")
            }
            let data = try JSONSerialization.data(withJSONObject: redact(result), options: [.prettyPrinted, .sortedKeys])
            return String(decoding: data, as: UTF8.self)
        } catch {
            disconnect()
            throw error
        }
    }

    private func redact(_ value: Any) -> Any {
        guard !environmentValues.isEmpty else { return value }
        if let fields = value as? [String: Any] { return fields.mapValues(redact) }
        if let items = value as? [Any] { return items.map(redact) }
        guard var text = value as? String else { return value }
        for secret in environmentValues {
            text = text.replacingOccurrences(of: secret, with: SensitiveDataMasker.redactedPlaceholder)
        }
        return text
    }

    private func verifyAccess() async throws {
        guard let securityPolicy else { return }
        guard let server = launchingServer ?? connectedServer else { throw CancellationError() }
        let snapshot = await securityPolicy.snapshot()
        try Task.checkCancellation()
        guard launchingServer == server || connectedServer == server else { throw CancellationError() }
        guard snapshot.configurationIssue == nil else { throw SecurityPolicyError.configurationUnreadable }
        guard server.isRegistered(in: snapshot) else { throw ExternalMCPError.registrationChanged }
        guard snapshot.disposition(for: .externalMCPCall) != .deny else {
            throw SecurityPolicyError.operationDenied(operation: .externalMCPCall, scope: ExternalMCPClient.connectionScope(server))
        }
        nextPolicyCheck = .now + .milliseconds(250)
    }

    private func check(_ deadline: ContinuousClock.Instant) async throws {
        try Task.checkCancellation()
        guard ContinuousClock.now < deadline else { throw ExternalMCPError.executionFailed("Timeout") }
        guard process != nil else { throw CancellationError() }
        if ContinuousClock.now >= nextPolicyCheck { try await verifyAccess() }
    }

    private func send(_ object: [String: Any], deadline: ContinuousClock.Instant) async throws {
        var data = try JSONSerialization.data(withJSONObject: object)
        data.append(10)
        var offset = 0
        while offset < data.count {
            try await check(deadline)
            guard let input else { throw CancellationError() }
            let count = data.withUnsafeBytes { bytes in
                Darwin.write(input.fileDescriptor, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
            }
            if count > 0 { offset += count }
            else if errno == EAGAIN || errno == EINTR { try await Task.sleep(for: .milliseconds(10)) }
            else { throw ExternalMCPError.executionFailed("Server input closed") }
        }
    }

    private func request(_ method: String, params: [String: Any], deadline: ContinuousClock.Instant) async throws -> [String: Any] {
        serial += 1
        let id = serial
        try await send(["jsonrpc": "2.0", "id": id, "method": method, "params": params], deadline: deadline)
        var bytes = [UInt8](repeating: 0, count: 16384)
        while true {
            try await check(deadline)
            if let end = buffer.firstIndex(of: 10) {
                let line = buffer.prefix(upTo: end)
                buffer.removeSubrange(...end)
                guard let frame = try JSONSerialization.jsonObject(with: line) as? [String: Any],
                      frame["jsonrpc"] as? String == "2.0" else {
                    throw ExternalMCPError.executionFailed("Invalid JSON-RPC response")
                }
                if let request = frame["method"] as? String {
                    if let remoteID = frame["id"] {
                        var reply: [String: Any] = ["jsonrpc": "2.0", "id": remoteID]
                        if request == "ping" { reply["result"] = [:] as [String: String] }
                        else { reply["error"] = ["code": -32601, "message": "Unsupported method"] }
                        try await send(reply, deadline: deadline)
                    }
                    continue
                }
                guard frame["error"] == nil, frame["id"] as? Int == id, let result = frame["result"] as? [String: Any] else {
                    throw ExternalMCPError.executionFailed("Invalid response or JSON-RPC error (\(method))")
                }
                try await verifyAccess()
                return result
            }
            guard let output else { throw CancellationError() }
            let count = Darwin.read(output.fileDescriptor, &bytes, bytes.count)
            if count > 0 {
                buffer.append(contentsOf: bytes.prefix(count))
                guard buffer.count <= maxFrame else { throw ExternalMCPError.executionFailed("Response exceeds 8 MiB") }
            } else if count < 0 && (errno == EAGAIN || errno == EINTR) {
                try await Task.sleep(for: .milliseconds(10))
            } else {
                throw ExternalMCPError.executionFailed("Server disconnected")
            }
        }
    }
}

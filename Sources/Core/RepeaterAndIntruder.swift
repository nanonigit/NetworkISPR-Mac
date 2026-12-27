import Foundation

public struct HTTPExecutionRequest: Codable, Sendable, Equatable {
    public var method: String
    public var urlString: String
    public var headers: [HTTPHeader]
    public var body: Data

    public init(method: String = "GET", urlString: String, headers: [HTTPHeader] = [], body: Data = Data()) {
        self.method = method.uppercased()
        self.urlString = urlString
        self.headers = headers
        self.body = body
    }

    public static func from(flow: HTTPFlow) -> HTTPExecutionRequest {
        HTTPExecutionRequest(
            method: flow.method,
            urlString: flow.urlString,
            headers: flow.requestHeaders,
            body: flow.requestBody
        )
    }
}

public struct HTTPExecutionResponse: Codable, Sendable, Equatable {
    public let statusCode: Int
    public let headers: [HTTPHeader]
    public let body: Data
    public let durationMs: Double

    public init(statusCode: Int, headers: [HTTPHeader], body: Data, durationMs: Double) {
        self.statusCode = statusCode
        self.headers = headers
        self.body = body
        self.durationMs = durationMs
    }

    public var bodyPreview: String {
        if body.isEmpty { return "" }
        if let text = String(data: body.prefix(65_536), encoding: .utf8) {
            return text
        }
        return "<binary \(body.count) bytes>"
    }
}

public protocol HTTPTransport: Sendable {
    func send(_ request: HTTPExecutionRequest) async throws -> HTTPExecutionResponse
}

public enum HTTPTransportError: Error, LocalizedError, Sendable {
    case invalidURL(String)
    case nonHTTPResponse
    case streamLimitExceeded
    case unauthorizedHost(expected: String, actual: String)

    public var errorDescription: String? { localizedErrorDescription(using: .current) }

    func localizedErrorDescription(using localization: Localization) -> String? {
        switch self {
        case .invalidURL(let url): return localization.format("Invalid URL: %@", url)
        case .nonHTTPResponse: return localization.text("Server did not return an HTTP response.")
        case .streamLimitExceeded: return localization.text("Streaming response exceeded the size limit.")
        case .unauthorizedHost(let expected, let actual):
            return localization.format("Target host '%@' does not match authorized scope '%@'.", actual, expected)
        }
    }
}

public struct URLSessionHTTPTransport: HTTPTransport {
    private let timeoutSeconds: TimeInterval

    public init(timeoutSeconds: TimeInterval = 15) {
        self.timeoutSeconds = timeoutSeconds
    }

    public func send(_ request: HTTPExecutionRequest) async throws -> HTTPExecutionResponse {
        try await NoRedirectHTTPTransport(timeoutSeconds: timeoutSeconds).send(request)
    }
}

private extension SecurityPolicyEngine {
    func requireHTTPTransmission(to host: String) throws {
        try requireAll([
            .init(.activeScan, scope: host),
            .init(.networkIsolation, scope: "HTTP " + host)
        ])
    }
}

public struct ReplayReceipt: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let timestamp: Date
    public let method: String
    public let status: Int?
}

public struct RepeaterHistoryEntry: Identifiable, Sendable, Equatable {
    public let id: String
    public let timestamp: Date
    public let request: HTTPExecutionRequest
    public let response: HTTPExecutionResponse?
    public let errorMessage: String?

    public init(
        id: String = UUID().uuidString,
        timestamp: Date = Date(),
        request: HTTPExecutionRequest,
        response: HTTPExecutionResponse?,
        errorMessage: String?
    ) {
        self.id = id
        self.timestamp = timestamp
        self.request = request
        self.response = response
        self.errorMessage = errorMessage
    }
}

public actor RepeaterService {
    private let transport: HTTPTransport
    private let securityPolicy: SecurityPolicyEngine
    private let maxHistory: Int
    private var entries: [RepeaterHistoryEntry] = []

    public init(
        transport: HTTPTransport = URLSessionHTTPTransport(),
        maxHistory: Int = 200,
        securityPolicy: SecurityPolicyEngine = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)
    ) {
        self.transport = transport
        self.maxHistory = max(1, maxHistory)
        self.securityPolicy = securityPolicy
    }

    public func send(_ request: HTTPExecutionRequest) async -> RepeaterHistoryEntry {
        do {
            guard let host = URL(string: request.urlString)?.host?.lowercased(), !host.isEmpty else {
                throw HTTPTransportError.invalidURL(request.urlString)
            }
            try await securityPolicy.requireHTTPTransmission(to: host)
            let response = try await transport.send(request)
            let entry = RepeaterHistoryEntry(request: request, response: response, errorMessage: nil)
            append(entry)
            return entry
        } catch {
            let entry = RepeaterHistoryEntry(request: request, response: nil, errorMessage: error.localizedDescription)
            append(entry)
            return entry
        }
    }

    public func history() -> [RepeaterHistoryEntry] {
        entries
    }

    public func clearHistory() {
        entries.removeAll()
    }

    private func append(_ entry: RepeaterHistoryEntry) {
        entries.insert(entry, at: 0)
        if entries.count > maxHistory {
            entries.removeLast(entries.count - maxHistory)
        }
    }
}

public struct IntruderConfig: Sendable, Equatable {
    public static let placeholder = "§PAYLOAD§"
    public var authorizedHost: String
    public var template: HTTPExecutionRequest
    public var payloads: [String]
    public var maxRequests: Int
    public var requestsPerSecond: Double

    public init(
        authorizedHost: String,
        template: HTTPExecutionRequest,
        payloads: [String],
        maxRequests: Int = 50,
        requestsPerSecond: Double = 5.0
    ) {
        self.authorizedHost = authorizedHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        self.template = template
        self.payloads = payloads
        self.maxRequests = max(1, min(maxRequests, 500))
        self.requestsPerSecond = max(0.5, min(requestsPerSecond, 50.0))
    }
}

public struct IntruderResultEntry: Identifiable, Sendable, Equatable {
    public let id: String
    public let index: Int
    public let payload: String
    public let statusCode: Int?
    public let responseBytes: Int
    public let durationMs: Double
    public let errorMessage: String?
}

public actor IntruderService {
    private let transport: HTTPTransport
    private let securityPolicy: SecurityPolicyEngine
    private var stopped = false
    private var running = false
    private var results: [IntruderResultEntry] = []

    public init(
        transport: HTTPTransport = URLSessionHTTPTransport(),
        securityPolicy: SecurityPolicyEngine = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)
    ) {
        self.transport = transport
        self.securityPolicy = securityPolicy
    }

    public func isRunning() -> Bool { running }
    public func currentResults() -> [IntruderResultEntry] { results }

    public func emergencyStop() {
        stopped = true
    }

    public func run(config: IntruderConfig) async throws -> [IntruderResultEntry] {
        guard let url = URL(string: config.template.urlString.replacingOccurrences(of: IntruderConfig.placeholder, with: "test")),
              let host = url.host?.lowercased() else {
            throw HTTPTransportError.invalidURL(config.template.urlString)
        }
        guard !config.authorizedHost.isEmpty, host == config.authorizedHost else {
            throw HTTPTransportError.unauthorizedHost(expected: config.authorizedHost, actual: host)
        }
        try await securityPolicy.requireHTTPTransmission(to: host)

        stopped = false
        running = true
        results = []
        defer { running = false }

        let cappedPayloads = Array(config.payloads.prefix(config.maxRequests))
        let delayNs = UInt64((1.0 / config.requestsPerSecond) * 1_000_000_000)

        for (idx, payload) in cappedPayloads.enumerated() {
            if stopped || Task.isCancelled { break }
            let concrete = applyPayload(payload, to: config.template)
            let destination = URL(string: concrete.urlString)
            guard destination?.host?.lowercased() == host, destination?.scheme == url.scheme,
                  destination?.port == url.port else {
                throw HTTPTransportError.unauthorizedHost(expected: host, actual: destination?.host ?? "")
            }
            // Recheck revocation between sends without consuming an approved batch twice.
            let state = await securityPolicy.snapshot()
            guard state.configurationIssue == nil else { throw SecurityPolicyError.configurationUnreadable }
            guard state.disposition(for: .networkIsolation) != .deny else {
                throw SecurityPolicyError.operationDenied(operation: .networkIsolation, scope: "HTTP " + host)
            }
            guard state.disposition(for: .activeScan) != .deny else {
                throw SecurityPolicyError.operationDenied(operation: .activeScan, scope: host)
            }
            if stopped || Task.isCancelled { break }
            do {
                let res = try await transport.send(concrete)
                results.append(IntruderResultEntry(
                    id: UUID().uuidString,
                    index: idx + 1,
                    payload: payload,
                    statusCode: res.statusCode,
                    responseBytes: res.body.count,
                    durationMs: res.durationMs,
                    errorMessage: nil
                ))
            } catch {
                results.append(IntruderResultEntry(
                    id: UUID().uuidString,
                    index: idx + 1,
                    payload: payload,
                    statusCode: nil,
                    responseBytes: 0,
                    durationMs: 0,
                    errorMessage: error.localizedDescription
                ))
            }
            if idx + 1 < cappedPayloads.count && !stopped {
                try? await Task.sleep(nanoseconds: delayNs)
            }
        }
        return results
    }

    private func applyPayload(_ payload: String, to template: HTTPExecutionRequest) -> HTTPExecutionRequest {
        let token = IntruderConfig.placeholder
        let url = template.urlString.replacingOccurrences(of: token, with: payload)
        let headers = template.headers.map {
            HTTPHeader(
                name: $0.name,
                value: $0.value.replacingOccurrences(of: token, with: payload)
            )
        }
        let body: Data
        if let bodyStr = String(data: template.body, encoding: .utf8) {
            body = Data(bodyStr.replacingOccurrences(of: token, with: payload).utf8)
        } else {
            body = template.body
        }
        return HTTPExecutionRequest(method: template.method, urlString: url, headers: headers, body: body)
    }
}

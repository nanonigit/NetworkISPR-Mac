import Foundation

public struct ActiveScanConfig: Codable, Sendable, Equatable {
    /// Disabled by default (G09): must be explicitly enabled by the user.
    public var enabled: Bool
    /// Explicit list of authorized hostnames (exact match, case-insensitive).
    public var approvedHosts: [String]
    /// Maximum total HTTP probes allowed in a single scan run.
    public var maxRequests: Int
    /// Maximum requests per second.
    public var requestsPerSecond: Double
    /// Never automatically follow redirects to prevent out-of-scope leakage.
    public var followRedirects: Bool

    public init(
        enabled: Bool = false,
        approvedHosts: [String] = [],
        maxRequests: Int = 20,
        requestsPerSecond: Double = 2.0,
        followRedirects: Bool = false
    ) {
        self.enabled = enabled
        self.approvedHosts = approvedHosts
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }
        self.maxRequests = max(1, min(maxRequests, 100))
        self.requestsPerSecond = max(0.5, min(requestsPerSecond, 20.0))
        self.followRedirects = false // Enforced safe default: never auto-follow redirects
    }
}

public enum ActiveScanError: Error, LocalizedError, Sendable, Equatable {
    case scannerDisabled
    case invalidTargetURL(String)
    case outOfScope(host: String)

    public var errorDescription: String? { localizedErrorDescription(using: .current) }

    func localizedErrorDescription(using localization: Localization) -> String? {
        switch self {
        case .scannerDisabled:
            return localization.text("Active Scanner is disabled by default. Explicitly enable it and confirm authorized scope first.")
        case .invalidTargetURL(let url):
            return localization.format("Invalid scan target URL: %@", url)
        case .outOfScope(let host):
            return localization.format("Target host '%@' is outside the approved scan scope.", host)
        }
    }
}

public struct ActiveScanFinding: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let targetURL: String
    public let checkName: String
    public let severity: FindingSeverity
    public let detail: String
    public let evidence: String
    public let redirectBlockedOutOfScope: Bool

    public init(
        id: String = UUID().uuidString,
        targetURL: String,
        checkName: String,
        severity: FindingSeverity,
        detail: String,
        evidence: String,
        redirectBlockedOutOfScope: Bool = false
    ) {
        self.id = id
        self.targetURL = targetURL
        self.checkName = checkName
        self.severity = severity
        self.detail = detail
        self.evidence = evidence
        self.redirectBlockedOutOfScope = redirectBlockedOutOfScope
    }
}

public struct ActiveScanSummary: Sendable, Equatable {
    public let targetURL: String
    public let executedRequests: Int
    public let stoppedEarly: Bool
    public let blockedRedirectCount: Int
    public let findings: [ActiveScanFinding]
}

protocol HTTPLineStreamingTransport: HTTPTransport {
    // Return false to close the stream after the final line.
    func streamLines(
        _ request: HTTPExecutionRequest,
        validateStatus: @Sendable (Int, String?) throws -> Void,
        receive: @Sendable (Data) async throws -> Bool
    ) async throws
}

/// URLSession transport that strictly disables automatic HTTP redirect following.
public final class NoRedirectHTTPTransport: NSObject, HTTPLineStreamingTransport, URLSessionTaskDelegate, @unchecked Sendable {
    private let timeoutSeconds: TimeInterval

    public init(timeoutSeconds: TimeInterval = 10) {
        self.timeoutSeconds = timeoutSeconds
    }

    public func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        // Never auto-follow redirects; return the 3xx response directly so scope can be checked.
        completionHandler(nil)
    }

    private func makeRequest(_ request: HTTPExecutionRequest) throws -> URLRequest {
        guard let url = URL(string: request.urlString) else {
            throw HTTPTransportError.invalidURL(request.urlString)
        }
        var urlRequest = URLRequest(url: url, timeoutInterval: timeoutSeconds)
        urlRequest.httpMethod = request.method
        for header in request.headers {
            urlRequest.addValue(header.value, forHTTPHeaderField: header.name)
        }
        if !request.body.isEmpty {
            urlRequest.httpBody = request.body
        }
        return urlRequest
    }

    func streamLines(
        _ request: HTTPExecutionRequest,
        validateStatus: @Sendable (Int, String?) throws -> Void,
        receive: @Sendable (Data) async throws -> Bool
    ) async throws {
        try Task.checkCancellation()
        let urlRequest = try makeRequest(request)
        let session = URLSession(configuration: .ephemeral, delegate: self, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (bytes, response) = try await session.bytes(for: urlRequest)
        guard let http = response as? HTTPURLResponse else { throw HTTPTransportError.nonHTTPResponse }
        try validateStatus(http.statusCode, http.value(forHTTPHeaderField: "Retry-After"))

        var line = Data()
        var byteCount = 0
        for try await byte in bytes {
            byteCount += 1
            guard byteCount <= 8 * 1024 * 1024, line.count <= 256 * 1024 else {
                throw HTTPTransportError.streamLimitExceeded
            }
            if byte == 0x0A {
                try Task.checkCancellation()
                // Empty lines delimit server-sent events.
                guard try await receive(line) else { return }
                line.removeAll(keepingCapacity: true)
            } else {
                line.append(byte)
            }
        }
        try Task.checkCancellation()
        if !line.isEmpty {
            guard line.count <= 256 * 1024 else { throw HTTPTransportError.streamLimitExceeded }
            _ = try await receive(line)
        }
    }

    public func send(_ request: HTTPExecutionRequest) async throws -> HTTPExecutionResponse {
        let urlRequest = try makeRequest(request)
        let session = URLSession(configuration: .ephemeral, delegate: self, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let start = Date()
        let (data, response) = try await session.data(for: urlRequest)
        let elapsedMs = Date().timeIntervalSince(start) * 1000.0
        guard let http = response as? HTTPURLResponse else {
            throw HTTPTransportError.nonHTTPResponse
        }
        let resHeaders: [HTTPHeader] = http.allHeaderFields.compactMap { key, value in
            guard let k = key as? String else { return nil }
            return HTTPHeader(name: k, value: String(describing: value))
        }.sorted { $0.name < $1.name }

        return HTTPExecutionResponse(
            statusCode: http.statusCode,
            headers: resHeaders,
            body: data,
            durationMs: elapsedMs
        )
    }
}

public actor ActiveScannerService {
    private let transport: HTTPTransport
    private let securityPolicy: SecurityPolicyEngine
    private var stopped = false
    private var running = false

    public init(
        transport: HTTPTransport = NoRedirectHTTPTransport(),
        securityPolicy: SecurityPolicyEngine = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)
    ) {
        self.transport = transport
        self.securityPolicy = securityPolicy
    }

    public func isRunning() -> Bool { running }

    public func emergencyStop() {
        stopped = true
    }

    /// Executes strictly non-destructive security probes within the approved host scope.
    public func scan(targetURL: String, config: ActiveScanConfig) async throws -> ActiveScanSummary {
        guard config.enabled else {
            throw ActiveScanError.scannerDisabled
        }
        guard let url = URL(string: targetURL), let host = url.host?.lowercased(), !host.isEmpty else {
            throw ActiveScanError.invalidTargetURL(targetURL)
        }
        let approvedSet = Set(config.approvedHosts)
        guard approvedSet.contains(host) else {
            throw ActiveScanError.outOfScope(host: host)
        }
        try await securityPolicy.require(.activeScan, scope: host)

        stopped = false
        running = true
        defer { running = false }

        // Non-destructive checks only (G09)
        let probes: [(name: String, request: HTTPExecutionRequest)] = [
            ("Baseline Security Headers", HTTPExecutionRequest(method: "GET", urlString: targetURL)),
            ("HTTP OPTIONS Methods", HTTPExecutionRequest(method: "OPTIONS", urlString: targetURL)),
            ("HTTP TRACE Probe", HTTPExecutionRequest(method: "TRACE", urlString: targetURL)),
            (
                "CORS Origin Reflection",
                HTTPExecutionRequest(
                    method: "GET",
                    urlString: targetURL,
                    headers: [HTTPHeader(name: "Origin", value: "https://untrusted.example.invalid")]
                )
            )
        ]

        let cappedProbes = Array(probes.prefix(config.maxRequests))
        let delayNs = UInt64((1.0 / config.requestsPerSecond) * 1_000_000_000)

        var findings: [ActiveScanFinding] = []
        var executed = 0
        var blockedRedirects = 0

        for (idx, probe) in cappedProbes.enumerated() {
            if stopped || Task.isCancelled { break }
            let response = try await transport.send(probe.request)
            executed += 1

            // Redirect scope protection: detect 3xx pointing outside approved scope and NEVER follow it
            if (300..<400).contains(response.statusCode),
               let location = response.headers.first(where: { $0.name.caseInsensitiveCompare("Location") == .orderedSame })?.value {
                let resolved = URL(string: location, relativeTo: url)?.absoluteURL
                let destHost = resolved?.host?.lowercased()
                if let destHost, !approvedSet.contains(destHost) {
                    blockedRedirects += 1
                    findings.append(ActiveScanFinding(
                        targetURL: targetURL,
                        checkName: probe.name,
                        severity: .info,
                        detail: "Blocked out-of-scope HTTP \(response.statusCode) redirect to '\(destHost)' (not followed).",
                        evidence: "Location: \(location)",
                        redirectBlockedOutOfScope: true
                    ))
                    continue
                }
            }

            switch probe.name {
            case "Baseline Security Headers":
                if url.scheme?.lowercased() == "https",
                   !response.headers.contains(where: { $0.name.caseInsensitiveCompare("Strict-Transport-Security") == .orderedSame }) {
                    findings.append(ActiveScanFinding(
                        targetURL: targetURL,
                        checkName: probe.name,
                        severity: .low,
                        detail: "HTTPS endpoint did not return Strict-Transport-Security.",
                        evidence: "HTTP \(response.statusCode) on \(targetURL)"
                    ))
                }
                if !response.headers.contains(where: { $0.name.caseInsensitiveCompare("X-Content-Type-Options") == .orderedSame }) {
                    findings.append(ActiveScanFinding(
                        targetURL: targetURL,
                        checkName: probe.name,
                        severity: .low,
                        detail: "Endpoint did not return X-Content-Type-Options: nosniff.",
                        evidence: "HTTP \(response.statusCode) on \(targetURL)"
                    ))
                }

            case "HTTP TRACE Probe":
                if (200..<300).contains(response.statusCode) {
                    findings.append(ActiveScanFinding(
                        targetURL: targetURL,
                        checkName: probe.name,
                        severity: .medium,
                        detail: "HTTP TRACE method returned \(response.statusCode); disable TRACE unless explicitly needed.",
                        evidence: "TRACE \(targetURL) -> HTTP \(response.statusCode)"
                    ))
                }

            case "CORS Origin Reflection":
                let acao = response.headers.first { $0.name.caseInsensitiveCompare("Access-Control-Allow-Origin") == .orderedSame }?.value
                if acao == "https://untrusted.example.invalid" {
                    findings.append(ActiveScanFinding(
                        targetURL: targetURL,
                        checkName: probe.name,
                        severity: .high,
                        detail: "Server reflected arbitrary untrusted Origin in Access-Control-Allow-Origin.",
                        evidence: "ACAO: \(acao ?? "")"
                    ))
                }

            default:
                break
            }

            if idx + 1 < cappedProbes.count && !stopped {
                try? await Task.sleep(nanoseconds: delayNs)
            }
        }

        return ActiveScanSummary(
            targetURL: targetURL,
            executedRequests: executed,
            stoppedEarly: stopped,
            blockedRedirectCount: blockedRedirects,
            findings: findings
        )
    }
}

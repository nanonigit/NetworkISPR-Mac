import Foundation

public struct SiteMapEndpoint: Identifiable, Sendable, Equatable {
    public var id: String { "\(host)|\(normalizedPath)" }
    public let host: String
    public let normalizedPath: String
    public let methods: [String]
    public let statusCodes: [Int]
    public let hitCount: Int
    public let sampleFlowID: String
}

public struct SiteMapHost: Identifiable, Sendable, Equatable {
    public var id: String { origin }
    public let origin: String
    public let endpoints: [SiteMapEndpoint]
    public var totalHits: Int { endpoints.reduce(0) { $0 + $1.hitCount } }
}

public enum SiteMapBuilder {
    public static func build(from flows: [HTTPFlow]) -> [SiteMapHost] {
        let byOrigin = Dictionary(grouping: flows) { "\($0.scheme)://\($0.host)" }
        return byOrigin.keys.sorted().map { origin in
            let hostFlows = byOrigin[origin] ?? []
            let byPath = Dictionary(grouping: hostFlows) { flow -> String in
                flow.path.split(separator: "?", maxSplits: 1).first.map(String.init) ?? "/"
            }
            let endpoints = byPath.keys.sorted().map { path -> SiteMapEndpoint in
                let group = byPath[path] ?? []
                let methods = Array(Set(group.map { $0.method.uppercased() })).sorted()
                let statuses = Array(Set(group.compactMap(\.statusCode))).sorted()
                return SiteMapEndpoint(
                    host: origin,
                    normalizedPath: path,
                    methods: methods,
                    statusCodes: statuses,
                    hitCount: group.count,
                    sampleFlowID: group.first?.id ?? ""
                )
            }
            return SiteMapHost(origin: origin, endpoints: endpoints)
        }
    }
}

public enum FindingSeverity: String, Codable, CaseIterable, Sendable, Comparable {
    case info, low, medium, high

    private var rank: Int {
        switch self {
        case .info: return 0
        case .low: return 1
        case .medium: return 2
        case .high: return 3
        }
    }

    public static func < (lhs: FindingSeverity, rhs: FindingSeverity) -> Bool {
        lhs.rank < rhs.rank
    }
}

public struct PassiveFinding: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let flowID: String
    public let severity: FindingSeverity
    public let category: String
    public let title: String
    public let detail: String
    public let evidence: String

    public init(
        id: String = UUID().uuidString,
        flowID: String,
        severity: FindingSeverity,
        category: String,
        title: String,
        detail: String,
        evidence: String
    ) {
        self.id = id
        self.flowID = flowID
        self.severity = severity
        self.category = category
        self.title = title
        self.detail = detail
        self.evidence = evidence
    }
}

public enum PassiveScanner {
    public static let analysisScope = "passive HTTP flow analysis"

    public static func authorize(using policy: SecurityPolicyEngine) async throws {
        try Task.checkCancellation()
        try await policy.require(.trafficAnalysis, scope: analysisScope)
        try Task.checkCancellation()
    }

    public static func scan(_ flows: [HTTPFlow]) -> [PassiveFinding] {
        var findings: [PassiveFinding] = []
        for flow in flows {
            findings.append(contentsOf: scanFlow(flow))
        }
        return findings.sorted {
            if $0.severity != $1.severity { return $0.severity > $1.severity }
            return $0.flowID < $1.flowID
        }
    }

    public static func scanFlow(_ flow: HTTPFlow) -> [PassiveFinding] {
        var findings: [PassiveFinding] = []

        // 1. Plaintext transmission of credentials/session headers
        if flow.scheme == "http" {
            let authHeaders = flow.requestHeaders.filter {
                let lower = $0.name.lowercased()
                return lower == "authorization" || lower == "cookie" || lower == "x-api-key"
            }
            if !authHeaders.isEmpty {
                findings.append(PassiveFinding(
                    flowID: flow.id,
                    severity: .high,
                    category: "Transport Security",
                    title: "Credentials sent over plaintext HTTP",
                    detail: "Sensitive authentication headers were transmitted without TLS encryption.",
                    evidence: "\(flow.method) \(flow.urlString) — headers: \(authHeaders.map(\.name).joined(separator: ", "))"
                ))
            }
        }

        // 2. Sensitive tokens in URL query string
        if let query = URLComponents(string: flow.urlString)?.queryItems {
            let sensitiveKeys = ["api_key", "apikey", "token", "access_token", "secret", "password", "passwd", "auth"]
            for item in query where sensitiveKeys.contains(item.name.lowercased()) && !(item.value ?? "").isEmpty {
                findings.append(PassiveFinding(
                    flowID: flow.id,
                    severity: .medium,
                    category: "Sensitive Data Exposure",
                    title: "Sensitive parameter in URL query",
                    detail: "Query parameter '\(item.name)' may be logged by proxies, caches, or browser history.",
                    evidence: "\(flow.host)\(flow.path.prefix(120))"
                ))
            }
        }

        // 3. Insecure Set-Cookie attributes
        let setCookies = flow.responseHeaders.filter { $0.name.caseInsensitiveCompare("Set-Cookie") == .orderedSame }
        for cookie in setCookies {
            let lower = cookie.value.lowercased()
            var missing: [String] = []
            if !lower.contains("httponly") { missing.append("HttpOnly") }
            if flow.scheme == "https" && !lower.contains("secure") { missing.append("Secure") }
            if !lower.contains("samesite") { missing.append("SameSite") }
            if !missing.isEmpty {
                let cookieName = cookie.value.split(separator: "=", maxSplits: 1).first.map(String.init) ?? "cookie"
                findings.append(PassiveFinding(
                    flowID: flow.id,
                    severity: missing.contains("HttpOnly") || missing.contains("Secure") ? .medium : .low,
                    category: "Cookie Security",
                    title: "Cookie missing security attributes",
                    detail: "Set-Cookie for '\(cookieName)' is missing: \(missing.joined(separator: ", ")).",
                    evidence: "Set-Cookie: \(cookieName)=... (missing \(missing.joined(separator: ", ")))"
                ))
            }
        }

        // 4. Dangerous CORS combination
        let acao = flow.responseHeaders.first { $0.name.caseInsensitiveCompare("Access-Control-Allow-Origin") == .orderedSame }?.value
        let acac = flow.responseHeaders.first { $0.name.caseInsensitiveCompare("Access-Control-Allow-Credentials") == .orderedSame }?.value
        if acao == "*" && acac?.lowercased() == "true" {
            findings.append(PassiveFinding(
                flowID: flow.id,
                severity: .high,
                category: "CORS Misconfiguration",
                title: "Wildcard CORS with Allow-Credentials",
                detail: "Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true is insecure.",
                evidence: "ACAO: \(acao ?? ""), ACAC: \(acac ?? "")"
            ))
        }

        // 5. Missing HSTS on HTTPS responses
        if flow.scheme == "https", let status = flow.statusCode, (200..<400).contains(status) {
            let hasHSTS = flow.responseHeaders.contains {
                $0.name.caseInsensitiveCompare("Strict-Transport-Security") == .orderedSame
            }
            if !hasHSTS {
                findings.append(PassiveFinding(
                    flowID: flow.id,
                    severity: .low,
                    category: "Security Headers",
                    title: "Missing Strict-Transport-Security (HSTS)",
                    detail: "HTTPS response did not include a Strict-Transport-Security header.",
                    evidence: "HTTPS \(status) \(flow.host)\(flow.path.prefix(80))"
                ))
            }
        }

        // 6. Server 5xx or stack trace indicator
        if let status = flow.statusCode, status >= 500 {
            findings.append(PassiveFinding(
                flowID: flow.id,
                severity: .info,
                category: "Error Handling",
                title: "Server 5xx error response",
                detail: "Server returned HTTP \(status), which may expose internal error details.",
                evidence: "HTTP \(status) on \(flow.method) \(flow.urlString)"
            ))
        }

        return findings
    }
}

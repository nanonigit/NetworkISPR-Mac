import Foundation

public struct HTTPHeader: Codable, Sendable, Equatable, Hashable, Identifiable {
    public var id: String { "\(name.lowercased()):\(value)" }
    public let name: String
    public let value: String

    public init(name: String, value: String) {
        self.name = name
        self.value = value
    }
}

public enum WebSocketDirection: String, Codable, Sendable {
    case clientToServer = "client_to_server"
    case serverToClient = "server_to_client"
}

public enum WebSocketOpcode: String, Codable, Sendable {
    case text, binary, ping, pong, close, continuation, unknown
}

public struct WebSocketFrameRecord: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let flowID: String
    public let direction: WebSocketDirection
    public let opcode: WebSocketOpcode
    public let payloadPreview: String
    public let byteCount: Int
    public let timestamp: Date

    public init(
        id: String = UUID().uuidString,
        flowID: String,
        direction: WebSocketDirection,
        opcode: WebSocketOpcode,
        payloadPreview: String,
        byteCount: Int,
        timestamp: Date = Date()
    ) {
        self.id = id
        self.flowID = flowID
        self.direction = direction
        self.opcode = opcode
        self.payloadPreview = payloadPreview
        self.byteCount = byteCount
        self.timestamp = timestamp
    }
}

public struct TLSCertificateSummary: Codable, Sendable, Equatable {
    public let subject, issuer, sha256, expires: String
    public var validFrom: String? = nil
}

public enum TLSInspectionState: Codable, Sendable, Equatable {
    case plaintext
    case decrypted(alpn: String?, tlsVersion: String?, certificates: [TLSCertificateSummary]? = nil)
    case unverified
    case passthrough(reason: String)
    case failed(reason: String)

    public var isEncrypted: Bool {
        if case .plaintext = self { return false }
        return true
    }

    public var isDecrypted: Bool {
        if case .decrypted = self { return true }
        return false
    }

    public var label: String {
        switch self {
        case .plaintext:
            return "Plaintext"
        case .unverified: return "TLS ?"
        case .decrypted(let alpn, let version, _):
            let parts = [version, alpn].compactMap { $0 }.filter { !$0.isEmpty }
            return parts.isEmpty ? "TLS Decrypted" : "TLS (\(parts.joined(separator: "/")))"
        case .passthrough(let reason):
            return reason.isEmpty ? "TLS Passthrough" : "Passthrough: \(reason)"
        case .failed(let reason):
            return reason.isEmpty ? "TLS Failed" : "TLS Failed: \(reason)"
        }
    }
}

public struct HTTPFlow: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let startedAt: Date
    public let durationMs: Double
    public let method: String
    public let scheme: String
    public let host: String
    public let port: Int
    public let path: String
    public let httpVersion: String
    public let clientAddress: String?
    public let serverAddress: String?
    public let requestHeaders: [HTTPHeader]
    public let requestBody: Data
    public let statusCode: Int?
    public let reasonPhrase: String?
    public let responseHeaders: [HTTPHeader]
    public let responseBody: Data
    public let tlsState: TLSInspectionState
    public let webSocketFrames: [WebSocketFrameRecord]
    public let tags: [String]
    public let note: String?

    public init(
        id: String = UUID().uuidString,
        startedAt: Date = Date(),
        durationMs: Double = 0,
        method: String,
        scheme: String,
        host: String,
        port: Int,
        path: String,
        httpVersion: String = "HTTP/1.1",
        clientAddress: String? = nil,
        serverAddress: String? = nil,
        requestHeaders: [HTTPHeader] = [],
        requestBody: Data = Data(),
        statusCode: Int? = nil,
        reasonPhrase: String? = nil,
        responseHeaders: [HTTPHeader] = [],
        responseBody: Data = Data(),
        tlsState: TLSInspectionState = .plaintext,
        webSocketFrames: [WebSocketFrameRecord] = [],
        tags: [String] = [],
        note: String? = nil
    ) {
        self.id = id
        self.startedAt = startedAt
        self.durationMs = max(0, durationMs)
        self.method = method
        self.scheme = scheme
        self.host = host
        self.port = port
        self.path = path.isEmpty ? "/" : path
        self.httpVersion = httpVersion
        self.clientAddress = clientAddress
        self.serverAddress = serverAddress
        self.requestHeaders = requestHeaders
        self.requestBody = requestBody
        self.statusCode = statusCode
        self.reasonPhrase = reasonPhrase
        self.responseHeaders = responseHeaders
        self.responseBody = responseBody
        self.tlsState = tlsState
        self.webSocketFrames = webSocketFrames
        self.tags = tags
        self.note = note
    }

    func withFreshImportIdentity() -> HTTPFlow {
        let newID = UUID().uuidString
        let frames = webSocketFrames.map { frame in
            WebSocketFrameRecord(flowID: newID, direction: frame.direction, opcode: frame.opcode,
                                 payloadPreview: frame.payloadPreview, byteCount: frame.byteCount,
                                 timestamp: frame.timestamp)
        }
        return HTTPFlow(
            id: newID, startedAt: startedAt, durationMs: durationMs, method: method,
            scheme: scheme, host: host, port: port, path: path, httpVersion: httpVersion,
            clientAddress: clientAddress, serverAddress: serverAddress, requestHeaders: requestHeaders,
            requestBody: requestBody, statusCode: statusCode, reasonPhrase: reasonPhrase,
            responseHeaders: responseHeaders, responseBody: responseBody, tlsState: tlsState,
            webSocketFrames: frames, tags: tags, note: note
        )
    }

    public var urlString: String {
        let isDefaultPort = (scheme == "http" && port == 80) || (scheme == "https" && port == 443)
            || (scheme == "ws" && port == 80) || (scheme == "wss" && port == 443)
        let hostPort = isDefaultPort ? host : "\(host):\(port)"
        return "\(scheme)://\(hostPort)\(path)"
    }

    public var isWebSocket: Bool {
        scheme == "ws" || scheme == "wss" || statusCode == 101 || !webSocketFrames.isEmpty
    }

    public var requestContentType: String? {
        requestHeaders.first { $0.name.caseInsensitiveCompare("Content-Type") == .orderedSame }?.value
    }

    public var responseContentType: String? {
        responseHeaders.first { $0.name.caseInsensitiveCompare("Content-Type") == .orderedSame }?.value
    }

    public var requestBodyPreview: String {
        Self.decodeBodyPreview(requestBody)
    }

    public var responseBodyPreview: String {
        Self.decodeBodyPreview(responseBody)
    }

    public func curlCommand(maskSensitive: Bool = false) -> String {
        var parts = ["curl", "-X", Self.shellQuote(method)]
        let headers = maskSensitive ? SensitiveDataMasker.maskHeaders(requestHeaders) : requestHeaders
        for header in headers {
            if header.name.caseInsensitiveCompare("Host") == .orderedSame
                || header.name.caseInsensitiveCompare("Content-Length") == .orderedSame {
                continue
            }
            parts.append("-H")
            parts.append(Self.shellQuote("\(header.name): \(header.value)"))
        }
        if !requestBody.isEmpty, let body = String(data: requestBody, encoding: .utf8) {
            let safeBody = maskSensitive ? SensitiveDataMasker.maskText(body) : body
            parts.append("--data-raw")
            parts.append(Self.shellQuote(safeBody))
        }
        let requestURL = maskSensitive
            ? SensitiveDataMasker.maskURL(urlString)?.string ?? SensitiveDataMasker.redactedPlaceholder
            : urlString
        parts.append(Self.shellQuote(requestURL))
        return parts.joined(separator: " ")
    }

    public func exportCurlCommand(securityPolicy: SecurityPolicyEngine, maskSensitive: Bool = true) async throws -> String {
        let scope = maskSensitive ? "cURL export" : "unmasked cURL export"
        try await securityPolicy.require(.exportTrafficData, scope: scope)
        try Task.checkCancellation()
        return curlCommand(maskSensitive: maskSensitive)
    }

    private static func shellQuote(_ value: String) -> String {
        "'\(value.replacingOccurrences(of: "'", with: "'\\''"))'"
    }

    /// Display only. The original bytes remain authoritative for replay and export.
    public static func formattedJSONPreview(_ data: Data) -> String? {
        guard data.count <= 65_536, let first = data.first(where: { ![9, 10, 13, 32].contains($0) }),
              first == 123 || first == 91,
              let object = try? JSONSerialization.jsonObject(with: data),
              let formatted = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys]),
              formatted.count <= 262_144 else { return nil }
        return String(data: formatted, encoding: .utf8)
    }

    private static func decodeBodyPreview(_ data: Data, maxBytes: Int = 65_536) -> String {
        guard !data.isEmpty else { return "" }
        let slice = data.prefix(maxBytes)
        if !slice.contains(0), let text = String(data: slice, encoding: .utf8) {
            return data.count > maxBytes ? text + "\n... (\(data.count) bytes total)" : text
        }
        return "<binary \(data.count) bytes>\n" + CapturedPacket.hexPreview(data)
    }
}

public enum SensitiveDataMasker {
    private static let sensitiveHeaderNames: Set<String> = [
        // These fields can carry multiple URLs or embedded parameters.
        "link",
        "refresh",
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-session-token", "x-session-id", "session-token", "session-id",
        "x-access-token",
        "x-csrf-token",
        "api-key"
    ]

    public static let redactedPlaceholder = "[REDACTED]"

    private static let sensitiveQueryNames: Set<String> = [
        "apikey", "token", "accesstoken", "refreshtoken", "idtoken", "authtoken",
        "password", "passwd", "secret", "clientsecret", "authorization", "session",
        "sessionid", "sessiontoken", "signature", "sig", "xamzcredential",
        "xamzsignature", "xamzsecuritytoken", "xgoogcredential", "xgoogsignature"
    ]

    static func maskURL(_ url: String) -> URLComponents? {
        guard var components = URLComponents(string: url) else { return nil }
        components.user = nil
        components.password = nil
        components.fragment = nil
        components.queryItems = components.queryItems?.map(maskQueryItem)
        return components
    }

    private static func maskQueryItem(_ item: URLQueryItem) -> URLQueryItem {
        let normalizedName = item.name.lowercased().filter { $0.isLetter || $0.isNumber }
        guard let value = item.value else { return item }
        return URLQueryItem(
            name: item.name,
            value: sensitiveQueryNames.contains(normalizedName) ? redactedPlaceholder : maskText(value)
        )
    }

    public static func maskHeaders(_ headers: [HTTPHeader]) -> [HTTPHeader] {
        headers.map { header in
            let name = header.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if ["location", "content-location", "referer", "origin"].contains(name) {
                let url = maskURL(header.value)?.string
                return HTTPHeader(name: header.name, value: url.map(maskText) ?? redactedPlaceholder)
            }
            if sensitiveHeaderNames.contains(name) {
                return HTTPHeader(name: header.name, value: redactedPlaceholder)
            }
            return HTTPHeader(name: header.name, value: maskText(header.value))
        }
    }

    public static func maskText(_ input: String) -> String {
        var result = input
        let field = #"(?:api[_-]?key|token|secret|password|passwd|session(?:[_-]?(?:id|token))?|authorization|cookie)["']?\s*[=:]\s*"#
        // Consume quoted values before the simple form-field fallback, including escaped quotes.
        let patterns = [
            #"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"#,
            #"(?i)(\#(field)")(?:\\.|[^"\\])*"#,
            #"(?i)(\#(field)')(?:\\.|[^'\\])*"#,
            #"(?i)(\#(field))[^\s&"',;}]+"#
        ]
        for pattern in patterns {
            if let regex = try? NSRegularExpression(pattern: pattern) {
                let range = NSRange(result.startIndex..<result.endIndex, in: result)
                result = regex.stringByReplacingMatches(in: result, range: range, withTemplate: "$1\(redactedPlaceholder)")
            }
        }
        return result
    }
}

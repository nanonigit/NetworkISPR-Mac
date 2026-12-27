import Foundation

public enum HARCodecError: Error, LocalizedError, Sendable {
    case invalidJSON
    case missingLogObject
    case invalidRequestURL

    public var errorDescription: String? { localizedErrorDescription(using: .current) }

    func localizedErrorDescription(using localization: Localization) -> String? {
        switch self {
        case .invalidJSON: return localization.text("Invalid HAR JSON payload.")
        case .missingLogObject: return localization.text("HAR file is missing the top-level 'log' object.")
        case .invalidRequestURL: return localization.text("Could not safely mask the HAR request URL.")
        }
    }
}

public enum HARCodec {
    private struct HARRoot: Codable {
        let log: HARLog
    }

    private struct HARLog: Codable {
        let version: String
        let creator: HARCreator
        let entries: [HAREntry]
    }

    private struct HARCreator: Codable {
        let name: String
        let version: String
    }

    private struct HARNameValue: Codable {
        let name: String
        let value: String
    }

    private struct HARPostData: Codable {
        let mimeType: String
        let text: String
    }

    private struct HARRequest: Codable {
        let method: String
        let url: String
        let httpVersion: String
        let cookies: [HARNameValue]
        let headers: [HARNameValue]
        let queryString: [HARNameValue]
        let headersSize: Int
        let bodySize: Int
        let postData: HARPostData?
    }

    private struct HARContent: Codable {
        let size: Int
        let mimeType: String
        let text: String?
        let encoding: String?
    }

    private struct HARResponse: Codable {
        let status: Int
        let statusText: String
        let httpVersion: String
        let cookies: [HARNameValue]
        let headers: [HARNameValue]
        let content: HARContent
        let redirectURL: String
        let headersSize: Int
        let bodySize: Int
    }

    private struct HARCache: Codable {}

    private struct HARTimings: Codable {
        let send: Double
        let wait: Double
        let receive: Double
    }

    private struct HAREntry: Codable {
        let startedDateTime: String
        let time: Double
        let request: HARRequest
        let response: HARResponse
        let cache: HARCache
        let timings: HARTimings
        let serverIPAddress: String?
        let _networkisprID: String?
        let _networkisprTLS: TLSInspectionState?
        let _networkisprWebSocketFrames: [WebSocketFrameRecord]?
    }

    public static func exportHAR(
        flows: [HTTPFlow],
        securityPolicy: SecurityPolicyEngine,
        maskSensitive: Bool = true,
        appVersion: String = "0.2.0"
    ) async throws -> Data {
        let scope = maskSensitive ? "HAR export" : "unmasked HAR export"
        try await securityPolicy.require(.exportTrafficData, scope: scope)
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]

        func contentType(_ headers: [HARNameValue]) -> String {
            headers.first { $0.name.caseInsensitiveCompare("Content-Type") == .orderedSame }?.value
                ?? "application/octet-stream"
        }

        func exportedTLS(_ state: TLSInspectionState) -> TLSInspectionState {
            guard maskSensitive else { return state }
            switch state {
            case .failed: return .failed(reason: SensitiveDataMasker.redactedPlaceholder)
            case .passthrough: return .passthrough(reason: SensitiveDataMasker.redactedPlaceholder)
            case .plaintext, .unverified: return state
            case .decrypted(let alpn, let version, _):
                return .decrypted(alpn: alpn, tlsVersion: version)
            }
        }

        let entries: [HAREntry] = try flows.map { flow in
            let reqHeaders = (maskSensitive ? SensitiveDataMasker.maskHeaders(flow.requestHeaders) : flow.requestHeaders)
                .map { HARNameValue(name: $0.name, value: $0.value) }
            let resHeaders = (maskSensitive ? SensitiveDataMasker.maskHeaders(flow.responseHeaders) : flow.responseHeaders)
                .map { HARNameValue(name: $0.name, value: $0.value) }

            let components: URLComponents?
            let requestURL: String
            if maskSensitive {
                guard let safeURL = SensitiveDataMasker.maskURL(flow.urlString), let url = safeURL.string else {
                    throw HARCodecError.invalidRequestURL
                }
                components = safeURL
                requestURL = url
            } else {
                components = URLComponents(string: flow.urlString)
                requestURL = flow.urlString
            }
            let queryItems: [HARNameValue] = components?.queryItems?.map {
                HARNameValue(name: $0.name, value: $0.value ?? "")
            } ?? []

            let postData: HARPostData?
            if !flow.requestBody.isEmpty {
                let utf8 = String(data: flow.requestBody, encoding: .utf8)
                let text = maskSensitive
                    ? utf8.map(SensitiveDataMasker.maskText) ?? SensitiveDataMasker.redactedPlaceholder
                    : utf8 ?? flow.requestBody.base64EncodedString()
                postData = HARPostData(mimeType: contentType(reqHeaders), text: text)
            } else {
                postData = nil
            }

            let responseText: String?
            let responseEncoding: String?
            if flow.responseBody.isEmpty {
                responseText = ""
                responseEncoding = nil
            } else if let utf8 = String(data: flow.responseBody, encoding: .utf8) {
                responseText = maskSensitive ? SensitiveDataMasker.maskText(utf8) : utf8
                responseEncoding = nil
            } else if maskSensitive {
                responseText = SensitiveDataMasker.redactedPlaceholder
                responseEncoding = nil
            } else {
                responseText = flow.responseBody.base64EncodedString()
                responseEncoding = "base64"
            }

            let request = HARRequest(
                method: flow.method,
                url: requestURL,
                httpVersion: flow.httpVersion,
                cookies: [],
                headers: reqHeaders,
                queryString: queryItems,
                headersSize: -1,
                bodySize: flow.requestBody.count,
                postData: postData
            )

            let response = HARResponse(
                status: flow.statusCode ?? 0,
                statusText: maskSensitive && flow.reasonPhrase?.isEmpty == false
                    ? SensitiveDataMasker.redactedPlaceholder : flow.reasonPhrase ?? "",
                httpVersion: flow.httpVersion,
                cookies: [],
                headers: resHeaders,
                content: HARContent(
                    size: flow.responseBody.count,
                    mimeType: contentType(resHeaders),
                    text: responseText,
                    encoding: responseEncoding
                ),
                redirectURL: "",
                headersSize: -1,
                bodySize: flow.responseBody.count
            )

            return HAREntry(
                startedDateTime: formatter.string(from: flow.startedAt),
                time: flow.durationMs,
                request: request,
                response: response,
                cache: HARCache(),
                timings: HARTimings(send: 0, wait: flow.durationMs, receive: 0),
                serverIPAddress: flow.serverAddress,
                _networkisprID: flow.id,
                _networkisprTLS: exportedTLS(flow.tlsState),
                _networkisprWebSocketFrames: flow.webSocketFrames.isEmpty ? nil : flow.webSocketFrames.map { frame in
                    guard maskSensitive else { return frame }
                    return WebSocketFrameRecord(
                        id: frame.id, flowID: frame.flowID, direction: frame.direction, opcode: frame.opcode,
                        payloadPreview: frame.payloadPreview.isEmpty ? "" : SensitiveDataMasker.redactedPlaceholder,
                        byteCount: frame.byteCount, timestamp: frame.timestamp
                    )
                }
            )
        }

        let root = HARRoot(
            log: HARLog(
                version: "1.2",
                creator: HARCreator(name: "NetworkISPR Mac", version: appVersion),
                entries: entries
            )
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(root)
    }

    public static func importHAR(from url: URL, securityPolicy: SecurityPolicyEngine) async throws -> [HTTPFlow] {
        try await securityPolicy.require(.trafficAnalysis, scope: "offline HAR analysis")
        try Task.checkCancellation()
        let flows = try await Task.detached(priority: .userInitiated) {
            try importHAR(data: Data(contentsOf: url))
        }.value
        try Task.checkCancellation()
        return flows
    }

    private static func importHAR(data: Data) throws -> [HTTPFlow] {
        let decoder = JSONDecoder()
        guard let root = try? decoder.decode(HARRoot.self, from: data) else {
            throw HARCodecError.invalidJSON
        }
        let formatterWithFraction = ISO8601DateFormatter()
        formatterWithFraction.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let formatterBasic = ISO8601DateFormatter()

        return root.log.entries.map { entry in
            let url = URL(string: entry.request.url)
            let scheme = url?.scheme ?? "http"
            let host = url?.host ?? "unknown"
            let defaultPort = (scheme == "https" || scheme == "wss") ? 443 : 80
            let port = url?.port ?? defaultPort
            let rawPath = url?.path.isEmpty == false ? (url?.path ?? "/") : "/"
            let path = url?.query.map { "\(rawPath)?\($0)" } ?? rawPath

            let startedAt = formatterWithFraction.date(from: entry.startedDateTime)
                ?? formatterBasic.date(from: entry.startedDateTime)
                ?? Date()

            let reqBody = entry.request.postData?.text.data(using: .utf8) ?? Data()
            let resBody: Data
            if let text = entry.response.content.text {
                if entry.response.content.encoding == "base64", let decoded = Data(base64Encoded: text) {
                    resBody = decoded
                } else {
                    resBody = Data(text.utf8)
                }
            } else {
                resBody = Data()
            }

            let tlsState: TLSInspectionState
            if let saved = entry._networkisprTLS {
                tlsState = saved
            } else if scheme == "https" || scheme == "wss" {
                tlsState = .unverified
            } else {
                tlsState = .plaintext
            }

            return HTTPFlow(
                id: entry._networkisprID ?? UUID().uuidString,
                startedAt: startedAt,
                durationMs: entry.time,
                method: entry.request.method,
                scheme: scheme,
                host: host,
                port: port,
                path: path,
                httpVersion: entry.request.httpVersion,
                clientAddress: nil,
                serverAddress: entry.serverIPAddress,
                requestHeaders: entry.request.headers.map { HTTPHeader(name: $0.name, value: $0.value) },
                requestBody: reqBody,
                statusCode: entry.response.status > 0 ? entry.response.status : nil,
                reasonPhrase: entry.response.statusText.isEmpty ? nil : entry.response.statusText,
                responseHeaders: entry.response.headers.map { HTTPHeader(name: $0.name, value: $0.value) },
                responseBody: resBody,
                tlsState: tlsState,
                webSocketFrames: entry._networkisprWebSocketFrames ?? []
            )
        }
    }
}

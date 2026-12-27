import Foundation
import Security
import Darwin

public enum AIProviderKind: String, Codable, CaseIterable, Identifiable, Sendable {
    // Cloud (G10)
    case openAI = "OpenAI"
    case anthropic = "Anthropic"
    case gemini = "Gemini"
    case openAICompatible = "OpenAI Compatible"
    // Local (G11)
    case ollama = "Ollama"
    case lmStudio = "LM Studio"
    case mlx = "MLX"
    case llamaCpp = "llama.cpp"

    public var id: String { rawValue }

    public var isLocal: Bool {
        switch self {
        case .ollama, .lmStudio, .mlx, .llamaCpp: return true
        case .openAI, .anthropic, .gemini, .openAICompatible: return false
        }
    }

    public var defaultBaseURL: String {
        switch self {
        case .openAI: return "https://api.openai.com"
        case .anthropic: return "https://api.anthropic.com"
        case .gemini: return "https://generativelanguage.googleapis.com"
        case .openAICompatible: return "https://api.openai.com"
        case .ollama: return "http://127.0.0.1:11434"
        case .lmStudio: return "http://127.0.0.1:1234"
        case .mlx: return "http://127.0.0.1:8081"
        case .llamaCpp: return "http://127.0.0.1:8082"
        }
    }

    public var defaultModel: String {
        switch self {
        case .openAI: return "gpt-4o-mini"
        case .anthropic: return "claude-3-5-sonnet-latest"
        case .gemini: return "gemini-2.5-flash"
        case .openAICompatible: return "gpt-4o-mini"
        case .ollama: return "qwen2.5:7b"
        case .lmStudio: return "local-model"
        case .mlx: return "mlx-community/Qwen2.5-7B-Instruct-4bit"
        case .llamaCpp: return "local-gguf"
        }
    }
}

public struct AIProviderConfig: Codable, Sendable, Equatable {
    public var kind: AIProviderKind
    public var baseURL: String
    public var model: String
    public var maskSensitiveBeforeSend: Bool
    public var explicitSendApproved: Bool
    public var maxRetries: Int
    public var localOutputTokenLimit: Int?

    public init(
        kind: AIProviderKind = .ollama,
        baseURL: String? = nil,
        model: String? = nil,
        maskSensitiveBeforeSend: Bool = true,
        explicitSendApproved: Bool = false,
        maxRetries: Int = 1,
        localOutputTokenLimit: Int? = nil
    ) {
        self.kind = kind
        self.baseURL = baseURL ?? kind.defaultBaseURL
        self.model = model ?? kind.defaultModel
        self.maskSensitiveBeforeSend = maskSensitiveBeforeSend
        self.explicitSendApproved = explicitSendApproved
        self.localOutputTokenLimit = localOutputTokenLimit
        self.maxRetries = max(0, min(maxRetries, 3))
    }
}

public protocol SecretStore: Sendable {
    func save(secret: String, account: String) throws
    func load(account: String) -> String?
    func delete(account: String) throws
}

public struct KeychainSecretStore: SecretStore {
    public let service: String

    public init(service: String = "com.nanonigit.NetworkISPRMac.ai") {
        self.service = RuntimeStorage.keychainService(service)
    }

    public func save(secret: String, account: String) throws {
        try? delete(account: account)
        let data = Data(secret.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: data
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw AIProviderError.keychainError(status)
        }
    }

    public func load(account: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public func delete(account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw AIProviderError.keychainError(status)
        }
    }
}

public enum AIProviderError: Error, LocalizedError, Sendable, Equatable {
    case outputLimitReached
    case approvalRequired
    case missingAPIKey(AIProviderKind)
    case invalidResponse(String)
    case httpError(Int, String)
    case keychainError(OSStatus)

    public var errorDescription: String? { localizedErrorDescription(using: .current) }

    func localizedErrorDescription(using localization: Localization) -> String? {
        switch self {
        case .outputLimitReached:
            return localization.text("The model reached its output limit. The report is incomplete.")
        case .approvalRequired:
            return localization.text("Explicit user approval is required before sending traffic data to a cloud AI provider.")
        case .missingAPIKey(let kind):
            return localization.format("API key is not configured for %@.", kind.rawValue)
        case .invalidResponse(let detail):
            return localization.format("Invalid AI provider response: %@", localization.text(detail))
        case .httpError(let status, let snippet):
            return localization.format("AI provider returned HTTP %@: %@", String(status), snippet)
        case .keychainError(let code):
            return localization.format("Keychain error (OSStatus %@).", String(code))
        }
    }
}

public struct AIUsageEstimate: Sendable, Equatable {
    public let promptTokens: Int
    public let completionTokens: Int
    public let estimatedUSD: Double

    public init(promptTokens: Int, completionTokens: Int, estimatedUSD: Double) {
        self.promptTokens = promptTokens
        self.completionTokens = completionTokens
        self.estimatedUSD = estimatedUSD
    }

    public static func estimate(kind: AIProviderKind, promptText: String, completionText: String) -> AIUsageEstimate {
        let inTok = max(1, promptText.count / 4)
        let outTok = max(1, completionText.count / 4)
        if kind.isLocal {
            return AIUsageEstimate(promptTokens: inTok, completionTokens: outTok, estimatedUSD: 0)
        }
        // Conservative approximate per-1M-token rates for budgeting visibility
        let (inPerM, outPerM): (Double, Double)
        switch kind {
        case .openAI, .openAICompatible: (inPerM, outPerM) = (0.15, 0.60)
        case .anthropic: (inPerM, outPerM) = (3.00, 15.00)
        case .gemini: (inPerM, outPerM) = (0.15, 0.60)
        default: (inPerM, outPerM) = (0, 0)
        }
        let cost = (Double(inTok) / 1_000_000.0) * inPerM + (Double(outTok) / 1_000_000.0) * outPerM
        return AIUsageEstimate(promptTokens: inTok, completionTokens: outTok, estimatedUSD: cost)
    }
}

public struct AICompletionResult: Sendable, Equatable {
    public let provider: AIProviderKind
    public let model: String
    public let text: String
    public let usage: AIUsageEstimate
    public let maskedBeforeSend: Bool
}

private struct OllamaStreamEvent: Decodable {
    struct Message: Decodable {
        let content: String?
    }
    let message: Message?
    let done: Bool?
    let done_reason: String?
    let error: String?
}

private actor AIStreamResponse {
    private let kind: AIProviderKind
    private var dataLines: [String] = []

    init(kind: AIProviderKind) { self.kind = kind }

    private var text = ""
    private var done = false

    func receive(_ line: Data, onTextChunk: @MainActor @Sendable (String) -> Void) async throws -> Bool {
        try Task.checkCancellation()
        let chunk: String
        if kind == .ollama {
            if line.allSatisfy({ $0 == 0x20 || $0 == 0x09 || $0 == 0x0D }) { return true }
            guard let event = try? JSONDecoder().decode(OllamaStreamEvent.self, from: line), event.error == nil else {
                throw AIProviderError.invalidResponse("Invalid Ollama stream event.")
            }
            if event.done_reason == "length" { throw AIProviderError.outputLimitReached }
            chunk = event.message?.content ?? ""
            done = event.done == true
        } else {
            guard var field = String(data: line, encoding: .utf8) else { throw invalidEvent }
            if field.last == "\r" { field.removeLast() }
            if field.hasPrefix("data:") {
                dataLines.append(String(field.dropFirst(5)))
                return true
            }
            guard field.isEmpty, !dataLines.isEmpty else { return true }
            let payload = dataLines.joined(separator: "\n")
            dataLines.removeAll(keepingCapacity: true)
            chunk = try eventText(payload)
        }
        if !chunk.isEmpty {
            text.append(chunk)
            await onTextChunk(chunk)
        }
        return !done
    }

    private var invalidEvent: AIProviderError {
        .invalidResponse("Invalid or incomplete AI stream event.")
    }

    private func eventText(_ payload: String) throws -> String {
        typealias Object = [String: Any]
        if (kind == .openAI || kind == .openAICompatible || kind.isLocal),
           payload.trimmingCharacters(in: .whitespaces) == "[DONE]" {
            done = true
            return ""
        }
        guard let event = try? JSONSerialization.jsonObject(with: Data(payload.utf8)) as? Object,
              event["error"] == nil else { throw invalidEvent }
        switch kind {
        case .openAI, .openAICompatible, .lmStudio, .mlx, .llamaCpp:
            guard let choices = event["choices"] as? [Object] else { throw invalidEvent }
            guard let choice = choices.first else { return "" }
            if kind.isLocal, choice["finish_reason"] as? String == "length" { throw AIProviderError.outputLimitReached }
            if let reason = choice["finish_reason"] as? String, reason != "stop" { throw invalidEvent }
            return (choice["delta"] as? Object)?["content"] as? String ?? ""
        case .anthropic:
            guard let type = event["type"] as? String, type != "error" else { throw invalidEvent }
            let delta = event["delta"] as? Object
            if let reason = delta?["stop_reason"] as? String,
               !["end_turn", "stop_sequence"].contains(reason) { throw invalidEvent }
            done = type == "message_stop"
            guard type == "content_block_delta", delta?["type"] as? String == "text_delta" else { return "" }
            return delta?["text"] as? String ?? ""
        case .gemini:
            guard let candidate = (event["candidates"] as? [Object])?.first else { throw invalidEvent }
            if let reason = candidate["finishReason"] as? String {
                guard reason == "STOP" else { throw invalidEvent }
                done = true
            }
            let parts = (candidate["content"] as? Object)?["parts"] as? [Object] ?? []
            return parts.compactMap { $0["thought"] as? Bool == true ? nil : $0["text"] as? String }.joined()
        default:
            throw invalidEvent
        }
    }

    func canRetry() -> Bool { text.isEmpty && dataLines.isEmpty }

    func completedText() throws -> String {
        try Task.checkCancellation()
        guard done, !text.isEmpty else {
            throw AIProviderError.invalidResponse("AI stream ended without a complete answer.")
        }
        return text
    }
}

public actor AIClient {
    private let transport: HTTPTransport
    private let secretStore: SecretStore
    private let securityPolicy: SecurityPolicyEngine

    public init(
        transport: HTTPTransport = NoRedirectHTTPTransport(timeoutSeconds: 45),
        secretStore: SecretStore = KeychainSecretStore(),
        securityPolicy: SecurityPolicyEngine = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)
    ) {
        self.transport = transport
        self.secretStore = secretStore
        self.securityPolicy = securityPolicy
    }

    public func complete(
        systemPrompt: String,
        userPrompt: String,
        config: AIProviderConfig,
        reportField: String? = nil,
        reportChoices: [String]? = nil,
        onTextChunk: (@MainActor @Sendable (String) -> Void)? = nil
    ) async throws -> AICompletionResult {
        let (operation, scope, localEndpoint) = policyTarget(config)
        let approvalID = config.explicitSendApproved ? UUID().uuidString : nil
        try await authorizeCompletion(operation, scope: scope, localEndpoint: localEndpoint,
                                      explicitlyApproved: config.explicitSendApproved, approvalID: approvalID)

        let apiKey: String?
        if localEndpoint {
            apiKey = secretStore.load(account: config.kind.rawValue)
        } else {
            guard let stored = secretStore.load(account: config.kind.rawValue), !stored.isEmpty else {
                throw AIProviderError.missingAPIKey(config.kind)
            }
            apiKey = stored
        }

        let safeUserPrompt = config.maskSensitiveBeforeSend ? SensitiveDataMasker.maskText(userPrompt) : userPrompt
        let streamingTransport = (!config.kind.isLocal || localEndpoint) && onTextChunk != nil
            ? transport as? HTTPLineStreamingTransport : nil
        let request = try buildRequest(
            config: config,
            apiKey: apiKey,
            systemPrompt: systemPrompt,
            userPrompt: safeUserPrompt,
            reportField: reportField, reportChoices: reportChoices, stream: streamingTransport != nil
        )

        let retries = max(0, min(config.maxRetries, 3))
        var attempt = 0
        while true {
            try Task.checkCancellation()
            if attempt > 0 {
                try await authorizeCompletion(operation, scope: scope, localEndpoint: localEndpoint,
                                              explicitlyApproved: config.explicitSendApproved, approvalID: approvalID)
                try Task.checkCancellation()
            }

            let response: HTTPExecutionResponse
            do {
                if let streamingTransport, let onTextChunk {
                    let stream = AIStreamResponse(kind: config.kind)
                    do {
                        try await streamingTransport.streamLines(request) { status, retryAfter in
                            guard (200..<300).contains(status) else {
                                throw StreamStatusError(code: status, retryAfter: retryAfter)
                            }
                        } receive: { line in
                            try await stream.receive(line, onTextChunk: onTextChunk)
                        }
                    } catch let failure as StreamStatusError {
                        if !config.kind.isLocal, attempt < retries,
                           let delay = Self.retryDelay(status: failure.code, retryAfter: failure.retryAfter) {
                            try await Task.sleep(for: delay)
                            attempt += 1
                            continue
                        }
                        throw AIProviderError.httpError(failure.code, "")
                    } catch let error as URLError where error.code != .cancelled {
                        // Once output begins, even a connection error must never replay the prompt.
                        let canRetry = await stream.canRetry()
                        if config.kind.isLocal || !canRetry {
                            throw AIProviderError.invalidResponse("AI stream interrupted.")
                        }
                        throw error
                    }
                    let text = try await stream.completedText()
                    let usage = AIUsageEstimate.estimate(kind: config.kind, promptText: systemPrompt + safeUserPrompt,
                                                         completionText: text)
                    return AICompletionResult(provider: config.kind, model: config.model, text: text, usage: usage,
                                              maskedBeforeSend: config.maskSensitiveBeforeSend)
                }
                response = try await transport.send(request)
            } catch let error as URLError where error.code == .cancelled {
                throw CancellationError()
            } catch {
                try Task.checkCancellation()
                guard attempt < retries, let error = error as? URLError,
                      [.cannotFindHost, .cannotConnectToHost, .dnsLookupFailed].contains(error.code) else { throw error }
                try await Task.sleep(for: .milliseconds(250))
                attempt += 1
                continue
            }
            try Task.checkCancellation()
            guard (200..<300).contains(response.statusCode) else {
                if attempt < retries, let delay = Self.retryDelay(for: response) {
                    try await Task.sleep(for: delay)
                    attempt += 1
                    continue
                }
                throw AIProviderError.httpError(response.statusCode, String(response.bodyPreview.prefix(200)))
            }
            let text = try extractText(kind: config.kind, data: response.body)
            let usage = AIUsageEstimate.estimate(
                kind: config.kind,
                promptText: systemPrompt + safeUserPrompt,
                completionText: text
            )
            return AICompletionResult(provider: config.kind, model: config.model, text: text, usage: usage,
                                      maskedBeforeSend: config.maskSensitiveBeforeSend)
        }
    }

    private func authorizeCompletion(_ operation: SecurityOperation, scope: String, localEndpoint: Bool,
                                     explicitlyApproved: Bool, approvalID: String?) async throws {
        try Task.checkCancellation()
        if localEndpoint {
            try await securityPolicy.require(operation, scope: scope, now: Date(),
                                             operationApproved: explicitlyApproved, approvalID: approvalID)
            return
        }
        do {
            try await authorizeRemoteAI(host: scope, approvalID: explicitlyApproved ? approvalID : nil)
        } catch SecurityPolicyError.approvalRequired(.cloudAITransmission, _) {
            throw AIProviderError.approvalRequired
        }
    }

    private func authorizeRemoteAI(host: String, approvalID: String?) async throws {
        try await securityPolicy.requireAll([
            SecurityPolicyRequirement(.cloudAITransmission, scope: host),
            SecurityPolicyRequirement(.networkIsolation, scope: "AI \(host)")
        ], explicitCloudApprovalID: approvalID)
    }

    private struct StreamStatusError: Error {
        let code: Int
        let retryAfter: String?
    }

    private static func retryDelay(for response: HTTPExecutionResponse) -> Duration? {
        let header = response.headers.first { $0.name.caseInsensitiveCompare("Retry-After") == .orderedSame }
        return retryDelay(status: response.statusCode, retryAfter: header?.value)
    }

    private static func retryDelay(status: Int, retryAfter: String?) -> Duration? {
        guard status == 429 || status == 503 else { return nil }
        guard let header = retryAfter else { return .milliseconds(250) }
        guard let seconds = Int(header.trimmingCharacters(in: .whitespaces)),
              (0...30).contains(seconds) else { return nil }
        return .seconds(seconds)
    }

    public func listLocalModels(config: AIProviderConfig) async throws -> [String] {
        guard config.kind.isLocal else { return [] }
        let (operation, scope, localEndpoint) = policyTarget(config)
        if localEndpoint {
            try await securityPolicy.require(operation, scope: scope)
        } else {
            try await authorizeRemoteAI(host: scope, approvalID: nil)
        }
        let base = config.baseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let urlString: String
        switch config.kind {
        case .ollama:
            urlString = "\(base)/api/tags"
        case .lmStudio, .mlx, .llamaCpp:
            urlString = "\(base)/v1/models"
        default:
            return []
        }
        let res = try await transport.send(HTTPExecutionRequest(method: "GET", urlString: urlString))
        guard (200..<300).contains(res.statusCode) else {
            throw AIProviderError.httpError(res.statusCode, "")
        }
        guard let json = try? JSONSerialization.jsonObject(with: res.body) as? [String: Any] else {
            throw AIProviderError.invalidResponse("Invalid local model list.")
        }
        if let models = json["models"] as? [[String: Any]] {
            return models.compactMap { $0["name"] as? String }.sorted()
        }
        if let data = json["data"] as? [[String: Any]] {
            return data.compactMap { $0["id"] as? String }.sorted()
        }
        throw AIProviderError.invalidResponse("Missing local model list.")
    }

    public func explainLocally(_ candidate: AnomalyCandidate, config: AIProviderConfig,
                               language: InterfaceLanguage) async throws -> String {
        guard policyTarget(config).2 else {
            throw AIProviderError.invalidResponse(Localization(language: language).text("Select a local model on this Mac."))
        }
        let japanese = language == .japanese
        let choice = try await evidenceCheck(kinds: [candidate.kind], japanese: japanese, config: config)
        try Task.checkCancellation()
        return choice.display(japanese: japanese, ids: [candidate.flowID])
    }

    func evidenceCheck(kinds: [AnomalyCandidateKind], japanese: Bool, config: AIProviderConfig) async throws -> EvidenceCheck {
        // Raw text, host names and identifiers are not needed for choosing a follow-up.
        let input = String(decoding: try JSONEncoder().encode(kinds.map(\.rawValue)), as: UTF8.self)
        let answer = try await localReportExplanation(input, question: EvidenceCheck.instruction(japanese: japanese),
                                                      japanese: japanese, config: config)
        guard let choice = EvidenceCheck(rawValue: answer.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw AIProviderError.invalidResponse(japanese ? "根拠を確認できません。生成未完了。" : "Unverified response. Generation incomplete.")
        }
        return choice
    }

    private func policyTarget(_ config: AIProviderConfig) -> (SecurityOperation, String, Bool) {
        let components = URLComponents(string: config.baseURL)
        let host = components?.host?.lowercased() ?? config.baseURL.lowercased()
        let loopback = Self.isLoopbackHost(host)
        let isLocalEndpoint = config.kind.isLocal && loopback
        let operation: SecurityOperation = isLocalEndpoint ? .localLLMUse : .cloudAITransmission
        return (operation, host.isEmpty ? config.baseURL : host, isLocalEndpoint)
    }

    private static func isLoopbackHost(_ host: String) -> Bool {
        if host == "localhost" || host.hasSuffix(".localhost") || host == "::1" || host == "[::1]" {
            return true
        }
        var address = in_addr()
        let isIPv4Address = host.withCString { inet_pton(AF_INET, $0, &address) } == 1
        return isIPv4Address && (UInt32(bigEndian: address.s_addr) >> 24) == 127
    }

    private func buildRequest(
        config: AIProviderConfig,
        apiKey: String?,
        systemPrompt: String,
        userPrompt: String,
        reportField: String?, reportChoices: [String]?, stream: Bool
    ) throws -> HTTPExecutionRequest {
        let base = config.baseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let limit = config.kind.isLocal ? config.localOutputTokenLimit : nil
        if let limit, limit <= 0 { throw AIProviderError.invalidResponse("Expected a positive token limit.") }
        switch config.kind {
        case .openAI, .openAICompatible, .lmStudio, .mlx, .llamaCpp:
            var headers = [HTTPHeader(name: "Content-Type", value: "application/json")]
            if let apiKey, !apiKey.isEmpty {
                headers.append(HTTPHeader(name: "Authorization", value: "Bearer \(apiKey)"))
            }
            var payload: [String: Any] = [
                "model": config.model,
                "messages": [
                    ["role": "system", "content": systemPrompt],
                    ["role": "user", "content": userPrompt]
                ],
                "stream": stream,
                "temperature": 0.2
            ]
            if let limit { payload["max_tokens"] = limit }
            let body = try JSONSerialization.data(withJSONObject: payload)
            return HTTPExecutionRequest(method: "POST", urlString: "\(base)/v1/chat/completions", headers: headers, body: body)

        case .anthropic:
            let headers = [
                HTTPHeader(name: "Content-Type", value: "application/json"),
                HTTPHeader(name: "x-api-key", value: apiKey ?? ""),
                HTTPHeader(name: "anthropic-version", value: "2023-06-01")
            ]
            let payload: [String: Any] = [
                "model": config.model,
                "stream": stream,
                "max_tokens": 2048,
                "system": systemPrompt,
                "messages": [["role": "user", "content": userPrompt]]
            ]
            let body = try JSONSerialization.data(withJSONObject: payload)
            return HTTPExecutionRequest(method: "POST", urlString: "\(base)/v1/messages", headers: headers, body: body)

        case .gemini:
            let headers = [HTTPHeader(name: "Content-Type", value: "application/json")]
            let payload: [String: Any] = [
                "systemInstruction": ["parts": [["text": systemPrompt]]],
                "contents": [["parts": [["text": userPrompt]]]]
            ]
            let body = try JSONSerialization.data(withJSONObject: payload)
            let action = stream ? "streamGenerateContent?alt=sse&" : "generateContent?"
            let url = "\(base)/v1beta/models/\(config.model):\(action)key=\(apiKey ?? "")"
            return HTTPExecutionRequest(method: "POST", urlString: url, headers: headers, body: body)

        case .ollama:
            let headers = [HTTPHeader(name: "Content-Type", value: "application/json")]
            var messages: [[String: String]] = []
            if !systemPrompt.isEmpty {
                messages.append(["role": "system", "content": systemPrompt])
            }
            messages.append(["role": "user", "content": userPrompt])
            var payload: [String: Any] = [
                "model": config.model,
                "stream": stream,
                "think": false,
                "messages": messages
            ]
            if let reportField {
                var field: [String: Any] = ["type": "string"]
                if let reportChoices { field["enum"] = reportChoices }
                payload["format"] = ["type": "object", "properties": [reportField: field],
                                     "required": [reportField]]
            }
            if let limit { payload["options"] = ["num_predict": limit] }
            let body = try JSONSerialization.data(withJSONObject: payload)
            return HTTPExecutionRequest(method: "POST", urlString: "\(base)/api/chat", headers: headers, body: body)
        }
    }

    private func extractText(kind: AIProviderKind, data: Data) throws -> String {
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw AIProviderError.invalidResponse("Non-JSON response body.")
        }
        switch kind {
        case .openAI, .openAICompatible, .lmStudio, .mlx, .llamaCpp:
            if (json["choices"] as? [[String: Any]])?.first?["finish_reason"] as? String == "length" {
                throw AIProviderError.outputLimitReached
            }
            if let choices = json["choices"] as? [[String: Any]],
               let message = choices.first?["message"] as? [String: Any],
               let content = message["content"] as? String {
                return content
            }
        case .anthropic:
            if let content = json["content"] as? [[String: Any]],
               let text = content.first?["text"] as? String {
                return text
            }
        case .gemini:
            if let candidates = json["candidates"] as? [[String: Any]],
               let content = candidates.first?["content"] as? [String: Any],
               let parts = content["parts"] as? [[String: Any]],
               let text = parts.first?["text"] as? String {
                return text
            }
        case .ollama:
            if json["done_reason"] as? String == "length" { throw AIProviderError.outputLimitReached }
            if let message = json["message"] as? [String: Any],
               let content = message["content"] as? String {
                return content
            }
        }
        throw AIProviderError.invalidResponse(Localization.current.format("Expected text field not found for %@.", kind.rawValue))
    }
}

extension AIClient {
    func localReportExplanation(_ evidence: String, question: String, japanese: Bool, config: AIProviderConfig) async throws -> String {
        guard policyTarget(config).2 else { throw AIProviderError.invalidResponse("Local AI only") }
        var local = config
        local.explicitSendApproved = false
        local.maxRetries = 0
        let key = japanese ? "hypothesis_in_Japanese" : "hypothesis_in_English"
        let result = try await complete(systemPrompt: question,
            userPrompt: evidence,
            config: local, reportField: key, reportChoices: EvidenceCheck.allCases.map(\.rawValue))
        guard local.kind == .ollama else { return result.text }
        let values = try JSONDecoder().decode([String: String].self, from: Data(result.text.utf8))
        guard let answer = values[key], !answer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw AIProviderError.invalidResponse("Incomplete report")
        }
        return answer
    }
}

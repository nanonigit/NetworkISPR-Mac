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

    public init(
        kind: AIProviderKind = .ollama,
        baseURL: String? = nil,
        model: String? = nil,
        maskSensitiveBeforeSend: Bool = true,
        explicitSendApproved: Bool = false,
        maxRetries: Int = 1
    ) {
        self.kind = kind
        self.baseURL = baseURL ?? kind.defaultBaseURL
        self.model = model ?? kind.defaultModel
        self.maskSensitiveBeforeSend = maskSensitiveBeforeSend
        self.explicitSendApproved = explicitSendApproved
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
    case approvalRequired
    case missingAPIKey(AIProviderKind)
    case invalidResponse(String)
    case httpError(Int, String)
    case keychainError(OSStatus)

    public var errorDescription: String? {
        switch self {
        case .approvalRequired:
            return "Explicit user approval is required before sending traffic data to a cloud AI provider."
        case .missingAPIKey(let kind):
            return "API key is not configured for \(kind.rawValue)."
        case .invalidResponse(let detail):
            return "Invalid AI provider response: \(detail)"
        case .httpError(let status, let snippet):
            return "AI provider returned HTTP \(status): \(snippet)"
        case .keychainError(let code):
            return "Keychain error (OSStatus \(code))."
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
    let error: String?
}

private actor OllamaStreamResponse {
    private var text = ""
    private var done = false

    func receive(_ line: Data, onTextChunk: @MainActor @Sendable (String) -> Void) async throws -> Bool {
        try Task.checkCancellation()
        if line.allSatisfy({ $0 == 0x20 || $0 == 0x09 || $0 == 0x0D }) { return true }
        guard let event = try? JSONDecoder().decode(OllamaStreamEvent.self, from: line) else {
            throw AIProviderError.invalidResponse("Malformed Ollama stream event.")
        }
        guard event.error == nil else {
            throw AIProviderError.invalidResponse("Ollama reported a streaming error.")
        }
        if let content = event.message?.content, !content.isEmpty {
            text.append(content)
            await onTextChunk(content)
        }
        done = event.done == true
        return !done
    }

    func completedText() throws -> String {
        try Task.checkCancellation()
        guard done, !text.isEmpty else {
            throw AIProviderError.invalidResponse("Ollama stream ended without a complete answer.")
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
        let streamingTransport = config.kind == .ollama && localEndpoint && onTextChunk != nil
            ? transport as? HTTPLineStreamingTransport : nil
        let request = try buildRequest(
            config: config,
            apiKey: apiKey,
            systemPrompt: systemPrompt,
            userPrompt: safeUserPrompt,
            stream: streamingTransport != nil
        )

        if let streamingTransport, let onTextChunk {
            let response = OllamaStreamResponse()
            do {
                try await streamingTransport.streamLines(request) { status in
                    guard (200..<300).contains(status) else {
                        throw AIProviderError.httpError(status, "")
                    }
                } receive: { line in
                    try await response.receive(line, onTextChunk: onTextChunk)
                }
            } catch let error as URLError where error.code == .cancelled {
                throw CancellationError()
            }
            let text = try await response.completedText()
            let usage = AIUsageEstimate.estimate(kind: config.kind, promptText: systemPrompt + safeUserPrompt,
                                                 completionText: text)
            return AICompletionResult(provider: config.kind, model: config.model, text: text, usage: usage,
                                      maskedBeforeSend: config.maskSensitiveBeforeSend)
        }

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

    private static func retryDelay(for response: HTTPExecutionResponse) -> Duration? {
        guard response.statusCode == 429 || response.statusCode == 503 else { return nil }
        guard let header = response.headers.first(where: { $0.name.caseInsensitiveCompare("Retry-After") == .orderedSame }) else {
            return .milliseconds(250)
        }
        guard let seconds = Int(header.value.trimmingCharacters(in: .whitespaces)),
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
        guard (200..<300).contains(res.statusCode),
              let json = try? JSONSerialization.jsonObject(with: res.body) as? [String: Any] else {
            return []
        }
        if let models = json["models"] as? [[String: Any]] {
            return models.compactMap { $0["name"] as? String }.sorted()
        }
        if let data = json["data"] as? [[String: Any]] {
            return data.compactMap { $0["id"] as? String }.sorted()
        }
        return []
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
        stream: Bool
    ) throws -> HTTPExecutionRequest {
        let base = config.baseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        switch config.kind {
        case .openAI, .openAICompatible, .lmStudio, .mlx, .llamaCpp:
            var headers = [HTTPHeader(name: "Content-Type", value: "application/json")]
            if let apiKey, !apiKey.isEmpty {
                headers.append(HTTPHeader(name: "Authorization", value: "Bearer \(apiKey)"))
            }
            let payload: [String: Any] = [
                "model": config.model,
                "messages": [
                    ["role": "system", "content": systemPrompt],
                    ["role": "user", "content": userPrompt]
                ],
                "temperature": 0.2
            ]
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
            let url = "\(base)/v1beta/models/\(config.model):generateContent?key=\(apiKey ?? "")"
            return HTTPExecutionRequest(method: "POST", urlString: url, headers: headers, body: body)

        case .ollama:
            let headers = [HTTPHeader(name: "Content-Type", value: "application/json")]
            var messages: [[String: String]] = []
            if !systemPrompt.isEmpty {
                messages.append(["role": "system", "content": systemPrompt])
            }
            messages.append(["role": "user", "content": userPrompt])
            let payload: [String: Any] = [
                "model": config.model,
                "stream": stream,
                "think": false,
                "messages": messages
            ]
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
            if let message = json["message"] as? [String: Any],
               let content = message["content"] as? String {
                return content
            }
        }
        throw AIProviderError.invalidResponse("Expected text field not found for \(kind.rawValue).")
    }
}

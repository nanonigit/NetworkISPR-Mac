import Foundation

public struct TrafficRuleMatcher: Codable, Sendable, Equatable {
    public var hostContains: String
    public var pathContains: String
    public var methods: [String]
    public var scheme: String?

    public init(
        hostContains: String = "",
        pathContains: String = "",
        methods: [String] = [],
        scheme: String? = nil
    ) {
        self.hostContains = hostContains
        self.pathContains = pathContains
        self.methods = methods.map { $0.uppercased() }.filter { !$0.isEmpty }
        self.scheme = scheme?.lowercased()
    }

    public func matches(_ flow: HTTPFlow) -> Bool {
        if !hostContains.isEmpty && !flow.host.localizedCaseInsensitiveContains(hostContains) {
            return false
        }
        if !pathContains.isEmpty && !flow.path.localizedCaseInsensitiveContains(pathContains) {
            return false
        }
        if !methods.isEmpty && !methods.contains(flow.method.uppercased()) {
            return false
        }
        if let scheme, !scheme.isEmpty, flow.scheme.lowercased() != scheme {
            return false
        }
        return true
    }
}

public enum RulePhase: String, Codable, CaseIterable, Identifiable, Sendable {
    case request
    case response
    case both
    public var id: String { rawValue }
}

public struct RewriteRule: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public var name: String
    public var enabled: Bool
    public var priority: Int
    public var phase: RulePhase
    public var matcher: TrafficRuleMatcher
    public var setHeaders: [HTTPHeader]
    public var removeHeaderNames: [String]
    public var bodyFind: String?
    public var bodyReplace: String?
    public var statusCodeOverride: Int?
    public var pathReplacement: String?
    public var bodyRegex: Bool?
    public var jsonKey: String?
    public var jsonValue: String?

    func accepts(_ body: Data) -> Bool {
        guard let key = jsonKey, !key.isEmpty else { return true }
        guard let json = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let value = json[key] else { return false }
        if let string = value as? String { return string == jsonValue }
        guard let encoded = try? JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed]) else { return false }
        return String(decoding: encoded, as: UTF8.self) == jsonValue
    }

    public init(
        id: String = UUID().uuidString,
        name: String,
        enabled: Bool = true,
        priority: Int = 100,
        phase: RulePhase = .request,
        matcher: TrafficRuleMatcher = TrafficRuleMatcher(),
        setHeaders: [HTTPHeader] = [],
        removeHeaderNames: [String] = [],
        bodyFind: String? = nil,
        bodyReplace: String? = nil,
        statusCodeOverride: Int? = nil
    ) {
        self.id = id
        self.name = name
        self.enabled = enabled
        self.priority = priority
        self.phase = phase
        self.matcher = matcher
        self.setHeaders = setHeaders
        self.removeHeaderNames = removeHeaderNames
        self.bodyFind = bodyFind
        self.bodyReplace = bodyReplace
        self.statusCodeOverride = statusCodeOverride
    }
}

public struct MapLocalRule: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public var name: String
    public var enabled: Bool
    public var priority: Int
    public var matcher: TrafficRuleMatcher
    public var localFilePath: String
    public var statusCode: Int
    public var contentType: String

    public init(
        id: String = UUID().uuidString,
        name: String,
        enabled: Bool = true,
        priority: Int = 50,
        matcher: TrafficRuleMatcher,
        localFilePath: String,
        statusCode: Int = 200,
        contentType: String = "application/json"
    ) {
        self.id = id
        self.name = name
        self.enabled = enabled
        self.priority = priority
        self.matcher = matcher
        self.localFilePath = localFilePath
        self.statusCode = statusCode
        self.contentType = contentType
    }
}

public struct MapRemoteRule: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public var name: String
    public var enabled: Bool
    public var priority: Int
    public var matcher: TrafficRuleMatcher
    public var destinationScheme: String
    public var destinationHost: String
    public var destinationPort: Int
    public var destinationPathPrefix: String?

    public init(
        id: String = UUID().uuidString,
        name: String,
        enabled: Bool = true,
        priority: Int = 60,
        matcher: TrafficRuleMatcher,
        destinationScheme: String = "https",
        destinationHost: String,
        destinationPort: Int = 443,
        destinationPathPrefix: String? = nil
    ) {
        self.id = id
        self.name = name
        self.enabled = enabled
        self.priority = priority
        self.matcher = matcher
        self.destinationScheme = destinationScheme.lowercased()
        self.destinationHost = destinationHost
        self.destinationPort = max(1, min(destinationPort, 65535))
        self.destinationPathPrefix = destinationPathPrefix
    }
}

public struct BreakpointRule: Identifiable, Codable, Sendable, Equatable {
    public var timeoutSeconds: Int?
    public let id: String
    public var name: String
    public var enabled: Bool
    public var phase: RulePhase
    public var matcher: TrafficRuleMatcher

    public init(
        id: String = UUID().uuidString,
        name: String,
        enabled: Bool = true,
        phase: RulePhase = .request,
        matcher: TrafficRuleMatcher = TrafficRuleMatcher()
    ) {
        self.id = id
        self.name = name
        self.enabled = enabled
        self.phase = phase
        self.matcher = matcher
    }
}

public enum BreakpointAction: Sendable, Equatable {
    case resumeOriginal
    case resumeEdited(headers: [HTTPHeader], body: Data, statusCode: Int?)
    case abort
}

public enum ThrottlePreset: String, Codable, CaseIterable, Identifiable, Sendable {
    case off = "Off"
    case wifi = "Wi-Fi"
    case lte = "4G LTE"
    case slow3G = "Slow 3G"
    case custom = "Custom"
    public var id: String { rawValue }
}

public struct ThrottleProfile: Codable, Sendable, Equatable {
    public var enabled: Bool
    public var matcher: TrafficRuleMatcher?
    public var preset: ThrottlePreset
    public var latencyMs: Int
    public var downstreamKBps: Int
    public var upstreamKBps: Int
    public var packetLossPercent: Double

    public init(
        enabled: Bool = false,
        preset: ThrottlePreset = .off,
        latencyMs: Int = 0,
        downstreamKBps: Int = 0,
        upstreamKBps: Int = 0,
        packetLossPercent: Double = 0
    ) {
        self.enabled = enabled
        self.preset = preset
        self.latencyMs = max(0, min(latencyMs, 30_000))
        self.downstreamKBps = max(0, downstreamKBps)
        self.upstreamKBps = max(0, upstreamKBps)
        self.packetLossPercent = max(0, min(packetLossPercent, 100))
    }

    public static func forPreset(_ preset: ThrottlePreset) -> ThrottleProfile {
        switch preset {
        case .off:
            return ThrottleProfile(enabled: false, preset: .off, latencyMs: 0, downstreamKBps: 0, upstreamKBps: 0)
        case .wifi:
            return ThrottleProfile(enabled: true, preset: .wifi, latencyMs: 15, downstreamKBps: 6_250, upstreamKBps: 2_500)
        case .lte:
            return ThrottleProfile(enabled: true, preset: .lte, latencyMs: 60, downstreamKBps: 1_500, upstreamKBps: 500)
        case .slow3G:
            return ThrottleProfile(enabled: true, preset: .slow3G, latencyMs: 400, downstreamKBps: 50, upstreamKBps: 25)
        case .custom:
            return ThrottleProfile(enabled: true, preset: .custom, latencyMs: 100, downstreamKBps: 256, upstreamKBps: 128)
        }
    }

    public func estimatedDelayMs(requestBytes: Int, responseBytes: Int) -> Double {
        guard enabled else { return 0 }
        var total = Double(latencyMs)
        if upstreamKBps > 0 && requestBytes > 0 {
            total += (Double(requestBytes) / (Double(upstreamKBps) * 1024.0)) * 1000.0
        }
        if downstreamKBps > 0 && responseBytes > 0 {
            total += (Double(responseBytes) / (Double(downstreamKBps) * 1024.0)) * 1000.0
        }
        return total
    }
}

public struct TrafficRuleSet: Codable, Sendable, Equatable {
    public var rewriteRules: [RewriteRule]
    public var mapLocalRules: [MapLocalRule]
    public var mapRemoteRules: [MapRemoteRule]
    public var breakpointRules: [BreakpointRule]
    public var throttle: ThrottleProfile
    public var faultSimulation: FaultSimulationConfig

    public init(
        rewriteRules: [RewriteRule] = [],
        mapLocalRules: [MapLocalRule] = [],
        mapRemoteRules: [MapRemoteRule] = [],
        breakpointRules: [BreakpointRule] = [],
        throttle: ThrottleProfile = ThrottleProfile(),
        faultSimulation: FaultSimulationConfig = .disabled
    ) {
        self.rewriteRules = rewriteRules
        self.mapLocalRules = mapLocalRules
        self.mapRemoteRules = mapRemoteRules
        self.breakpointRules = breakpointRules
        self.throttle = throttle
        self.faultSimulation = faultSimulation
    }

    public mutating func disableAllFaults() {
        faultSimulation = .disabled
    }

    func save(to url: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(self)
        try SecureJSONFileWriter.write(data, to: url)
    }

    public static func load(from url: URL) -> TrafficRuleSet {
        guard let data = try? Data(contentsOf: url),
              let decoded = try? JSONDecoder().decode(TrafficRuleSet.self, from: data) else {
            return TrafficRuleSet()
        }
        return decoded
    }
}

public struct RequestEvaluationResult: Sendable, Equatable {
    public let flow: HTTPFlow
    public let matchedRuleIDs: [String]
    public let mappedLocalBody: Data?
    public let mappedLocalStatusCode: Int?
    public let mappedLocalContentType: String?
    public let loopPrevented: Bool
    public let breakpointMatchedID: String?
    public let estimatedThrottleDelayMs: Double
}

public struct ResponseEvaluationResult: Sendable, Equatable {
    public let flow: HTTPFlow
    public let matchedRuleIDs: [String]
    public let breakpointMatchedID: String?
    public let estimatedThrottleDelayMs: Double
}

public enum TrafficRuleEvaluator {
    public static let mapHopHeaderName = "X-NetworkISPR-Map-Hops"
    public static let maxMapHops = 3

    public static func evaluateRequest(_ input: HTTPFlow, rules: TrafficRuleSet) -> RequestEvaluationResult {
        var current = input
        var matched: [String] = []
        var mappedBody: Data?
        var mappedStatus: Int?
        var mappedContentType: String?
        var loopPrevented = false

        // 1. Map Local (highest precedence by priority)
        let activeMapLocals = rules.mapLocalRules
            .filter(\.enabled)
            .sorted { $0.priority < $1.priority }
        if let local = activeMapLocals.first(where: { $0.matcher.matches(current) }),
           let data = try? Data(contentsOf: URL(fileURLWithPath: local.localFilePath)) {
            matched.append(local.id)
            mappedBody = data
            mappedStatus = local.statusCode
            mappedContentType = local.contentType
            current = updatingFlow(
                current,
                statusCode: local.statusCode,
                responseHeaders: [HTTPHeader(name: "Content-Type", value: local.contentType)],
                responseBody: data
            )
        } else {
            // 2. Map Remote (with loop prevention)
            let activeMapRemotes = rules.mapRemoteRules
                .filter(\.enabled)
                .sorted { $0.priority < $1.priority }
            if let remote = activeMapRemotes.first(where: { $0.matcher.matches(current) }) {
                let currentHops = current.requestHeaders
                    .first { $0.name.caseInsensitiveCompare(mapHopHeaderName) == .orderedSame }
                    .flatMap { Int($0.value) } ?? 0
                let targetPath = remote.destinationPathPrefix.map { prefix in
                    prefix.hasSuffix("/") ? prefix + current.path.drop(while: { $0 == "/" }) : prefix + current.path
                } ?? current.path
                let isSelfLoop = remote.destinationScheme == current.scheme.lowercased()
                    && remote.destinationHost.caseInsensitiveCompare(current.host) == .orderedSame
                    && remote.destinationPort == current.port
                    && targetPath == current.path

                if isSelfLoop || currentHops >= maxMapHops {
                    loopPrevented = true
                } else {
                    matched.append(remote.id)
                    let updatedHeaders = upsertHeader(
                        current.requestHeaders,
                        name: mapHopHeaderName,
                        value: String(currentHops + 1)
                    )
                    current = HTTPFlow(
                        id: current.id,
                        startedAt: current.startedAt,
                        durationMs: current.durationMs,
                        method: current.method,
                        scheme: remote.destinationScheme,
                        host: remote.destinationHost,
                        port: remote.destinationPort,
                        path: targetPath,
                        httpVersion: current.httpVersion,
                        clientAddress: current.clientAddress,
                        serverAddress: current.serverAddress,
                        requestHeaders: updatedHeaders,
                        requestBody: current.requestBody,
                        statusCode: current.statusCode,
                        reasonPhrase: current.reasonPhrase,
                        responseHeaders: current.responseHeaders,
                        responseBody: current.responseBody,
                        tlsState: current.tlsState,
                        webSocketFrames: current.webSocketFrames,
                        tags: current.tags,
                        note: current.note
                    )
                }
            }
        }

        // 3. Request Rewrite rules (in priority order)
        let requestRewrites = rules.rewriteRules
            .filter { $0.enabled && ($0.phase == .request || $0.phase == .both) }
            .sorted { $0.priority < $1.priority }
        for rule in requestRewrites where rule.matcher.matches(current) && rule.accepts(current.requestBody) {
            matched.append(rule.id)
            let headers = applyHeaderEdits(current.requestHeaders, set: rule.setHeaders, remove: rule.removeHeaderNames)
            let body = applyBodyEdit(current.requestBody, find: rule.bodyFind, replace: rule.bodyReplace, regex: rule.bodyRegex == true)
            let path = rule.pathReplacement.flatMap { $0.hasPrefix("/") ? $0 : nil }
            current = updatingFlow(current, path: path, requestHeaders: headers, requestBody: body)
        }

        // 4. Breakpoint check
        let bp = rules.breakpointRules.first {
            $0.enabled && ($0.phase == .request || $0.phase == .both) && $0.matcher.matches(current)
        }

        let delay = rules.throttle.matcher?.matches(current) == false ? 0 : rules.throttle.estimatedDelayMs(requestBytes: current.requestBody.count, responseBytes: 0)

        return RequestEvaluationResult(
            flow: current,
            matchedRuleIDs: matched,
            mappedLocalBody: mappedBody,
            mappedLocalStatusCode: mappedStatus,
            mappedLocalContentType: mappedContentType,
            loopPrevented: loopPrevented,
            breakpointMatchedID: bp?.id,
            estimatedThrottleDelayMs: delay
        )
    }

    public static func evaluateResponse(_ input: HTTPFlow, rules: TrafficRuleSet) -> ResponseEvaluationResult {
        var current = input
        var matched: [String] = []

        let responseRewrites = rules.rewriteRules
            .filter { $0.enabled && ($0.phase == .response || $0.phase == .both) }
            .sorted { $0.priority < $1.priority }
        for rule in responseRewrites where rule.matcher.matches(current) && rule.accepts(current.responseBody) {
            matched.append(rule.id)
            let headers = applyHeaderEdits(current.responseHeaders, set: rule.setHeaders, remove: rule.removeHeaderNames)
            let body = applyBodyEdit(current.responseBody, find: rule.bodyFind, replace: rule.bodyReplace, regex: rule.bodyRegex == true)
            let status = rule.statusCodeOverride ?? current.statusCode
            current = updatingFlow(current, statusCode: status, responseHeaders: headers, responseBody: body)
        }

        let bp = rules.breakpointRules.first {
            $0.enabled && ($0.phase == .response || $0.phase == .both) && $0.matcher.matches(current)
        }
        let delay = rules.throttle.matcher?.matches(current) == false ? 0 : rules.throttle.estimatedDelayMs(requestBytes: 0, responseBytes: current.responseBody.count)

        return ResponseEvaluationResult(
            flow: current,
            matchedRuleIDs: matched,
            breakpointMatchedID: bp?.id,
            estimatedThrottleDelayMs: delay
        )
    }

    public static func applyBreakpointAction(_ action: BreakpointAction, to flow: HTTPFlow, phase: RulePhase) -> HTTPFlow? {
        switch action {
        case .resumeOriginal:
            return flow
        case .abort:
            return nil
        case .resumeEdited(let headers, let body, let statusCode):
            if phase == .request {
                return updatingFlow(flow, requestHeaders: headers, requestBody: body)
            } else {
                return updatingFlow(flow, statusCode: statusCode ?? flow.statusCode, responseHeaders: headers, responseBody: body)
            }
        }
    }

    private static func applyHeaderEdits(_ headers: [HTTPHeader], set: [HTTPHeader], remove: [String]) -> [HTTPHeader] {
        let removeSet = Set(remove.map { $0.lowercased() })
        var result = headers.filter { !removeSet.contains($0.name.lowercased()) }
        for item in set {
            result = upsertHeader(result, name: item.name, value: item.value)
        }
        return result
    }

    private static func upsertHeader(_ headers: [HTTPHeader], name: String, value: String) -> [HTTPHeader] {
        var copy = headers.filter { $0.name.caseInsensitiveCompare(name) != .orderedSame }
        copy.append(HTTPHeader(name: name, value: value))
        return copy
    }

    private static func applyBodyEdit(_ data: Data, find: String?, replace: String?, regex: Bool) -> Data {
        guard let find, !find.isEmpty, let replace, let text = String(data: data, encoding: .utf8) else {
            return data
        }
        if regex {
            guard let pattern = try? NSRegularExpression(pattern: find) else { return data }
            return Data(pattern.stringByReplacingMatches(in: text, range: NSRange(text.startIndex..., in: text),
                                                         withTemplate: NSRegularExpression.escapedTemplate(for: replace)).utf8)
        }
        return Data(text.replacingOccurrences(of: find, with: replace).utf8)
    }

    private static func updatingFlow(
        _ flow: HTTPFlow,
        path: String? = nil,
        requestHeaders: [HTTPHeader]? = nil,
        requestBody: Data? = nil,
        statusCode: Int? = nil,
        responseHeaders: [HTTPHeader]? = nil,
        responseBody: Data? = nil
    ) -> HTTPFlow {
        HTTPFlow(
            id: flow.id,
            startedAt: flow.startedAt,
            durationMs: flow.durationMs,
            method: flow.method,
            scheme: flow.scheme,
            host: flow.host,
            port: flow.port,
            path: path ?? flow.path,
            httpVersion: flow.httpVersion,
            clientAddress: flow.clientAddress,
            serverAddress: flow.serverAddress,
            requestHeaders: requestHeaders ?? flow.requestHeaders,
            requestBody: requestBody ?? flow.requestBody,
            statusCode: statusCode ?? flow.statusCode,
            reasonPhrase: flow.reasonPhrase,
            responseHeaders: responseHeaders ?? flow.responseHeaders,
            responseBody: responseBody ?? flow.responseBody,
            tlsState: flow.tlsState,
            webSocketFrames: flow.webSocketFrames,
            tags: flow.tags,
            note: flow.note
        )
    }
}

public struct FlowStructureNode: Identifiable, Sendable, Equatable {
    public let id: String
    public let title: String
    public let isHost: Bool
    public let flowIDs: [String]
    public let children: [FlowStructureNode]?

    public var totalFlowCount: Int {
        flowIDs.count + (children?.reduce(0) { $0 + $1.totalFlowCount } ?? 0)
    }
}

public enum FlowStructureBuilder {
    public static func buildTree(from flows: [HTTPFlow]) -> [FlowStructureNode] {
        let groupedByHost = Dictionary(grouping: flows) { "\($0.scheme)://\($0.host)" }
        return groupedByHost.keys.sorted().map { hostKey in
            let hostFlows = groupedByHost[hostKey] ?? []
            let groupedByFirstSegment = Dictionary(grouping: hostFlows) { flow -> String in
                let pathOnly = flow.path.split(separator: "?", maxSplits: 1).first.map(String.init) ?? "/"
                let segments = pathOnly.split(separator: "/")
                return segments.first.map { "/\($0)" } ?? "/"
            }
            let children = groupedByFirstSegment.keys.sorted().map { seg in
                let segFlows = groupedByFirstSegment[seg] ?? []
                return FlowStructureNode(
                    id: "\(hostKey)\(seg)",
                    title: seg,
                    isHost: false,
                    flowIDs: segFlows.map(\.id),
                    children: nil
                )
            }
            return FlowStructureNode(
                id: hostKey,
                title: hostKey,
                isHost: true,
                flowIDs: [],
                children: children
            )
        }
    }
}

import Foundation

public struct DeviceBaselineProfile: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let deviceIdentifier: String
    public let createdAt: Date
    public let trainingStartedAt: Date?
    public let trainingEndedAt: Date?
    public let targetLearningSeconds: Double
    public let observedSpanSeconds: Double
    public let conditionsNote: String
    public let sampleFlowCount: Int
    public let knownHosts: [String]
    public let knownProtocols: [String]
    public let knownMethods: [String]
    public let averageBytesPerFlow: Double
    public let maxObservedBytes: Int
    public let flowsPerMinute: Double
    public let isInsufficientData: Bool
    public let insufficiencyReason: String?

    public init(
        id: String = UUID().uuidString,
        deviceIdentifier: String,
        createdAt: Date = Date(),
        trainingStartedAt: Date? = nil,
        trainingEndedAt: Date? = nil,
        targetLearningSeconds: Double = 1800,
        observedSpanSeconds: Double,
        conditionsNote: String = "",
        sampleFlowCount: Int,
        knownHosts: [String],
        knownProtocols: [String],
        knownMethods: [String],
        averageBytesPerFlow: Double,
        maxObservedBytes: Int,
        flowsPerMinute: Double,
        isInsufficientData: Bool,
        insufficiencyReason: String?
    ) {
        self.id = id
        self.deviceIdentifier = deviceIdentifier
        self.createdAt = createdAt
        self.trainingStartedAt = trainingStartedAt
        self.trainingEndedAt = trainingEndedAt
        self.targetLearningSeconds = targetLearningSeconds
        self.observedSpanSeconds = observedSpanSeconds
        self.conditionsNote = conditionsNote
        self.sampleFlowCount = sampleFlowCount
        self.knownHosts = knownHosts
        self.knownProtocols = knownProtocols
        self.knownMethods = knownMethods
        self.averageBytesPerFlow = averageBytesPerFlow
        self.maxObservedBytes = maxObservedBytes
        self.flowsPerMinute = flowsPerMinute
        self.isInsufficientData = isInsufficientData
        self.insufficiencyReason = insufficiencyReason
    }
}

public enum AnomalyCandidateKind: String, Codable, Sendable {
    case newDestinationHost = "new_destination_host"
    case newProtocol = "new_protocol"
    case unexpectedMethod = "unexpected_method"
    case dataVolumeSpike = "data_volume_spike"
    case higherTrafficFrequency = "higher_traffic_frequency"
}

public struct AnomalyCandidate: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let flowID: String
    public let deviceIdentifier: String
    public let kind: AnomalyCandidateKind
    public let severity: FindingSeverity
    public let observedFact: String
    public let baselineReference: String
    public let hypothesisNote: String

    public init(
        id: String = UUID().uuidString,
        flowID: String,
        deviceIdentifier: String,
        kind: AnomalyCandidateKind,
        severity: FindingSeverity,
        observedFact: String,
        baselineReference: String,
        hypothesisNote: String
    ) {
        self.id = id
        self.deviceIdentifier = deviceIdentifier
        self.flowID = flowID
        self.kind = kind
        self.severity = severity
        self.observedFact = observedFact
        self.baselineReference = baselineReference
        self.hypothesisNote = hypothesisNote
    }
}

public struct BaselineEvaluationReport: Codable, Sendable, Equatable {
    public let profile: DeviceBaselineProfile
    public let evaluatedFlowCount: Int
    public let candidates: [AnomalyCandidate]
    public let insufficientBaselineWarning: String?
    public let evaluationTruncated: Bool
}

struct DeviceTrafficSample: Codable, Sendable {
    let id: String
    let startedAt: Date
    let method: String
    let scheme: String
    let host: String
    let httpVersion: String
    let clientAddress: String?
    let payloadBytes: Int
}

extension DeviceTrafficSample {
    init(flow: HTTPFlow) {
        self.init(id: flow.id, startedAt: flow.startedAt, method: flow.method, scheme: flow.scheme,
                  host: flow.host, httpVersion: flow.httpVersion, clientAddress: flow.clientAddress,
                  payloadBytes: flow.requestBody.count + flow.responseBody.count)
    }
}

/// Compare immutable snapshots in the same client scope, newest first.
public struct BaselineChange: Sendable, Equatable {
    public let previous: DeviceBaselineProfile
    public let current: DeviceBaselineProfile
    public let addedHosts: [String]
    public let removedHosts: [String]
    public let addedProtocols: [String]
    public let removedProtocols: [String]

    public init?(current: DeviceBaselineProfile, profiles: [DeviceBaselineProfile]) {
        guard let index = profiles.firstIndex(where: { $0.id == current.id }),
              let older = profiles.dropFirst(index + 1).first(where: {
                  $0.deviceIdentifier == current.deviceIdentifier && $0.id != current.id
              }) else { return nil }
        previous = older
        self.current = current
        addedHosts = Set(current.knownHosts).subtracting(older.knownHosts).sorted()
        removedHosts = Set(older.knownHosts).subtracting(current.knownHosts).sorted()
        addedProtocols = Set(current.knownProtocols).subtracting(older.knownProtocols).sorted()
        removedProtocols = Set(older.knownProtocols).subtracting(current.knownProtocols).sorted()
    }
}

public enum DeviceBaselineEngine {
    static let storedFlowLimit = 500
    static let evaluationScope = "device baseline evaluation"

    static func learnStoredFlows(
        database: FlowDatabase, deviceIdentifier: String, targetLearningSeconds: Double, conditionsNote: String
    ) async throws -> DeviceBaselineProfile {
        let duration = targetLearningSeconds.isFinite && targetLearningSeconds > 0 ? targetLearningSeconds : 1800
        let flows = try await database.fetchBaselineSamples(
            deviceIdentifier: deviceIdentifier, limit: storedFlowLimit + 1
        )
        let truncated: Bool
        if let latest = flows.first, let excluded = flows.dropFirst(storedFlowLimit).first {
            truncated = latest.startedAt.timeIntervalSince(excluded.startedAt) <= duration
        } else {
            truncated = false
        }
        return learnSamples(deviceIdentifier: deviceIdentifier, flows: Array(flows.prefix(storedFlowLimit)),
                             targetLearningSeconds: duration, conditionsNote: conditionsNote,
                             learningTruncated: truncated)
    }

    public static func evaluateStoredFlows(
        database: FlowDatabase, against profile: DeviceBaselineProfile, securityPolicy: SecurityPolicyEngine
    ) async throws -> BaselineEvaluationReport {
        try await securityPolicy.require(.trafficAnalysis, scope: evaluationScope)
        return try await evaluateAuthorizedStoredFlows(database: database, against: profile)
    }

    /// Used by the MCP entry point after its combined policy check.
    static func evaluateAuthorizedStoredFlows(
        database: FlowDatabase, against profile: DeviceBaselineProfile
    ) async throws -> BaselineEvaluationReport {
        let limit = storedFlowLimit
        let flows = try await database.fetchBaselineSamples(
            deviceIdentifier: profile.deviceIdentifier,
            startedAfter: profile.trainingEndedAt ?? profile.createdAt,
            limit: limit + 1
        )
        return evaluateSamples(flows: Array(flows.prefix(limit)), against: profile,
                               evaluationTruncated: flows.count > limit)
    }

    public static func learnBaseline(
        deviceIdentifier: String,
        flows: [HTTPFlow],
        targetLearningSeconds: Double = 1800,
        minSampleFlows: Int = 5,
        minObservedSpanSeconds: Double = 300,
        conditionsNote: String = "",
        learningTruncated: Bool = false
    ) -> DeviceBaselineProfile {
        learnSamples(deviceIdentifier: deviceIdentifier, flows: flows.map(DeviceTrafficSample.init(flow:)),
                     targetLearningSeconds: targetLearningSeconds, minSampleFlows: minSampleFlows,
                     minObservedSpanSeconds: minObservedSpanSeconds, conditionsNote: conditionsNote,
                     learningTruncated: learningTruncated)
    }

    private static func learnSamples(
        deviceIdentifier: String,
        flows: [DeviceTrafficSample],
        targetLearningSeconds: Double,
        minSampleFlows: Int = 5,
        minObservedSpanSeconds: Double = 300,
        conditionsNote: String,
        learningTruncated: Bool
    ) -> DeviceBaselineProfile {
        let learningDuration = targetLearningSeconds.isFinite && targetLearningSeconds > 0
            ? targetLearningSeconds : 1800
        let allDeviceFlows = filterFlows(flows, for: deviceIdentifier)
        let end = allDeviceFlows.map(\.startedAt).max()
        let start = end?.addingTimeInterval(-learningDuration)
        let deviceFlows = start.map { start in allDeviceFlows.filter { $0.startedAt >= start } } ?? []
        let first = deviceFlows.map(\.startedAt).min()
        let span: Double
        if let first, let last = end {
            span = max(0, last.timeIntervalSince(first))
        } else {
            span = 0
        }

        let hosts = Array(Set(deviceFlows.map(\.host))).sorted()
        let protocols = Array(Set(deviceFlows.map { "\($0.scheme)/\($0.httpVersion)" })).sorted()
        let methods = Array(Set(deviceFlows.map { $0.method.uppercased() })).sorted()
        let sizes = deviceFlows.map(\.payloadBytes)
        let totalBytes = sizes.reduce(0, +)
        let avgBytes = deviceFlows.isEmpty ? 0 : Double(totalBytes) / Double(deviceFlows.count)
        let maxBytes = sizes.max() ?? 0
        let fpm = span > 0 ? (Double(deviceFlows.count) / (span / 60.0)) : Double(deviceFlows.count)

        var reasons: [String] = []
        if deviceFlows.count < minSampleFlows {
            reasons.append("サンプル件数不足（\(deviceFlows.count)/\(minSampleFlows)件）")
        }
        if span < minObservedSpanSeconds {
            reasons.append("観測時間不足（\(Int(span))秒/\(Int(minObservedSpanSeconds))秒）")
        }
        // A long silence can be idle time or incomplete observation, never proof of packet loss.
        let times = deviceFlows.map(\.startedAt).sorted()
        let longestGap = zip(times, times.dropFirst()).map { $1.timeIntervalSince($0) }.max() ?? 0
        if deviceFlows.count >= minSampleFlows, longestGap >= minObservedSpanSeconds, longestGap > span / 2 {
            reasons.append("通信記録の空白が観測幅の半分超（最大約\(longestGap.formatted(.number.grouping(.never).precision(.fractionLength(0))))秒）。待機中か観測が途切れたかを確認してください")
        }
        if learningTruncated {
            reasons.append("学習期間内の通信が件数上限を超えています")
        }

        return DeviceBaselineProfile(
            deviceIdentifier: deviceIdentifier,
            trainingStartedAt: first,
            trainingEndedAt: end,
            targetLearningSeconds: learningDuration,
            observedSpanSeconds: span,
            conditionsNote: conditionsNote,
            sampleFlowCount: deviceFlows.count,
            knownHosts: hosts,
            knownProtocols: protocols,
            knownMethods: methods,
            averageBytesPerFlow: avgBytes,
            maxObservedBytes: maxBytes,
            flowsPerMinute: fpm,
            isInsufficientData: !reasons.isEmpty,
            insufficiencyReason: reasons.isEmpty ? nil : reasons.joined(separator: "、")
        )
    }

    /// Evaluates new traffic against an immutable baseline profile without silently updating the profile.
    public static func detectAnomalies(
        flows: [HTTPFlow],
        against profile: DeviceBaselineProfile,
        volumeSpikeMultiplier: Double = 5.0,
        evaluationTruncated: Bool = false
    ) -> BaselineEvaluationReport {
        evaluateSamples(flows: flows.map(DeviceTrafficSample.init(flow:)), against: profile,
                        volumeSpikeMultiplier: volumeSpikeMultiplier, evaluationTruncated: evaluationTruncated)
    }

    static func evaluateSamples(
        flows: [DeviceTrafficSample], against profile: DeviceBaselineProfile,
        volumeSpikeMultiplier: Double = 5.0, evaluationTruncated: Bool
    ) -> BaselineEvaluationReport {
        // Older profiles lack capture bounds. Creation time is their conservative cutoff.
        let cutoff = profile.trainingEndedAt ?? profile.createdAt
        let deviceFlows = filterFlows(flows, for: profile.deviceIdentifier).filter { $0.startedAt > cutoff }
        let knownHostSet = Set(profile.knownHosts)
        let knownProtoSet = Set(profile.knownProtocols)
        let knownMethodSet = Set(profile.knownMethods)
        let volumeThreshold = max(65_536, Int(Double(max(profile.maxObservedBytes, 1)) * volumeSpikeMultiplier))

        var candidates: [AnomalyCandidate] = []
        for flow in deviceFlows {
            if !knownHostSet.contains(flow.host) {
                candidates.append(AnomalyCandidate(
                    flowID: flow.id,
                    deviceIdentifier: profile.deviceIdentifier,
                    kind: .newDestinationHost,
                    severity: .medium,
                    observedFact: "学習基準に含まれない通信先ホスト '\(flow.host)' への通信を観測（\(flow.method)）",
                    baselineReference: "学習済みホスト数: \(profile.knownHosts.count)",
                    hypothesisNote: "ファームウェア更新・新機能利用・または未確認の外部送信候補（攻撃と断定せず要確認）"
                ))
            }

            let proto = "\(flow.scheme)/\(flow.httpVersion)"
            if !knownProtoSet.contains(proto) {
                candidates.append(AnomalyCandidate(
                    flowID: flow.id,
                    deviceIdentifier: profile.deviceIdentifier,
                    kind: .newProtocol,
                    severity: .low,
                    observedFact: "基準外プロトコル '\(proto)' を観測（host: \(flow.host)）",
                    baselineReference: "学習済みプロトコル: \(profile.knownProtocols.joined(separator: ", "))",
                    hypothesisNote: "フォールバック通信または設定変更の可能性（要確認）"
                ))
            }

            if !knownMethodSet.isEmpty && !knownMethodSet.contains(flow.method.uppercased()) {
                candidates.append(AnomalyCandidate(
                    flowID: flow.id,
                    deviceIdentifier: profile.deviceIdentifier,
                    kind: .unexpectedMethod,
                    severity: .low,
                    observedFact: "基準外HTTPメソッド '\(flow.method)' を観測（\(flow.host)）",
                    baselineReference: "学習済みメソッド: \(profile.knownMethods.joined(separator: ", "))",
                    hypothesisNote: "未学習の操作フローまたは異常リクエスト候補"
                ))
            }

            let totalSize = flow.payloadBytes
            if profile.sampleFlowCount > 0 && totalSize > volumeThreshold {
                candidates.append(AnomalyCandidate(
                    flowID: flow.id,
                    deviceIdentifier: profile.deviceIdentifier,
                    kind: .dataVolumeSpike,
                    severity: .medium,
                    observedFact: "単一フローのデータ量 \(totalSize) bytes が基準最大値 \(profile.maxObservedBytes) bytes の \(Int(volumeSpikeMultiplier)) 倍を超過",
                    baselineReference: "基準平均: \(Int(profile.averageBytesPerFlow)) B / 最大: \(profile.maxObservedBytes) B",
                    hypothesisNote: "大容量アップロード・ダウンロード・ログ送信またはデータ持ち出し候補（要確認）"
                ))
            }
        }

        if !evaluationTruncated, !profile.isInsufficientData, profile.flowsPerMinute > 0, deviceFlows.count >= 5,
           let first = deviceFlows.min(by: { $0.startedAt < $1.startedAt }),
           let last = deviceFlows.max(by: { $0.startedAt < $1.startedAt }) {
            let observedMinutes = last.startedAt.timeIntervalSince(first.startedAt) / 60
            if observedMinutes >= 5 {
                let rate = Double(deviceFlows.count) / observedMinutes
                if rate > 3 * profile.flowsPerMinute {
                    candidates.append(AnomalyCandidate(
                        flowID: last.id,
                        deviceIdentifier: profile.deviceIdentifier,
                        kind: .higherTrafficFrequency,
                        severity: .low,
                        observedFact: "評価範囲で \(deviceFlows.count) 件、約 \(Int(observedMinutes)) 分間、毎分 \(rate.formatted(.number.precision(.fractionLength(2)))) 件を観測",
                        baselineReference: "学習時は毎分 \(profile.flowsPerMinute.formatted(.number.precision(.fractionLength(2)))) 件",
                        hypothesisNote: "利用状況や更新による通信増加の可能性。観測範囲と機器の状態を確認してください。"
                    ))
                }
            }
        }

        let warning = profile.isInsufficientData
            ? "学習不足プロファイルによる比較です（\(profile.insufficiencyReason ?? "データ不足")）。誤検知・見逃しの可能性があります。"
            : nil

        return BaselineEvaluationReport(
            profile: profile,
            evaluatedFlowCount: deviceFlows.count,
            candidates: candidates,
            insufficientBaselineWarning: warning,
            evaluationTruncated: evaluationTruncated
        )
    }

    static func saveProfiles(_ profiles: [DeviceBaselineProfile], to url: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(profiles)
        try SecureJSONFileWriter.write(data, to: url)
    }

    public static func loadProfiles(from url: URL) -> [DeviceBaselineProfile] {
        guard let data = try? Data(contentsOf: url),
              let decoded = try? JSONDecoder().decode([DeviceBaselineProfile].self, from: data) else {
            return []
        }
        return decoded
    }

    private static func filterFlows(_ flows: [DeviceTrafficSample], for deviceIdentifier: String) -> [DeviceTrafficSample] {
        if deviceIdentifier.isEmpty || deviceIdentifier == "ALL" {
            return flows
        }
        return flows.filter { ($0.clientAddress ?? "unknown") == deviceIdentifier }
    }
}

extension AnomalyCandidate {
    /// Render only the known generated templates. Never rewrite stored evidence or captured fields.
    public func displayEvidence(using localization: Localization) -> (fact: String, reference: String, note: String) {
        let original = (observedFact, baselineReference, hypothesisNote)
        guard localization.resolvedLanguage == .english else { return original }
        switch kind {
        case .newDestinationHost:
            guard let f = observedFact.wholeMatch(of: /学習基準に含まれない通信先ホスト '(.+)' への通信を観測（(.+)）/),
                  let b = baselineReference.wholeMatch(of: /学習済みホスト数: ([0-9]+)/) else { return original }
            return ("New destination '\(f.1)' (\(f.2))", "Hosts in baseline: \(b.1)", localization.text(hypothesisNote))
        case .newProtocol:
            guard let f = observedFact.wholeMatch(of: /基準外プロトコル '(.+)' を観測（host: (.+)）/),
                  let b = baselineReference.wholeMatch(of: /学習済みプロトコル: (.*)/) else { return original }
            return ("New protocol '\(f.1)' (host: \(f.2))", "Baseline protocols: \(b.1)", localization.text(hypothesisNote))
        case .unexpectedMethod:
            guard let f = observedFact.wholeMatch(of: /基準外HTTPメソッド '(.+)' を観測（(.+)）/),
                  let b = baselineReference.wholeMatch(of: /学習済みメソッド: (.*)/) else { return original }
            return ("New HTTP method '\(f.1)' (\(f.2))", "Baseline methods: \(b.1)", localization.text(hypothesisNote))
        case .dataVolumeSpike:
            guard let f = observedFact.wholeMatch(of: /単一フローのデータ量 ([0-9]+) bytes が基準最大値 ([0-9]+) bytes の ([0-9]+) 倍を超過/),
                  let b = baselineReference.wholeMatch(of: /基準平均: ([0-9]+) B \/ 最大: ([0-9]+) B/) else { return original }
            return ("Flow size \(f.1) B exceeds \(f.3) × \(f.2) B", "Mean: \(b.1) B / Maximum: \(b.2) B", localization.text(hypothesisNote))
        case .higherTrafficFrequency:
            guard let f = observedFact.wholeMatch(of: /評価範囲で ([0-9]+) 件、約 ([0-9]+) 分間、毎分 (.+) 件を観測/),
                  let b = baselineReference.wholeMatch(of: /学習時は毎分 (.+) 件/) else { return original }
            return ("\(f.1) flows in about \(f.2) minutes (\(f.3)/min)", "Baseline: \(b.1)/min", localization.text(hypothesisNote))
        }
    }
}

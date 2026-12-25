import Foundation

public enum SimpleAuditGoal: String, CaseIterable, Identifiable, Sendable {
    case thisMac = "this_mac"
    case externalDevice = "external_device"
    case inspectFile = "inspect_file"
    public var id: String { rawValue }
}

public enum SimpleTrafficLightLevel: String, Sendable, Equatable {
    case idle     // Gray: no traffic loaded/captured yet
    case good     // Green: traffic present, no issues detected
    case caution  // Orange: minor items or unencrypted/TLS/baseline candidates to check
    case alert    // Red: high-severity findings or multiple anomaly candidates
}

public struct SimpleDestinationItem: Identifiable, Sendable, Equatable {
    public var id: String { host }
    public let host: String
    public let count: Int
}

public struct SimpleAuditSummary: Sendable, Equatable {
    public let level: SimpleTrafficLightLevel
    public let flowCount: Int
    public let packetCount: Int
    public let topDestinations: [SimpleDestinationItem]
    public let unencryptedHTTPCount: Int
    public let tlsIssueCount: Int
    public let pinningSuspectCount: Int
    public let highSeverityFindingCount: Int
    public let mediumSeverityFindingCount: Int
    public let anomalyCandidateCount: Int
    public let hasBaseline: Bool
    public let attentionItemCount: Int

    public func headline(japanese: Bool) -> String {
        switch level {
        case .idle:
            return japanese ? "待機中（チェックを開始してください）" : "Ready to Check"
        case .good:
            return japanese ? "今のところ異常なし" : "Looks Good So Far"
        case .caution:
            return japanese
                ? "確認したい通信が \(attentionItemCount) 件あります"
                : "\(attentionItemCount) Item(s) Worth Checking"
        case .alert:
            return japanese
                ? "注意が必要な通信を検出しました（\(attentionItemCount) 件）"
                : "Attention Needed (\(attentionItemCount) Findings)"
        }
    }

    public func subheadline(japanese: Bool) -> String {
        switch level {
        case .idle:
            return japanese
                ? "上の3つからやりたいことを選ぶだけで、通信の安全チェックを始められます。"
                : "Pick one of the three goals above to start checking traffic safely."
        case .good:
            return japanese
                ? "通信 \(flowCount) 件・パケット \(packetCount) 件を確認し、目立った危険や異常候補は見つかりませんでした。"
                : "Reviewed \(flowCount) flows and \(packetCount) packets with no notable safety issues."
        case .caution:
            return japanese
                ? "暗号化されていない通信や接続エラー、いつもと違う通信候補が含まれています。"
                : "Some unencrypted traffic, TLS errors, or unusual activity candidates were spotted."
        case .alert:
            return japanese
                ? "平文での認証情報送信や重要なセキュリティ警告が含まれています。詳細を確認してください。"
                : "High-severity security findings or multiple anomalies were detected. Please review."
        }
    }

    public func safetySummary(japanese: Bool) -> String {
        if level == .idle {
            return japanese ? "まだ通信データがありません。" : "No traffic data checked yet."
        }
        var parts: [String] = []
        if unencryptedHTTPCount > 0 {
            parts.append(japanese ? "暗号化されていない通信 \(unencryptedHTTPCount) 件" : "\(unencryptedHTTPCount) unencrypted HTTP")
        }
        if tlsIssueCount > 0 {
            parts.append(japanese ? "暗号通信の確認エラー \(tlsIssueCount) 件" : "\(tlsIssueCount) TLS check failures")
        }
        if pinningSuspectCount > 0 {
            parts.append(japanese ? "証明書固定の疑い \(pinningSuspectCount) ホスト" : "\(pinningSuspectCount) likely pinned host(s)")
        }
        let findingTotal = highSeverityFindingCount + mediumSeverityFindingCount
        if findingTotal > 0 {
            parts.append(japanese ? "安全性チェックの指摘 \(findingTotal) 件" : "\(findingTotal) safety check finding(s)")
        }
        if parts.isEmpty {
            return japanese ? "暗号化やセキュリティ設定で大きな問題は見つかりませんでした。" : "No major encryption or security header issues found."
        }
        return parts.joined(separator: japanese ? " ／ " : " · ")
    }

    public func baselineSummary(japanese: Bool) -> String {
        if !hasBaseline {
            return japanese
                ? "「いつもの通信」はまだ学習していません（AI & ベースラインから学習すると普段との違いを自動比較できます）。"
                : "No normal-traffic baseline learned yet (learn one in AI & Baseline to spot unusual behavior)."
        }
        if anomalyCandidateCount == 0 {
            return japanese
                ? "学習済みの「いつもの通信」と比べ、目立つ違いは見つかりませんでした。"
                : "Traffic matches your learned normal baseline with no unusual deviations."
        }
        return japanese
            ? "いつもの通信とは異なる候補を \(anomalyCandidateCount) 件見つけました（故障や攻撃と断定せず確認推奨）。"
            : "Found \(anomalyCandidateCount) deviation candidate(s) compared to your normal baseline."
    }
}

public enum SimpleAuditSummaryBuilder {
    public static func build(
        flows: [HTTPFlow],
        packets: [CapturedPacket],
        baselines: [DeviceBaselineProfile],
        passiveFindings: [PassiveFinding]? = nil,
        pinningSuspects: [TLSPinningSuspect]? = nil
    ) -> SimpleAuditSummary {
        let totalFlows = flows.count
        let totalPackets = packets.count

        if totalFlows == 0 && totalPackets == 0 {
            return SimpleAuditSummary(
                level: .idle,
                flowCount: 0,
                packetCount: 0,
                topDestinations: [],
                unencryptedHTTPCount: 0,
                tlsIssueCount: 0,
                pinningSuspectCount: 0,
                highSeverityFindingCount: 0,
                mediumSeverityFindingCount: 0,
                anomalyCandidateCount: 0,
                hasBaseline: !baselines.isEmpty,
                attentionItemCount: 0
            )
        }

        let findings = passiveFindings ?? PassiveScanner.scan(flows)
        let pinning = pinningSuspects ?? TLSPinningDetector.detect(from: flows)

        let unencryptedHTTP = flows.filter { $0.scheme.lowercased() == "http" }.count
        let tlsIssues = flows.filter {
            if case .failed = $0.tlsState { return true }
            return false
        }.count

        let highCount = findings.filter { $0.severity == .high }.count
        let mediumCount = findings.filter { $0.severity == .medium }.count

        var anomalyCount = 0
        if !flows.isEmpty, let primaryBaseline = baselines.first {
            let eval = DeviceBaselineEngine.detectAnomalies(flows: flows, against: primaryBaseline)
            anomalyCount = eval.candidates.count
        }

        var hostCounts: [String: Int] = [:]
        for flow in flows {
            hostCounts[flow.host, default: 0] += 1
        }
        let topDestinations = hostCounts
            .map { SimpleDestinationItem(host: $0.key, count: $0.value) }
            .sorted {
                if $0.count != $1.count { return $0.count > $1.count }
                return $0.host < $1.host
            }
            .prefix(5)
            .map { $0 }

        let attentionTotal = highCount + mediumCount + unencryptedHTTP + tlsIssues + anomalyCount

        let level: SimpleTrafficLightLevel
        if highCount > 0 || anomalyCount >= 3 {
            level = .alert
        } else if attentionTotal > 0 || !pinning.isEmpty {
            level = .caution
        } else {
            level = .good
        }

        return SimpleAuditSummary(
            level: level,
            flowCount: totalFlows,
            packetCount: totalPackets,
            topDestinations: topDestinations,
            unencryptedHTTPCount: unencryptedHTTP,
            tlsIssueCount: tlsIssues,
            pinningSuspectCount: pinning.count,
            highSeverityFindingCount: highCount,
            mediumSeverityFindingCount: mediumCount,
            anomalyCandidateCount: anomalyCount,
            hasBaseline: !baselines.isEmpty,
            attentionItemCount: max(attentionTotal, pinning.count)
        )
    }

    /// Selects a sensible default interface for beginners so they do not have to guess en0/bridge100.
    public static func recommendedCaptureInterface(
        from snapshot: NetworkSnapshot?,
        observedBridge: String?
    ) -> String? {
        if let observedBridge, !observedBridge.isEmpty {
            return observedBridge
        }
        guard let snapshot else { return nil }
        if let bridge = snapshot.bridgeCandidates.first(where: { $0.isUp && $0.hasUsableAddress }) {
            return bridge.name
        }
        if let wifi = snapshot.wifiInterfaces.first(where: { $0.isUp && $0.hasUsableAddress }) {
            return wifi.name
        }
        if let primary = snapshot.primaryIPv4Interface, !primary.isEmpty {
            return primary
        }
        return snapshot.interfaces.first(where: { $0.isUp })?.name
    }
}

import Foundation

// MARK: - TD-08: TLS Pinning Suspect Detection

public struct TLSPinningSuspect: Identifiable, Codable, Sendable, Equatable {
    public var id: String { host }
    public let host: String
    public let failureCount: Int
    public let matchedIndicators: [String]
    public let sampleFlowIDs: [String]
    public let latestFailureAt: Date
    public let recommendedAction: String
}

public enum TLSPinningDetector {
    private static let pinningIndicators: [(keyword: String, label: String)] = [
        ("bad_certificate", "bad_certificate"),
        ("unknown_ca", "unknown_ca"),
        ("certificate_unknown", "certificate_unknown"),
        ("certificate unknown", "certificate_unknown"),
        ("pinning", "pinning"),
        ("untrusted ca", "untrusted_ca"),
        ("sslv3 alert certificate", "tls_cert_alert"),
        ("tlsv1 alert unknown ca", "unknown_ca"),
        ("handshake_failure", "handshake_failure"),
        ("client rejected", "client_rejected_cert")
    ]

    /// Extracts hosts suspected of enforcing TLS Certificate Pinning from `.failed` TLS flows.
    public static func detect(from flows: [HTTPFlow]) -> [TLSPinningSuspect] {
        var byHost: [String: (count: Int, indicators: Set<String>, flowIDs: [String], latest: Date)] = [:]

        for flow in flows {
            guard case .failed(let reason) = flow.tlsState else { continue }
            let lower = reason.lowercased()
            let hits = pinningIndicators.compactMap { lower.contains($0.keyword) ? $0.label : nil }
            guard !hits.isEmpty else { continue }

            let hostKey = flow.host.lowercased()
            var entry = byHost[hostKey] ?? (0, Set<String>(), [], flow.startedAt)
            entry.count += 1
            for h in hits { entry.indicators.insert(h) }
            if entry.flowIDs.count < 10 {
                entry.flowIDs.append(flow.id)
            }
            if flow.startedAt > entry.latest {
                entry.latest = flow.startedAt
            }
            byHost[hostKey] = entry
        }

        return byHost.map { host, info in
            TLSPinningSuspect(
                host: host,
                failureCount: info.count,
                matchedIndicators: info.indicators.sorted(),
                sampleFlowIDs: info.flowIDs,
                latestFailureAt: info.latest,
                recommendedAction: "対象アプリが証明書ピンニングを実施している可能性があります。必要なら '\(host)' をTLSパススルー対象に追加してください。"
            )
        }
        .sorted {
            if $0.failureCount != $1.failureCount { return $0.failureCount > $1.failureCount }
            return $0.host < $1.host
        }
    }
}

// MARK: - TD-09: PCAP <-> HTTP Flow 5-Tuple + UTC Timestamp Cross-Linking

public enum CorrelationConfidence: String, Codable, Sendable, Equatable {
    case exact5TupleAndTime = "exact_5tuple_utc"
    case ipPortAndTime = "ip_port_utc"
    case portAndTime = "port_utc"
    case none
}

public struct FlowPacketCorrelation: Sendable, Equatable {
    public let flowID: String
    public let matchedPacketNumbers: [Int]
    public let confidence: CorrelationConfidence
    public let minTimeDeltaMs: Double?
}

public enum TrafficCorrelator {
    /// Links an HTTPFlow to matching CapturedPackets using 5-tuple (client/server IP, port, protocol) + UTC time window.
    public static func correlate(
        flow: HTTPFlow,
        packets: [CapturedPacket],
        windowSeconds: TimeInterval = 5.0
    ) -> FlowPacketCorrelation {
        let startWindow = flow.startedAt.addingTimeInterval(-windowSeconds)
        let endWindow = flow.startedAt.addingTimeInterval((flow.durationMs / 1000.0) + windowSeconds)
        let targetPort = UInt16(clamping: flow.port)

        var exactMatches: [(Int, Double)] = []
        var ipPortMatches: [(Int, Double)] = []
        var portOnlyMatches: [(Int, Double)] = []

        for packet in packets {
            guard packet.timestamp >= startWindow && packet.timestamp <= endWindow else { continue }
            let summary = packet.summary
            guard summary.protocolName == "TCP" || summary.protocolName == "UDP" else { continue }

            let portMatches = (summary.destinationPort == targetPort || summary.sourcePort == targetPort)
            guard portMatches else { continue }

            let deltaMs = abs(packet.timestamp.timeIntervalSince(flow.startedAt)) * 1000.0

            let clientMatches: Bool
            if let clientIP = flow.clientAddress, !clientIP.isEmpty {
                clientMatches = (summary.source == clientIP || summary.destination == clientIP)
            } else {
                clientMatches = false
            }

            let serverMatches: Bool
            if let serverIP = flow.serverAddress, !serverIP.isEmpty {
                serverMatches = (summary.destination == serverIP || summary.source == serverIP)
            } else {
                serverMatches = false
            }

            if clientMatches && serverMatches {
                exactMatches.append((packet.number, deltaMs))
            } else if clientMatches || serverMatches {
                ipPortMatches.append((packet.number, deltaMs))
            } else if flow.clientAddress == nil && flow.serverAddress == nil {
                portOnlyMatches.append((packet.number, deltaMs))
            }
        }

        if !exactMatches.isEmpty {
            return FlowPacketCorrelation(
                flowID: flow.id,
                matchedPacketNumbers: exactMatches.map(\.0),
                confidence: .exact5TupleAndTime,
                minTimeDeltaMs: exactMatches.map(\.1).min()
            )
        }
        if !ipPortMatches.isEmpty {
            return FlowPacketCorrelation(
                flowID: flow.id,
                matchedPacketNumbers: ipPortMatches.map(\.0),
                confidence: .ipPortAndTime,
                minTimeDeltaMs: ipPortMatches.map(\.1).min()
            )
        }
        if !portOnlyMatches.isEmpty {
            return FlowPacketCorrelation(
                flowID: flow.id,
                matchedPacketNumbers: portOnlyMatches.map(\.0),
                confidence: .portAndTime,
                minTimeDeltaMs: portOnlyMatches.map(\.1).min()
            )
        }
        return FlowPacketCorrelation(flowID: flow.id, matchedPacketNumbers: [], confidence: .none, minTimeDeltaMs: nil)
    }

    /// Reverse lookup: finds HTTPFlow IDs matching a specific CapturedPacket.
    public static func correlate(
        packet: CapturedPacket,
        flows: [HTTPFlow],
        windowSeconds: TimeInterval = 5.0
    ) -> [String] {
        flows.compactMap { flow in
            let res = correlate(flow: flow, packets: [packet], windowSeconds: windowSeconds)
            return res.matchedPacketNumbers.isEmpty ? nil : flow.id
        }
    }
}

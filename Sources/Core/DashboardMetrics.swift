import Foundation

public enum DashboardTimeRange: String, CaseIterable, Identifiable, Sendable {
    case all = "All"
    case live = "Live", last1m = "1m", last5m = "5m", last7d = "7d", custom = "Custom"
    case last15m = "15m"
    case last1h = "1h"
    case last24h = "24h"
    public var id: String { rawValue }

    public var intervalSeconds: TimeInterval? {
        switch self {
        case .all, .custom: return nil
        case .live, .last1m: return 60
        case .last5m: return 300
        case .last7d: return 604800
        case .last15m: return 15 * 60
        case .last1h: return 60 * 60
        case .last24h: return 24 * 60 * 60
        }
    }
}

public enum DashboardHTTPProtocolKind: String, CaseIterable, Identifiable, Sendable {
    case webSocket = "WebSocket"
    case http2 = "HTTP/2"
    case otherHTTPS = "HTTPS"
    case otherHTTP = "HTTP"
    public var id: String { rawValue }
}

public struct DashboardHTTPProtocolSlice: Identifiable, Sendable, Equatable {
    public var id: String { kind.rawValue }
    public let kind: DashboardHTTPProtocolKind
    public let count: Int
}

public enum DashboardHTTPStatusGroup: String, CaseIterable, Identifiable, Sendable {
    case success2xx = "2xx"
    case redirect3xx = "3xx"
    case clientError4xx = "4xx"
    case serverError5xx = "5xx"
    case tlsFailed = "TLS Failed"
    case pendingOrOther = "Other"
    public var id: String { rawValue }
}

public struct DashboardStatusBucket: Identifiable, Sendable, Equatable {
    public var id: String { group.rawValue }
    public let group: DashboardHTTPStatusGroup
    public let count: Int
}

public struct DashboardHostRank: Identifiable, Sendable, Equatable {
    public init(host: String, flowCount: Int, totalBytes: Int) { self.host = host; self.flowCount = flowCount; self.totalBytes = totalBytes }
    public var id: String { host }
    public let host: String
    public let flowCount: Int
    public let totalBytes: Int
}

public struct DashboardPacketProtocolSlice: Identifiable, Sendable, Equatable {
    public var id: String { label }
    public let label: String
    public let count: Int
}

public struct DashboardPacketBreakdown: Sendable, Equatable {
    public let totalPackets: Int
    public let exclusiveSlices: [DashboardPacketProtocolSlice]
    public let quicCandidateCount: Int
    public let dnsCandidateCount: Int
}

public struct DashboardDeviceSummary: Identifiable, Sendable, Equatable {
    public var id: String { deviceID }
    public let deviceID: String
    public let flowCount: Int
    public let totalBytes: Int
    public let tlsFailureCount: Int
    public let hasBaseline: Bool
    public let lastSeenAt: Date?
}

public enum DashboardEventSeverity: String, Sendable, Equatable {
    case info, warning, error
}

public enum DashboardEventSource: String, Sendable, Equatable {
    case mcpAudit = "MCP"
    case tlsFailure = "TLS"
    case systemWarning = "System"
}

public struct DashboardEventItem: Identifiable, Sendable, Equatable {
    public let id: String
    public let timestamp: Date
    public let source: DashboardEventSource
    public let severity: DashboardEventSeverity
    public let title: String
    public let detail: String
    public let targetFlowID: String?
}

public struct DashboardMetricsSnapshot: Sendable, Equatable {
    public let generatedAt: Date
    public let timeRange: DashboardTimeRange
    public let selectedDevice: String?
    public let availableDevices: [String]
    public let totalLoadedFlowCount: Int
    public let filteredFlowCount: Int
    public let totalObservedBytes: Int
    public let tlsFailureCount: Int
    public let pinningSuspectCount: Int
    public let activeRuleCount: Int
    public let faultSimulationActive: Bool
    public let httpProtocolSlices: [DashboardHTTPProtocolSlice]
    public let httpStatusBuckets: [DashboardStatusBucket]
    public let topHosts: [DashboardHostRank]
    public let packetBreakdown: DashboardPacketBreakdown
    public let devices: [DashboardDeviceSummary]
    public let recentEvents: [DashboardEventItem]
}

public enum DashboardMetricsAggregator {
    public static let unknownDeviceID = "unknown"

    private static func normalizedClientID(for flow: HTTPFlow) -> String {
        if let addr = flow.clientAddress, !addr.isEmpty {
            return addr
        }
        return unknownDeviceID
    }

    public static func build(
        flows: [HTTPFlow],
        packets: [CapturedPacket],
        rules: TrafficRuleSet,
        baselines: [DeviceBaselineProfile],
        mcpAudit: [MCPAuditEntry],
        warnings: [String] = [],
        warningsObservedAt: Date? = nil,
        timeRange: DashboardTimeRange = .all,
        selectedDevice: String? = nil,
        from: Date? = nil, through: Date? = nil,
        now: Date = Date()
    ) -> DashboardMetricsSnapshot {
        let cutoff = from ?? timeRange.intervalSeconds.map { now.addingTimeInterval(-$0) }

        let timeFilteredFlows: [HTTPFlow] = flows.filter { flow in
            if let through, flow.startedAt > through { return false }
            guard let cutoff else { return true }
            return flow.startedAt >= cutoff
        }

        let availableDevices = Array(Set(timeFilteredFlows.map { normalizedClientID(for: $0) })).sorted()

        let scopedFlows: [HTTPFlow] = timeFilteredFlows.filter { flow in
            guard let selectedDevice, !selectedDevice.isEmpty else { return true }
            return normalizedClientID(for: flow) == selectedDevice
        }

        let scopedPackets: [CapturedPacket] = packets.filter { pkt in
            if let through, pkt.timestamp > through { return false }
            if let cutoff, pkt.timestamp < cutoff { return false }
            if let selectedDevice, !selectedDevice.isEmpty {
                if selectedDevice == unknownDeviceID { return false }
                let s = pkt.summary
                return s.source == selectedDevice || s.destination == selectedDevice
            }
            return true
        }

        // 1. Exclusive HTTP protocol classification per ARCHITECTURE.md:
        //    WebSocket -> HTTP/2 -> Other HTTPS -> Other HTTP (each Flow ID counted once)
        var wsCount = 0
        var h2Count = 0
        var httpsCount = 0
        var httpCount = 0

        var statusCounts: [DashboardHTTPStatusGroup: Int] = [:]
        var hostCounts: [String: (count: Int, bytes: Int)] = [:]
        var totalBytes = 0
        var tlsFailureCount = 0

        for flow in scopedFlows {
            let flowBytes = flow.requestBody.count + flow.responseBody.count
            totalBytes += flowBytes

            if flow.isWebSocket {
                wsCount += 1
            } else if flow.httpVersion.localizedCaseInsensitiveContains("2") {
                h2Count += 1
            } else if flow.scheme.lowercased() == "https" {
                httpsCount += 1
            } else {
                httpCount += 1
            }

            if case .failed = flow.tlsState {
                tlsFailureCount += 1
                statusCounts[.tlsFailed, default: 0] += 1
            } else if let code = flow.statusCode {
                switch code {
                case 200..<300: statusCounts[.success2xx, default: 0] += 1
                case 300..<400: statusCounts[.redirect3xx, default: 0] += 1
                case 400..<500: statusCounts[.clientError4xx, default: 0] += 1
                case 500..<600: statusCounts[.serverError5xx, default: 0] += 1
                default: statusCounts[.pendingOrOther, default: 0] += 1
                }
            } else {
                statusCounts[.pendingOrOther, default: 0] += 1
            }

            var entry = hostCounts[flow.host] ?? (0, 0)
            entry.count += 1
            entry.bytes += flowBytes
            hostCounts[flow.host] = entry
        }

        let httpProtocolSlices = [
            DashboardHTTPProtocolSlice(kind: .webSocket, count: wsCount),
            DashboardHTTPProtocolSlice(kind: .http2, count: h2Count),
            DashboardHTTPProtocolSlice(kind: .otherHTTPS, count: httpsCount),
            DashboardHTTPProtocolSlice(kind: .otherHTTP, count: httpCount)
        ]

        let httpStatusBuckets = DashboardHTTPStatusGroup.allCases.map { group in
            DashboardStatusBucket(group: group, count: statusCounts[group, default: 0])
        }

        let topHosts = hostCounts
            .map { DashboardHostRank(host: $0.key, flowCount: $0.value.count, totalBytes: $0.value.bytes) }
            .sorted {
                if $0.flowCount != $1.flowCount { return $0.flowCount > $1.flowCount }
                return $0.host < $1.host
            }
            .prefix(6)
            .map { $0 }

        // 2. Exclusive packet protocol breakdown + separate QUIC/DNS candidate counts
        var tcpCount = 0
        var udpCount = 0
        var icmpCount = 0
        var otherPktCount = 0
        var quicCandidates = 0
        var dnsCandidates = 0

        for pkt in scopedPackets {
            let summary = pkt.summary
            switch summary.protocolName.uppercased() {
            case "TCP": tcpCount += 1
            case "UDP": udpCount += 1
            case "ICMP", "ICMPV6": icmpCount += 1
            default: otherPktCount += 1
            }
            if summary.protocolName.uppercased() == "UDP" {
                if summary.destinationPort == 443 || summary.sourcePort == 443 {
                    quicCandidates += 1
                }
                if summary.destinationPort == 53 || summary.sourcePort == 53 {
                    dnsCandidates += 1
                }
            }
        }

        let packetBreakdown = DashboardPacketBreakdown(
            totalPackets: scopedPackets.count,
            exclusiveSlices: [
                DashboardPacketProtocolSlice(label: "TCP", count: tcpCount),
                DashboardPacketProtocolSlice(label: "UDP", count: udpCount),
                DashboardPacketProtocolSlice(label: "ICMP", count: icmpCount),
                DashboardPacketProtocolSlice(label: "Other", count: otherPktCount)
            ],
            quicCandidateCount: quicCandidates,
            dnsCandidateCount: dnsCandidates
        )

        // 3. Observed devices aggregation (from time-filtered flows)
        let baselineDeviceSet = Set(baselines.map(\.deviceIdentifier))
        var deviceMap: [String: (count: Int, bytes: Int, tlsFail: Int, latest: Date?)] = [:]
        for flow in timeFilteredFlows {
            let key = normalizedClientID(for: flow)
            var d = deviceMap[key] ?? (0, 0, 0, nil)
            d.count += 1
            d.bytes += flow.requestBody.count + flow.responseBody.count
            if case .failed = flow.tlsState { d.tlsFail += 1 }
            if let prev = d.latest {
                if flow.startedAt > prev { d.latest = flow.startedAt }
            } else {
                d.latest = flow.startedAt
            }
            deviceMap[key] = d
        }

        let devices = deviceMap.map { key, info in
            DashboardDeviceSummary(
                deviceID: key,
                flowCount: info.count,
                totalBytes: info.bytes,
                tlsFailureCount: info.tlsFail,
                hasBaseline: baselineDeviceSet.contains(key) || baselineDeviceSet.contains("ALL"),
                lastSeenAt: info.latest
            )
        }
        .sorted {
            if $0.flowCount != $1.flowCount { return $0.flowCount > $1.flowCount }
            return $0.deviceID < $1.deviceID
        }

        // 4. Active rules count
        let activeRuleCount =
            rules.rewriteRules.filter(\.enabled).count +
            rules.mapLocalRules.filter(\.enabled).count +
            rules.mapRemoteRules.filter(\.enabled).count +
            rules.breakpointRules.filter(\.enabled).count +
            (rules.throttle.enabled ? 1 : 0) +
            (rules.faultSimulation.enabled ? 1 : 0)

        let pinningSuspectCount = TLSPinningDetector.detect(from: scopedFlows).count

        // 5. Recent events (deduplicated by ID, newest first)
        var seenEventIDs = Set<String>()
        var events: [DashboardEventItem] = []

        for audit in mcpAudit.prefix(20) {
            let eventID = "mcp-\(audit.id)"
            guard seenEventIDs.insert(eventID).inserted else { continue }
            let sev: DashboardEventSeverity = audit.decision == .denied ? .error : (audit.decision == .approvalRequired ? .warning : .info)
            events.append(DashboardEventItem(
                id: eventID,
                timestamp: audit.timestamp,
                source: .mcpAudit,
                severity: sev,
                title: "\(audit.toolName) [\(audit.decision.rawValue)]",
                detail: audit.detail,
                targetFlowID: audit.referencedFlowIDs.first
            ))
        }

        for flow in scopedFlows {
            guard case .failed(let reason) = flow.tlsState else { continue }
            let eventID = "tls-\(flow.id)"
            guard seenEventIDs.insert(eventID).inserted else { continue }
            events.append(DashboardEventItem(
                id: eventID,
                timestamp: flow.startedAt,
                source: .tlsFailure,
                severity: .warning,
                title: "TLS Failed: \(flow.host)",
                detail: reason,
                targetFlowID: flow.id
            ))
        }

        let warningTimestamp = warningsObservedAt ?? now
        for (idx, warning) in warnings.enumerated() {
            let eventID = "warn-\(idx)-\(warning.hashValue)"
            guard seenEventIDs.insert(eventID).inserted else { continue }
            events.append(DashboardEventItem(
                id: eventID,
                timestamp: warningTimestamp,
                source: .systemWarning,
                severity: .warning,
                title: "Network Warning",
                detail: warning,
                targetFlowID: nil
            ))
        }

        events.sort { $0.timestamp > $1.timestamp }

        return DashboardMetricsSnapshot(
            generatedAt: now,
            timeRange: timeRange,
            selectedDevice: selectedDevice,
            availableDevices: availableDevices,
            totalLoadedFlowCount: flows.count,
            filteredFlowCount: scopedFlows.count,
            totalObservedBytes: totalBytes,
            tlsFailureCount: tlsFailureCount,
            pinningSuspectCount: pinningSuspectCount,
            activeRuleCount: activeRuleCount,
            faultSimulationActive: rules.faultSimulation.enabled && rules.faultSimulation.mode != .none,
            httpProtocolSlices: httpProtocolSlices,
            httpStatusBuckets: httpStatusBuckets,
            topHosts: topHosts,
            packetBreakdown: packetBreakdown,
            devices: devices,
            recentEvents: Array(events.prefix(12))
        )
    }
}

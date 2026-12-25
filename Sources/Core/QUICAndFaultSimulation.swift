import Foundation

public enum ProxyFaultMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case none = "None"
    case jitterDelay = "Latency Jitter"
    case drop502 = "Drop (502)"
    case resetConnection = "RST / Kill Flow"
    public var id: String { rawValue }
}

/// Proxy-layer fault simulation decoupled from privileged helper (BLK-01), with host/path scoping and instant kill-switch.
public struct FaultSimulationConfig: Codable, Sendable, Equatable {
    public var enabled: Bool
    public var mode: ProxyFaultMode
    public var matcher: TrafficRuleMatcher
    public var probabilityPercent: Int
    public var minDelayMs: Int
    public var maxDelayMs: Int

    public init(
        enabled: Bool = false,
        mode: ProxyFaultMode = .none,
        matcher: TrafficRuleMatcher = TrafficRuleMatcher(),
        probabilityPercent: Int = 100,
        minDelayMs: Int = 200,
        maxDelayMs: Int = 1200
    ) {
        self.enabled = enabled
        self.mode = mode
        self.matcher = matcher
        self.probabilityPercent = max(0, min(probabilityPercent, 100))
        self.minDelayMs = max(0, min(minDelayMs, 15_000))
        self.maxDelayMs = max(self.minDelayMs, min(maxDelayMs, 30_000))
    }

    public static var disabled: FaultSimulationConfig {
        FaultSimulationConfig(enabled: false, mode: .none, probabilityPercent: 0)
    }

    /// UAT-12: When fault simulation is toggled ON while mode is `.none` or probability is `0%`,
    /// automatically select a sensible active default (`drop502` / `100%`) so the rule takes effect immediately.
    public mutating func applyActiveDefaultsIfNeeded() {
        guard enabled else { return }
        if mode == .none {
            mode = .drop502
        }
        if probabilityPercent <= 0 {
            probabilityPercent = 100
        }
    }

    public func matches(_ flow: HTTPFlow) -> Bool {
        guard enabled, mode != .none, probabilityPercent > 0 else { return false }
        return matcher.matches(flow)
    }
}

public enum QUICHeaderForm: String, Codable, Sendable, Equatable {
    case longHeader = "Long Header"
    case shortHeader = "Short Header (1-RTT)"
}

public struct QUICPacketMetadata: Codable, Sendable, Equatable {
    public let headerForm: QUICHeaderForm
    public let versionHex: String?
    public let versionLabel: String
    public let packetType: String
    public let dcidLength: Int?
    public let scidLength: Int?
    public let encryptionLimitationNote: String
}

public enum QUICInspector {
    /// Only known long headers have enough context for automatic packet-list classification.
    static func knownLongHeader(_ payload: ArraySlice<UInt8>) -> QUICPacketMetadata? {
        guard let first = payload.first, first & 0xc0 == 0xc0, payload.count >= 7 else { return nil }
        let version = payload.dropFirst().prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard version == 1 || version == 0x6b33_43cf else { return nil }
        // Two one-byte lengths plus at most 20 bytes per connection ID.
        return inspect(udpPayload: Data(payload.prefix(47)))
    }

    /// Inspects raw UDP payload (typically UDP/443) for QUIC v1/v2 header metadata.
    /// Honestly reports encryption constraints: QUIC payloads remain encrypted without endpoint SSLKEYLOG keys.
    public static func inspect(udpPayload: Data, destinationPort: UInt16 = 443) -> QUICPacketMetadata? {
        guard udpPayload.count >= 6 else { return nil }
        let firstByte = udpPayload[udpPayload.startIndex]
        let isLongHeader = (firstByte & 0x80) != 0
        let fixedBitSet = (firstByte & 0x40) != 0

        if isLongHeader {
            guard fixedBitSet, udpPayload.count >= 7 else { return nil }
            let v0 = UInt32(udpPayload[udpPayload.startIndex + 1]) << 24
            let v1 = UInt32(udpPayload[udpPayload.startIndex + 2]) << 16
            let v2 = UInt32(udpPayload[udpPayload.startIndex + 3]) << 8
            let v3 = UInt32(udpPayload[udpPayload.startIndex + 4])
            let version = v0 | v1 | v2 | v3

            let versionLabel: String
            switch version {
            case 0x0000_0001: versionLabel = "QUIC v1 (RFC 9000)"
            case 0x6b33_43cf: versionLabel = "QUIC v2 (RFC 9369)"
            case 0x0000_0000: versionLabel = "Version Negotiation"
            default:
                guard destinationPort == 443 else { return nil }
                versionLabel = String(format: "QUIC Unknown (0x%08x)", version)
            }

            let rawType = (firstByte & 0x30) >> 4
            let packetType: String
            if version == 0x6b33_43cf {
                switch rawType {
                case 0: packetType = "Retry"
                case 1: packetType = "Initial"
                case 2: packetType = "0-RTT"
                default: packetType = "Handshake"
                }
            } else {
                switch rawType {
                case 0: packetType = "Initial"
                case 1: packetType = "0-RTT"
                case 2: packetType = "Handshake"
                default: packetType = "Retry"
                }
            }

            let dcidLen = Int(udpPayload[udpPayload.startIndex + 5])
            let scidLenOffset = udpPayload.startIndex + 6 + dcidLen
            guard scidLenOffset < udpPayload.endIndex else { return nil }
            let scidLen = Int(udpPayload[scidLenOffset])
            guard scidLenOffset + 1 + scidLen <= udpPayload.endIndex else { return nil }
            if version == 1 || version == 0x6b33_43cf {
                guard dcidLen <= 20, scidLen <= 20 else { return nil }
            }

            return QUICPacketMetadata(
                headerForm: .longHeader,
                versionHex: String(format: "0x%08x", version),
                versionLabel: versionLabel,
                packetType: packetType,
                dcidLength: dcidLen,
                scidLength: scidLen,
                encryptionLimitationNote: "QUIC payload is encrypted; only unprotected header metadata is observable without SSLKEYLOG keys."
            )
        } else {
            guard fixedBitSet, destinationPort == 443 else { return nil }
            return QUICPacketMetadata(
                headerForm: .shortHeader,
                versionHex: nil,
                versionLabel: "QUIC 1-RTT",
                packetType: "1-RTT Protected",
                dcidLength: nil,
                scidLength: nil,
                encryptionLimitationNote: "Short Header 1-RTT packets are fully encrypted; header protection hides packet numbers and payload."
            )
        }
    }
}

public struct ProtocolCapabilityItem: Identifiable, Sendable, Equatable {
    public var id: String { feature }
    public let feature: String
    public let status: String
    public let limitation: String
}

public enum QUICCapabilityMatrix {
    public static let items: [ProtocolCapabilityItem] = [
        ProtocolCapabilityItem(
            feature: "QUIC v1/v2 Long Header Metadata",
            status: "Supported",
            limitation: "The first long header in a UDP datagram can identify a candidate version, type and connection ID lengths on any port."
        ),
        ProtocolCapabilityItem(
            feature: "QUIC 1-RTT / HTTP/3 Decryption",
            status: "Not supported",
            limitation: "Packet inspection does not decrypt QUIC payloads or confirm HTTP/3 from a header alone."
        ),
        ProtocolCapabilityItem(
            feature: "Proxy-Layer Fault Simulation",
            status: "Supported",
            limitation: "Delay, HTTP 502 and flow termination apply to matching proxy traffic. They do not simulate UDP packet loss."
        ),
        ProtocolCapabilityItem(
            feature: "Packet-Level UDP/443 Block (QUIC Fallback)",
            status: "Not supported",
            limitation: "The app does not block UDP/443 or force clients to switch to TCP."
        )
    ]
}

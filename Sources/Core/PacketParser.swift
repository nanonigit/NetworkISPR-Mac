import Foundation
import Darwin

public struct PacketSummary: Sendable, Equatable {
    public var source = "—"
    public var destination = "—"
    public var protocolName = "Unknown"
    public var sourcePort: UInt16?
    public var destinationPort: UInt16?
    public var isTruncated = false
    public var quic: QUICPacketMetadata?
    public var protocolLabel: String {
        guard let quic else { return protocolName }
        return "\(protocolName) · QUIC \(quic.versionHex == "0x00000001" ? "v1" : "v2")?"
    }
}

public enum PacketParser {
    public static func parse(_ data: Data, linkType: Int32) -> PacketSummary {
        let bytes = [UInt8](data)
        var result = PacketSummary()
        var offset = 0
        var type: UInt16 = 0
        func word(_ index: Int) -> UInt16 { UInt16(bytes[index]) << 8 | UInt16(bytes[index + 1]) }

        switch linkType {
        case 1: // Ethernet; up to two VLAN tags.
            guard bytes.count >= 14 else { result.isTruncated = true; return result }
            offset = 14
            type = word(12)
            for _ in 0..<2 where type == 0x8100 || type == 0x88a8 {
                guard bytes.count >= offset + 4 else { result.isTruncated = true; return result }
                type = word(offset + 2)
                offset += 4
            }
        case 0: // DLT_NULL: native host-endian address family.
            guard bytes.count >= 4 else { result.isTruncated = true; return result }
            let family = UInt32(bytes[0]) | UInt32(bytes[1]) << 8 | UInt32(bytes[2]) << 16 | UInt32(bytes[3]) << 24
            let swapped = family.byteSwapped
            type = family == UInt32(AF_INET) || swapped == UInt32(AF_INET) ? 0x0800
                : family == UInt32(AF_INET6) || swapped == UInt32(AF_INET6) ? 0x86dd : 0
            offset = 4
        case 12, 101: // DLT_RAW (platform-specific value and LINKTYPE_RAW).
            guard let first = bytes.first else { result.isTruncated = true; return result }
            type = first >> 4 == 4 ? 0x0800 : first >> 4 == 6 ? 0x86dd : 0
        default:
            result.protocolName = "Link \(linkType)"
            return result
        }

        if type == 0x0806 { result.protocolName = "ARP"; return result }
        var transport: UInt8
        var end = bytes.count
        if type == 0x0800 {
            result.protocolName = "IPv4"
            guard bytes.count >= offset + 20, bytes[offset] >> 4 == 4 else {
                result.isTruncated = true; return result
            }
            let headerLength = Int(bytes[offset] & 15) * 4
            let totalLength = Int(word(offset + 2))
            guard headerLength >= 20, totalLength >= headerLength, bytes.count >= offset + headerLength else {
                result.isTruncated = true; return result
            }
            result.source = bytes[(offset + 12)..<(offset + 16)].map(String.init).joined(separator: ".")
            result.destination = bytes[(offset + 16)..<(offset + 20)].map(String.init).joined(separator: ".")
            result.isTruncated = bytes.count < offset + totalLength
            end = min(bytes.count, offset + totalLength)
            transport = bytes[offset + 9]
            if word(offset + 6) & 0x1fff != 0 {
                result.protocolName = "IPv4 fragment"
                return result
            }
            offset += headerLength
        } else if type == 0x86dd {
            result.protocolName = "IPv6"
            guard bytes.count >= offset + 40, bytes[offset] >> 4 == 6 else {
                result.isTruncated = true; return result
            }
            result.source = ipv6(Array(bytes[(offset + 8)..<(offset + 24)]))
            result.destination = ipv6(Array(bytes[(offset + 24)..<(offset + 40)]))
            let length = Int(word(offset + 4))
            result.isTruncated = bytes.count < offset + 40 + length
            end = min(bytes.count, offset + 40 + length)
            transport = bytes[offset + 6]
            offset += 40
        } else {
            result.protocolName = String(format: "EtherType 0x%04x", type)
            return result
        }

        switch transport {
        case 6, 17:
            result.protocolName = transport == 6 ? "TCP" : "UDP"
            let minimum = transport == 6 ? 20 : 8
            guard end >= offset + minimum else { result.isTruncated = true; return result }
            if transport == 6 {
                let size = Int(bytes[offset + 12] >> 4) * 4
                guard size >= 20, end >= offset + size else { result.isTruncated = true; return result }
            } else {
                let length = Int(word(offset + 4))
                guard length >= 8 else { result.isTruncated = true; return result }
                if end < offset + length {
                    result.isTruncated = true
                } else if !result.isTruncated {
                    result.quic = QUICInspector.knownLongHeader(bytes[(offset + 8)..<(offset + length)])
                }
            }
            result.sourcePort = word(offset)
            result.destinationPort = word(offset + 2)
        case 1: result.protocolName = "ICMP"
        case 58: result.protocolName = "ICMPv6"
        default: result.protocolName = type == 0x86dd ? "IPv6 next header \(transport)" : "IP protocol \(transport)"
        }
        return result
    }

    private static func ipv6(_ bytes: [UInt8]) -> String {
        var output = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let converted = bytes.withUnsafeBytes { inet_ntop(AF_INET6, $0.baseAddress, &output, socklen_t(output.count)) }
        return converted == nil ? "IPv6" : String(decoding: output.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}

public struct CapturedPacket: Identifiable, Sendable, Equatable {
    public var id: Int { number }
    public let number: Int
    public let timestamp: Date
    public let wireLength: UInt32
    public let data: Data
    public let linkType: Int32
    public var summary: PacketSummary { PacketParser.parse(data, linkType: linkType) }

    public init(number: Int, timestamp: Date, wireLength: UInt32, data: Data, linkType: Int32) {
        self.number = number
        self.timestamp = timestamp
        self.wireLength = wireLength
        self.data = data
        self.linkType = linkType
    }

    public var hexDump: String { Self.hexPreview(data) }

    static func hexPreview(_ data: Data) -> String {
        let bytes = Array(data.prefix(4096))
        let lines = stride(from: 0, to: bytes.count, by: 16).map { offset in
            String(format: "%04x  ", offset) + bytes[offset..<min(offset + 16, bytes.count)]
                .map { String(format: "%02x", $0) }.joined(separator: " ")
        }
        return lines.joined(separator: "\n") + (data.count > 4096 ? "\n" + Localization.current.text("… 表示は先頭4096 bytes") : "")
    }
}

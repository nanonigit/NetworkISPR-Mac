import XCTest
@testable import NetworkISPRCore

final class PacketParserTests: XCTestCase {
    private let ethernet: [UInt8] = Array(repeating: 0, count: 12) + [0x08, 0x00]
    private var ipv4: [UInt8] {
        [0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2]
    }
    private let udp: [UInt8] = [0x13, 0x88, 0, 53, 0, 8, 0, 0]

    func testEthernetIPv4UDPDecodesEndpoints() {
        let packet = PacketParser.parse(Data(ethernet + ipv4 + udp), linkType: 1)
        XCTAssertEqual(packet.source, "192.0.2.1")
        XCTAssertEqual(packet.destination, "198.51.100.2")
        XCTAssertEqual(packet.protocolName, "UDP")
        XCTAssertEqual(packet.sourcePort, 5000)
        XCTAssertEqual(packet.destinationPort, 53)
    }

    func testShortFramesNeverCrash() {
        for length in 0..<42 {
            _ = PacketParser.parse(Data((ethernet + ipv4 + udp).prefix(length)), linkType: 1)
        }
        XCTAssertTrue(PacketParser.parse(Data([0]), linkType: 1).isTruncated)
    }

    func testNonInitialIPv4FragmentIsNotParsedAsUDP() {
        var header = ipv4
        header[7] = 1
        let packet = PacketParser.parse(Data(ethernet + header + udp), linkType: 1)
        XCTAssertNil(packet.sourcePort)
        XCTAssertEqual(packet.protocolName, "IPv4 fragment")
    }

    func testEthernetPaddingIsNotParsedAsTransport() {
        var header = ipv4
        header[3] = 20
        let packet = PacketParser.parse(Data(ethernet + header + udp), linkType: 1)
        XCTAssertNil(packet.destinationPort)
        XCTAssertTrue(packet.isTruncated)
    }

    func testIPv6UDP() {
        let header: [UInt8] = [0x60, 0, 0, 0, 0, 8, 17, 64]
        let source: [UInt8] = [0x20, 1, 0x0d, 0xb8] + Array(repeating: 0, count: 11) + [1]
        let dest: [UInt8] = [0x20, 1, 0x0d, 0xb8] + Array(repeating: 0, count: 11) + [2]
        let packet = PacketParser.parse(Data(Array(repeating: 0, count: 12) + [0x86, 0xdd] + header + source + dest + udp), linkType: 1)
        XCTAssertEqual(packet.source, "2001:db8::1")
        XCTAssertEqual(packet.protocolName, "UDP")
    }

    func testVLANIPv4() {
        let frame = Array(repeating: UInt8(0), count: 12) + [0x81, 0, 0, 1, 0x08, 0] + ipv4 + udp
        XCTAssertEqual(PacketParser.parse(Data(frame), linkType: 1).destinationPort, 53)
    }

    func testUnsupportedLinkIsExplicit() {
        XCTAssertEqual(PacketParser.parse(Data(ethernet + ipv4), linkType: 9999).protocolName, "Link 9999")
    }

    func testIPv4InvalidHeaderLength() {
        var header = ipv4
        header[0] = 0x41
        XCTAssertTrue(PacketParser.parse(Data(ethernet + header + udp), linkType: 1).isTruncated)
    }

    func testIPv6ExtensionHeaderIsNotMislabelledUDP() {
        let header: [UInt8] = [0x60, 0, 0, 0, 0, 8, 0, 64] + Array(repeating: 0, count: 32)
        let packet = PacketParser.parse(Data(Array(repeating: 0, count: 12) + [0x86, 0xdd] + header + udp), linkType: 1)
        XCTAssertNil(packet.sourcePort)
        XCTAssertEqual(packet.protocolName, "IPv6 next header 0")
    }
}

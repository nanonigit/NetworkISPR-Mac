import XCTest
@testable import NetworkISPRCore

final class PacketParserTests: XCTestCase {
    private let ethernet: [UInt8] = Array(repeating: 0, count: 12) + [0x08, 0x00]
    private var ipv4: [UInt8] {
        [0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2]
    }
    private let udp: [UInt8] = [0x13, 0x88, 0, 53, 0, 8, 0, 0]

    func testTCPAndInvalidTCPDataOffset() {
        var header = ipv4
        header[3] = 40
        header[9] = 6
        var tcp: [UInt8] = [0x13, 0x88, 1, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 2, 0, 0, 0, 0, 0, 0]
        let valid = PacketParser.parse(Data(ethernet + header + tcp), linkType: 1)
        XCTAssertEqual(valid.protocolName, "TCP")
        XCTAssertEqual(valid.destinationPort, 443)
        XCTAssertFalse(valid.isTruncated)
        tcp[12] = 0x40
        XCTAssertTrue(PacketParser.parse(Data(ethernet + header + tcp), linkType: 1).isTruncated)
    }

    func testRawIPAndBothNullHeaderByteOrders() {
        let data = Data(ipv4 + udp)
        XCTAssertEqual(PacketParser.parse(data, linkType: 12).destinationPort, 53)
        XCTAssertEqual(PacketParser.parse(data, linkType: 101).source, "192.0.2.1")
        for prefix: [UInt8] in [[2, 0, 0, 0], [0, 0, 0, 2]] {
            XCTAssertEqual(PacketParser.parse(Data(prefix + ipv4 + udp), linkType: 0).destinationPort, 53)
        }
        XCTAssertTrue(PacketParser.parse(Data([0]), linkType: 0).isTruncated)
        XCTAssertTrue(PacketParser.parse(Data(), linkType: 101).isTruncated)
    }

    func testICMPAndARPProtocolIdentification() {
        var header = ipv4
        header[9] = 1
        XCTAssertEqual(PacketParser.parse(Data(ethernet + header + udp), linkType: 1).protocolName, "ICMP")
        let arp = Array(repeating: UInt8(0), count: 12) + [0x08, 0x06]
        XCTAssertEqual(PacketParser.parse(Data(arp), linkType: 1).protocolName, "ARP")
    }

    func testTruncatedVLANAndMalformedUDPLengthAreVisible() {
        let vlan = Array(repeating: UInt8(0), count: 12) + [0x81, 0, 0]
        XCTAssertTrue(PacketParser.parse(Data(vlan), linkType: 1).isTruncated)
        var invalid = udp
        invalid[5] = 7
        XCTAssertTrue(PacketParser.parse(Data(ethernet + ipv4 + invalid), linkType: 1).isTruncated)
        invalid[5] = 40
        XCTAssertTrue(PacketParser.parse(Data(ethernet + ipv4 + invalid), linkType: 1).isTruncated)
    }

    func testHexDisplayIsBoundedWithoutDiscardingStoredPacketData() {
        let data = Data(repeating: 0xab, count: 5000)
        let packet = CapturedPacket(number: 1, timestamp: Date(), wireLength: 5000, data: data, linkType: 1)
        XCTAssertEqual(packet.data.count, 5000)
        XCTAssertTrue(packet.hexDump.contains("4096"))
        XCTAssertFalse(packet.hexDump.contains("1000  "))
    }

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

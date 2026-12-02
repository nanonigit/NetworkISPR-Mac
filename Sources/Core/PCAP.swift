import Foundation
import Darwin

public enum CaptureFileError: LocalizedError {
    case invalid(String)
    public var errorDescription: String? {
        switch self { case .invalid(let message): return Localization.current.text(message) }
    }
}

public struct PCAPImport: Sendable {
    public let linkType: Int32
    public let packets: [CapturedPacket]
    public let hasMore: Bool
}

public enum PCAPReader {
    /// Stream classic PCAP; cap both packet count and total bytes retained for UI safety.
    public static func read(url: URL, limit: Int = 2000) throws -> PCAPImport {
        guard (1...10000).contains(limit) else { throw CaptureFileError.invalid("読込件数の上限が不正です。") }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        func exact(_ count: Int) throws -> [UInt8] {
            let bytes = [UInt8](try handle.read(upToCount: count) ?? Data())
            guard bytes.count == count else { throw CaptureFileError.invalid("PCAPが途中で切れています。") }
            return bytes
        }
        let header = try exact(24)
        let magic = Array(header.prefix(4))
        if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
            throw CaptureFileError.invalid("PCAPNG読込は未対応です。classic PCAPへ変換してください。")
        }
        let little = magic == [0xd4, 0xc3, 0xb2, 0xa1] || magic == [0x4d, 0x3c, 0xb2, 0xa1]
        let nano = magic == [0x4d, 0x3c, 0xb2, 0xa1] || magic == [0xa1, 0xb2, 0x3c, 0x4d]
        guard little || magic == [0xa1, 0xb2, 0xc3, 0xd4] || magic == [0xa1, 0xb2, 0x3c, 0x4d] else {
            throw CaptureFileError.invalid("classic PCAP形式ではありません。")
        }
        func integer(_ bytes: [UInt8], _ offset: Int, _ count: Int = 4) -> UInt32 {
            let slice = bytes[offset..<(offset + count)]
            return (little ? Array(slice.reversed()) : Array(slice)).reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        }
        guard integer(header, 4, 2) == 2, integer(header, 6, 2) == 4 else {
            throw CaptureFileError.invalid("PCAPのバージョンが未対応です。")
        }
        let snaplen = integer(header, 16)
        guard snaplen > 0, snaplen <= 262144 else { throw CaptureFileError.invalid("PCAPのsnaplenが上限262144を超えています。") }
        let linkType = Int32(bitPattern: integer(header, 20) & 0x0fffffff)
        var packets: [CapturedPacket] = []
        var retained = 0
        while true {
            let recordHeader = [UInt8](try handle.read(upToCount: 16) ?? Data())
            if recordHeader.isEmpty { return PCAPImport(linkType: linkType, packets: packets, hasMore: false) }
            guard recordHeader.count == 16 else { throw CaptureFileError.invalid("PCAPレコードヘッダーが途中で切れています。") }
            if packets.count >= limit { return PCAPImport(linkType: linkType, packets: packets, hasMore: true) }
            let seconds = integer(recordHeader, 0)
            let fraction = integer(recordHeader, 4)
            let captured = integer(recordHeader, 8)
            let original = integer(recordHeader, 12)
            guard captured <= snaplen, captured <= original, fraction < (nano ? 1_000_000_000 : 1_000_000) else {
                throw CaptureFileError.invalid("PCAPの長さまたは時刻が不正です。")
            }
            guard retained + Int(captured) <= 32 * 1024 * 1024 else {
                return PCAPImport(linkType: linkType, packets: packets, hasMore: true)
            }
            let bytes = try exact(Int(captured))
            retained += bytes.count
            packets.append(CapturedPacket(number: packets.count + 1,
                timestamp: Date(timeIntervalSince1970: Double(seconds) + Double(fraction) / (nano ? 1e9 : 1e6)),
                wireLength: original, data: Data(bytes), linkType: linkType))
        }
    }
}

/// Applies the shared analysis policy before opening or parsing an offline capture.
public struct PCAPAnalysisService: Sendable {
    private let securityPolicy: SecurityPolicyEngine

    public init(securityPolicy: SecurityPolicyEngine = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)) {
        self.securityPolicy = securityPolicy
    }

    public func read(url: URL) async throws -> PCAPImport {
        try await securityPolicy.require(.trafficAnalysis, scope: "offline PCAP analysis")
        return try await Task.detached(priority: .userInitiated) {
            try PCAPReader.read(url: url)
        }.value
    }
}

/// Single-owner writer. Create and use on the capture actor, never across executors.
public final class PCAPWriter {
    private let handle: FileHandle
    private let linkType: Int32
    public private(set) var bytesWritten: UInt64 = 24
    private var closed = false

    public init(url: URL, linkType: Int32) throws {
        let descriptor = url.path.withCString { Darwin.open($0, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600)) }
        guard descriptor >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        self.handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        self.linkType = linkType
        var header = Data([0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0])
        for value: UInt32 in [0, 0, 262144, UInt32(bitPattern: linkType)] { header.append(littleEndianData(value)) }
        do { try handle.write(contentsOf: header) }
        catch { try? handle.close(); throw error }
    }

    public func append(_ packet: CapturedPacket) throws {
        guard !closed, packet.linkType == linkType, packet.data.count <= 262144,
              packet.data.count <= packet.wireLength else { throw CaptureFileError.invalid("保存するパケットの形式が不正です。") }
        let time = packet.timestamp.timeIntervalSince1970
        guard time.isFinite, time >= 0, time < Double(UInt32.max) + 1 else {
            throw CaptureFileError.invalid("PCAPで保存できない時刻です。")
        }
        let seconds = UInt32(time.rounded(.down))
        let fraction = UInt32(min(999999, ((time - Double(seconds)) * 1e6).rounded(.down)))
        var record = Data()
        for value in [seconds, fraction, UInt32(packet.data.count), packet.wireLength] { record.append(littleEndianData(value)) }
        record.append(packet.data)
        try handle.write(contentsOf: record)
        bytesWritten += UInt64(record.count)
    }

    public func close() throws {
        guard !closed else { return }
        closed = true
        // FileHandle owns and closes its descriptor even if synchronizing fails.
        do { try handle.synchronize() }
        catch { try? handle.close(); throw error }
        try handle.close()
    }
}

private func littleEndianData(_ value: UInt32) -> Data {
    var number = value.littleEndian
    return withUnsafeBytes(of: &number) { Data($0) }
}

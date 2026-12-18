import Foundation
import CPcap
import Darwin

enum CaptureClientFilter {
    static func validate(_ address: String) throws {
        var value = in_addr()
        guard (7...15).contains(address.utf8.count),
              address.utf8.allSatisfy({ $0 == 46 || (48...57).contains($0) }),
              inet_pton(AF_INET, address, &value) == 1 else {
            throw CaptureFileError.invalid("Enter a valid client IPv4 address.")
        }
    }
}

struct CaptureFrame: Sendable {
    let timestamp: Date
    let wireLength: UInt32
    let data: Data
}

struct CaptureStatistics: Sendable {
    let kernelDrops: UInt32
    let interfaceDrops: UInt32
}

/// Instances are created by a factory inside CaptureEngine and never leave that actor.
protocol CaptureSource: AnyObject {
    var linkType: Int32 { get }
    var warning: String? { get }
    func restrictToClient(_ address: String) throws
    func next() throws -> CaptureFrame?
    func statistics() throws -> CaptureStatistics
    func close()
}

extension CaptureSource {
    func restrictToClient(_ address: String) throws {
        throw CaptureFileError.invalid("Cannot apply the client capture filter.")
    }
}

/// The file boundary is separate so disk-full and flush failures can be injected without raw capture.
protocol CaptureSink: AnyObject {
    var bytesWritten: UInt64 { get }
    func append(_ packet: CapturedPacket) throws
    func close() throws
}

extension PCAPWriter: CaptureSink {}

public enum PCAPStorageLimitMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case stopAtLimit = "stop_at_limit"
    case ringBufferOverwrite = "ring_buffer_overwrite"
    public var id: String { rawValue }
}

struct CaptureLimits: Sendable {
    var fileBytes: UInt64 = 32 * 1024 * 1024
    var sessionBytes: UInt64 = 256 * 1024 * 1024
    var limitMode: PCAPStorageLimitMode = .stopAtLimit
}

/// The only raw libpcap owner. Cleanup is idempotent, including failed initialization and deinit.
final class PcapCaptureSource: CaptureSource {
    private var handle: OpaquePointer?
    let linkType: Int32
    let warning: String?

    convenience init(interface: String) throws {
        var buffer = [CChar](repeating: 0, count: Int(PCAP_ERRBUF_SIZE))
        // No promiscuous mode or interface/network configuration changes.
        guard let opened = pcap_open_live(interface, 262144, 0, 100, &buffer) else {
            throw CaptureFileError.invalid(Localization.current.format("キャプチャを開始できません: %@\n現在の利用者にBPF取得権限がない場合、署名済みヘルパーの導入が必要です（本ビルドでは未導入）。", text(buffer)))
        }
        let notice = text(buffer)
        guard pcap_setnonblock(opened, 1, &buffer) == 0 else {
            pcap_close(opened)
            throw CaptureFileError.invalid(Localization.current.format("非同期キャプチャの準備に失敗しました: %@", text(buffer)))
        }
        try self.init(takingOwnershipOf: opened, warning: notice.isEmpty ? nil : notice)
    }

    /// Consumes a libpcap handle, including on failure. Offline handles allow independent native format tests.
    init(takingOwnershipOf opened: OpaquePointer, warning: String? = nil) throws {
        let detectedLink = pcap_datalink(opened)
        guard detectedLink >= 0 else {
            pcap_close(opened)
            throw CaptureFileError.invalid("キャプチャのリンク形式を取得できません。")
        }
        handle = opened
        linkType = detectedLink
        self.warning = warning
    }

    func restrictToClient(_ address: String) throws {
        try CaptureClientFilter.validate(address)
        var program = bpf_program()
        guard let handle, pcap_compile(handle, &program, "ip host \(address)", 1, UInt32.max) == 0 else {
            throw CaptureFileError.invalid("Cannot apply the client capture filter.")
        }
        defer { pcap_freecode(&program) }
        guard pcap_setfilter(handle, &program) == 0 else {
            throw CaptureFileError.invalid("Cannot apply the client capture filter.")
        }
    }

    func next() throws -> CaptureFrame? {
        guard let handle else { throw CaptureFileError.invalid("キャプチャは停止しています。") }
        var header: UnsafeMutablePointer<pcap_pkthdr>?
        var bytes: UnsafePointer<UInt8>?
        let code = pcap_next_ex(handle, &header, &bytes)
        if code == 0 { return nil }
        guard code == 1, let header, let bytes else {
            throw CaptureFileError.invalid(Localization.current.format("取得が停止しました (%@): %@", String(code), String(cString: pcap_geterr(handle))))
        }
        let info = header.pointee
        guard info.caplen <= 262144, info.caplen <= info.len else {
            throw CaptureFileError.invalid("キャプチャ長が不正なため停止しました。")
        }
        return CaptureFrame(timestamp: Date(timeIntervalSince1970: Double(info.ts.tv_sec) + Double(info.ts.tv_usec) / 1e6),
                            wireLength: info.len, data: Data(bytes: bytes, count: Int(info.caplen)))
    }

    func statistics() throws -> CaptureStatistics {
        guard let handle else { throw CaptureFileError.invalid("キャプチャは停止しています。") }
        var value = pcap_stat()
        guard pcap_stats(handle, &value) == 0 else {
            throw CaptureFileError.invalid(String(cString: pcap_geterr(handle)))
        }
        return CaptureStatistics(kernelDrops: value.ps_drop, interfaceDrops: value.ps_ifdrop)
    }

    func close() {
        if let handle { pcap_close(handle); self.handle = nil }
    }

    deinit { close() }
}

private func text(_ buffer: [CChar]) -> String {
    String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
}

import Foundation
import CPcap
import Darwin

public struct CaptureStatus: Sendable {
    public var isRunning = false
    public var packetCount = 0
    public var byteCount: UInt64 = 0
    public var kernelDrops: UInt32?
    public var interfaceDrops: UInt32?
    public var statisticsError: String?
    public var files: [URL] = []
    public var preview: [CapturedPacket] = []
    public var failure: String?
    public var warning: String?
    public init() {}
}

/// Owns pcap and file descriptors on one executor. Never writes network settings.
public actor CaptureEngine {
    private var handle: OpaquePointer?
    private var writer: PCAPWriter?
    private var worker: Task<Void, Never>?
    private var value = CaptureStatus()
    private var sessionDirectory: URL?
    private var linkType: Int32 = 1
    private let maximumFileBytes: UInt64 = 32 * 1024 * 1024
    private let maximumSessionBytes: UInt64 = 256 * 1024 * 1024

    public init() {}

    public static var libraryVersion: String { String(cString: pcap_lib_version()) }

    public func status() -> CaptureStatus { value }

    public func start(interface: String, directory: URL, authorized: Bool) throws {
        guard authorized else { throw CaptureFileError.invalid("管理権限または検証許可のある対象であることを確認してください。") }
        guard handle == nil else { throw CaptureFileError.invalid("キャプチャは実行中です。先に停止してください。") }
        guard !interface.isEmpty, interface.utf8.count < Int(IFNAMSIZ), if_nametoindex(interface) != 0 else {
            throw CaptureFileError.invalid("選択したインターフェースが見つかりません。再検出してください。")
        }
        var errorBuffer = [CChar](repeating: 0, count: Int(PCAP_ERRBUF_SIZE))
        // Non-promiscuous: do not change the selected interface's capture mode.
        guard let opened = pcap_open_live(interface, 262144, 0, 100, &errorBuffer) else {
            let detail = text(errorBuffer)
            throw CaptureFileError.invalid("キャプチャを開始できません: \(detail)\n現在の利用者にBPF取得権限がない場合、署名済みヘルパーの導入が必要です（本ビルドでは未導入）。")
        }
        let warning = text(errorBuffer)
        guard pcap_setnonblock(opened, 1, &errorBuffer) == 0 else {
            pcap_close(opened)
            throw CaptureFileError.invalid("非同期キャプチャの準備に失敗しました: \(text(errorBuffer))")
        }
        let detectedLink = pcap_datalink(opened)
        guard detectedLink >= 0 else {
            pcap_close(opened)
            throw CaptureFileError.invalid("キャプチャのリンク形式を取得できません。")
        }
        do {
            let session = directory.appendingPathComponent("Capture-" + UUID().uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: session, withIntermediateDirectories: true,
                                                   attributes: [.posixPermissions: 0o700])
            linkType = detectedLink
            value = CaptureStatus()
            sessionDirectory = session
            try rotateFile()
            handle = opened
            value.isRunning = true
            value.warning = warning.isEmpty ? nil : warning
        } catch {
            pcap_close(opened)
            throw error
        }
        worker = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                guard await self.poll() else { return }
                do { try await Task.sleep(for: .milliseconds(20)) }
                catch { return }
            }
        }
    }

    public func stop() throws {
        worker?.cancel()
        worker = nil
        if let handle {
            updateStatistics(handle)
            pcap_close(handle)
            self.handle = nil
        }
        value.isRunning = false
        let closing = writer
        writer = nil
        do { try closing?.close() }
        catch { value.failure = error.localizedDescription; throw error }
    }

    private func rotateFile() throws {
        try writer?.close()
        guard let sessionDirectory else { throw CaptureFileError.invalid("保存先が未設定です。") }
        let url = sessionDirectory.appendingPathComponent(String(format: "capture-%04d.pcap", value.files.count + 1))
        writer = try PCAPWriter(url: url, linkType: linkType)
        value.files.append(url)
    }

    private func poll() -> Bool {
        guard let handle, value.isRunning else { return false }
        do {
            // Bounded work per tick keeps stop/status requests responsive under load.
            for _ in 0..<128 {
                var header: UnsafeMutablePointer<pcap_pkthdr>?
                var bytes: UnsafePointer<UInt8>?
                let code = pcap_next_ex(handle, &header, &bytes)
                if code == 0 { break }
                guard code == 1, let header, let bytes else {
                    throw CaptureFileError.invalid("取得が停止しました: \(String(cString: pcap_geterr(handle)))")
                }
                let info = header.pointee
                guard info.caplen <= 262144, info.caplen <= info.len else {
                    throw CaptureFileError.invalid("キャプチャ長が不正なため停止しました。")
                }
                let required = UInt64(info.caplen) + 16
                let stored = value.byteCount + UInt64(value.files.count) * 24
                guard stored + required <= maximumSessionBytes else {
                    throw CaptureFileError.invalid("保存上限256 MiBに達したため解析を停止しました。インターネット共有は変更していません。")
                }
                if let writer, writer.bytesWritten + required > maximumFileBytes { try rotateFile() }
                let packet = CapturedPacket(number: value.packetCount + 1,
                    timestamp: Date(timeIntervalSince1970: Double(info.ts.tv_sec) + Double(info.ts.tv_usec) / 1e6),
                    wireLength: info.len, data: Data(bytes: bytes, count: Int(info.caplen)), linkType: linkType)
                try writer?.append(packet)
                value.packetCount += 1
                value.byteCount += required
                value.preview.append(packet)
                // Retain a small UI window; all packets still go to PCAP within the session budget.
                while value.preview.count > 200 || value.preview.reduce(0, { $0 + $1.data.count }) > 4 * 1024 * 1024 {
                    value.preview.removeFirst()
                }
            }
            updateStatistics(handle)
            return true
        } catch {
            value.failure = error.localizedDescription
            do { try stop() }
            catch { value.failure = (value.failure ?? "") + "\n保存終了エラー: " + error.localizedDescription }
            return false
        }
    }

    private func updateStatistics(_ handle: OpaquePointer) {
        var statistics = pcap_stat()
        if pcap_stats(handle, &statistics) == 0 {
            value.kernelDrops = statistics.ps_drop
            value.interfaceDrops = statistics.ps_ifdrop
            value.statisticsError = nil
        } else {
            value.kernelDrops = nil
            value.interfaceDrops = nil
            value.statisticsError = String(cString: pcap_geterr(handle))
        }
    }
}

private func text(_ buffer: [CChar]) -> String {
    String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
}

import Foundation
import CPcap
import Darwin

public struct CaptureStatus: Sendable, Equatable {
    public var isRunning = false
    public var packetCount = 0
    public var byteCount: UInt64 = 0
    public var storedBytes: UInt64 = 0
    public var kernelDrops: UInt32?
    public var interfaceDrops: UInt32?
    public var statisticsError: String?
    public var files: [URL] = []
    public var evictedFileCount = 0
    public var storageLimitMode: PCAPStorageLimitMode = .stopAtLimit
    public var preview: [CapturedPacket] = []
    public var failure: String?
    public var warning: String?
    public init() {}
}

/// Owns pcap and file descriptors on one executor. Never writes network settings.
public actor CaptureEngine {
    private var source: (any CaptureSource)?
    private var writer: (any CaptureSink)?
    private var worker: Task<Void, Never>?
    private var value = CaptureStatus()
    private var sessionDirectory: URL?
    private var linkType: Int32 = 1
    private let sourceFactory: @Sendable (String) throws -> any CaptureSource
    private let sinkFactory: @Sendable (URL, Int32) throws -> any CaptureSink
    private var limits: CaptureLimits
    private let automaticPolling: Bool
    private let securityPolicy: SecurityPolicyEngine
    private var fileSizes: [UInt64] = []
    private var nextFileSequence = 1
    private var sessionID: UUID?
    private var policyScope = "capture"
    private var processingPackets = false

    public init(securityPolicy: SecurityPolicyEngine = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)) {
        sourceFactory = { try PcapCaptureSource(interface: $0) }
        sinkFactory = { try PCAPWriter(url: $0, linkType: $1) }
        limits = CaptureLimits()
        automaticPolling = true
        self.securityPolicy = securityPolicy
    }

    init(sourceFactory: @escaping @Sendable (String) throws -> any CaptureSource,
         sinkFactory: @escaping @Sendable (URL, Int32) throws -> any CaptureSink = { try PCAPWriter(url: $0, linkType: $1) },
         limits: CaptureLimits = CaptureLimits(), automaticPolling: Bool = true,
         securityPolicy: SecurityPolicyEngine = SecurityPolicyEngine(fileURL: nil)) {
        self.sourceFactory = sourceFactory
        self.sinkFactory = sinkFactory
        self.limits = limits
        self.automaticPolling = automaticPolling
        self.securityPolicy = securityPolicy
    }

    public func setStorageLimitMode(_ mode: PCAPStorageLimitMode) {
        limits.limitMode = mode
        value.storageLimitMode = mode
    }

    deinit { worker?.cancel() }

    public static var libraryVersion: String { String(cString: pcap_lib_version()) }

    public func status() -> CaptureStatus { value }

    func start(interface: String, directory: URL, authorized: Bool, clientIPv4: String? = nil) throws {
        guard authorized else { throw CaptureFileError.invalid("管理権限または検証許可のある対象であることを確認してください。") }
        guard source == nil else { throw CaptureFileError.invalid("キャプチャは実行中です。先に停止してください。") }
        guard !interface.isEmpty, interface.utf8.count < Int(IFNAMSIZ), if_nametoindex(interface) != 0 else {
            throw CaptureFileError.invalid("選択したインターフェースが見つかりません。再検出してください。")
        }
        guard limits.fileBytes >= 40, limits.sessionBytes >= 40 else {
            throw CaptureFileError.invalid("PCAPの保存上限が小さすぎます。")
        }
        let opened = try sourceFactory(interface)
        do {
            if let clientIPv4 { try opened.restrictToClient(clientIPv4) }
            let session = directory.appendingPathComponent("Capture-" + UUID().uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: session, withIntermediateDirectories: true,
                                                   attributes: [.posixPermissions: 0o700])
            linkType = opened.linkType
            value = CaptureStatus()
            value.storageLimitMode = limits.limitMode
            fileSizes = []
            nextFileSequence = 1
            sessionDirectory = session
            policyScope = interface
            sessionID = UUID()
            try rotateFile()
            source = opened
            value.isRunning = true
            value.warning = opened.warning
        } catch {
            sessionID = nil
            opened.close()
            throw error
        }
        guard automaticPolling else { return }
        worker = Task { [weak self] in
            while !Task.isCancelled {
                // Do not keep the actor alive across sleep when its owner releases it.
                guard await self?.processAvailablePackets() == true else { return }
                do { try await Task.sleep(for: .milliseconds(20)) }
                catch { return }
            }
        }
    }

    public func stop() throws {
        worker?.cancel()
        worker = nil
        sessionID = nil
        if let source {
            updateStatistics(source)
            source.close()
            self.source = nil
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
        let url = sessionDirectory.appendingPathComponent(String(format: "capture-%04d.pcap", nextFileSequence))
        nextFileSequence += 1
        writer = try sinkFactory(url, linkType)
        value.files.append(url)
        fileSizes.append(24)
        value.storedBytes += 24
    }

    private func evictOldestCompletedFilesIfNeeded(for incomingBytes: UInt64, sessionID: UUID) async throws -> Bool {
        while value.storedBytes + incomingBytes > limits.sessionBytes && value.files.count > 1 {
            guard let oldestURL = value.files.first, let oldestSize = fileSizes.first else { break }
            try await securityPolicy.require(.deleteTrafficData, scope: policyScope)
            // The policy call suspends this actor. Do not delete a file if stop or a new session won the race.
            guard value.isRunning, self.sessionID == sessionID else { return false }
            try FileManager.default.removeItem(at: oldestURL)
            value.files.removeFirst()
            fileSizes.removeFirst()
            value.storedBytes = value.storedBytes >= oldestSize ? (value.storedBytes - oldestSize) : 0
            value.evictedFileCount += 1
        }
        return true
    }

    func processAvailablePackets() async -> Bool {
        guard let source, value.isRunning, let sessionID else { return false }
        guard !processingPackets else { return true }
        processingPackets = true
        defer { processingPackets = false }
        do {
            // Bounded work per tick keeps stop/status requests responsive under load.
            for _ in 0..<128 {
                guard let frame = try source.next() else { break }
                guard frame.data.count <= 262144, frame.data.count <= frame.wireLength else {
                    throw CaptureFileError.invalid("キャプチャ長が不正なため停止しました。")
                }
                guard let writer else { throw CaptureFileError.invalid("保存ファイルが開かれていません。") }
                let required = UInt64(frame.data.count) + 16
                guard required + 24 <= limits.fileBytes else {
                    throw CaptureFileError.invalid("単一パケットがファイル保存上限を超えるため解析を停止しました。")
                }
                let needsRotation = writer.bytesWritten + required > limits.fileBytes
                let headerBytes: UInt64 = needsRotation ? 24 : 0
                if value.storedBytes + required + headerBytes > limits.sessionBytes {
                    if limits.limitMode == .ringBufferOverwrite {
                        guard try await evictOldestCompletedFilesIfNeeded(
                            for: required + headerBytes,
                            sessionID: sessionID
                        ) else { return false }
                    }
                    guard value.storedBytes + required + headerBytes <= limits.sessionBytes else {
                        throw CaptureFileError.invalid(Localization.current.format("保存上限に達したため解析を停止しました（%@ bytes）。インターネット共有は変更していません。", String(limits.sessionBytes)))
                    }
                }
                if needsRotation { try rotateFile() }
                let packet = CapturedPacket(number: value.packetCount + 1,
                    timestamp: frame.timestamp, wireLength: frame.wireLength, data: frame.data, linkType: linkType)
                guard let activeWriter = self.writer else { throw CaptureFileError.invalid("保存ファイルが開かれていません。") }
                try activeWriter.append(packet)
                value.packetCount += 1
                value.byteCount += UInt64(frame.data.count)
                value.storedBytes += required
                if !fileSizes.isEmpty {
                    fileSizes[fileSizes.count - 1] += required
                }
                value.preview.append(packet)
                // Retain a small UI window; all packets still go to PCAP within the session budget.
                while value.preview.count > 200 || value.preview.reduce(0, { $0 + $1.data.count }) > 4 * 1024 * 1024 {
                    value.preview.removeFirst()
                }
            }
            updateStatistics(source)
            return true
        } catch {
            let primaryFailure = error.localizedDescription
            do { try stop(); value.failure = primaryFailure }
            catch { value.failure = primaryFailure + "\n" + Localization.current.format("保存終了エラー: %@", error.localizedDescription) }
            return false
        }
    }

    private func updateStatistics(_ source: any CaptureSource) {
        do {
            let statistics = try source.statistics()
            value.kernelDrops = statistics.kernelDrops
            value.interfaceDrops = statistics.interfaceDrops
            value.statisticsError = nil
        } catch {
            value.kernelDrops = nil
            value.interfaceDrops = nil
            value.statisticsError = error.localizedDescription
        }
    }
}

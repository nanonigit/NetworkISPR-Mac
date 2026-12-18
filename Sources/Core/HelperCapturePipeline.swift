import Foundation
import Darwin

/// Receives validated helper batches while keeping PCAP and quota handling in the unprivileged engine.
public actor HelperCapturePipeline {
    private let clientFactory: @Sendable () throws -> HelperCaptureClient
    private let sinkFactory: @Sendable (URL, Int32) throws -> any CaptureSink
    private let limits: CaptureLimits
    private let automaticPolling: Bool
    private let securityPolicy: SecurityPolicyEngine
    private var storageLimitMode: PCAPStorageLimitMode
    private var engine: CaptureEngine?
    private var client: HelperCaptureClient?
    private var buffer: HelperBatchSource?
    private var worker: Task<Void, Never>?
    private var generation: UUID?
    private var displayGeneration: UUID?
    private var opening: HelperOpeningCompletion?
    private var failure: String?

    public init(securityPolicy: SecurityPolicyEngine = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)) {
        clientFactory = { try HelperCaptureClient.connect() }
        sinkFactory = { try PCAPWriter(url: $0, linkType: $1) }
        limits = CaptureLimits()
        automaticPolling = true
        storageLimitMode = limits.limitMode
        self.securityPolicy = securityPolicy
    }

    init(clientFactory: @escaping @Sendable () throws -> HelperCaptureClient,
         sinkFactory: @escaping @Sendable (URL, Int32) throws -> any CaptureSink = { try PCAPWriter(url: $0, linkType: $1) },
         limits: CaptureLimits = CaptureLimits(), automaticPolling: Bool = true,
         securityPolicy: SecurityPolicyEngine = SecurityPolicyEngine(fileURL: nil)) {
        self.clientFactory = clientFactory
        self.sinkFactory = sinkFactory
        self.limits = limits
        self.automaticPolling = automaticPolling
        storageLimitMode = limits.limitMode
        self.securityPolicy = securityPolicy
    }

    deinit { worker?.cancel() }

    public func status() async -> CaptureStatus {
        var result = await engine?.status() ?? CaptureStatus()
        if let failure { result.failure = failure }
        return result
    }

    public func setStorageLimitMode(_ mode: PCAPStorageLimitMode) async {
        storageLimitMode = mode
        await engine?.setStorageLimitMode(mode)
    }

    func start(interface: String, directory: URL, authorized: Bool, clientIPv4: String? = nil) async throws {
        guard authorized else { throw HelperCaptureError.permissionRequired }
        guard generation == nil else { throw HelperClientError.busy }
        guard !interface.isEmpty, interface.utf8.count < Int(IFNAMSIZ), if_nametoindex(interface) != 0 else {
            throw HelperCaptureError.invalidInterface
        }
        let connected = try clientFactory()
        let token = UUID()
        let completed = HelperOpeningCompletion()
        generation = token
        displayGeneration = token
        opening = completed
        client = connected
        failure = nil
        var createdEngine: CaptureEngine?
        defer {
            completed.finish()
            if opening === completed { opening = nil }
        }
        do {
            try await connected.start(interface: interface, authorized: true, clientIPv4: clientIPv4)
            let first = try await connected.next()
            try Task.checkCancellation()
            guard generation == token else { throw HelperClientError.connectionClosed }
            let source = try HelperBatchSource(batch: first)
            var sessionLimits = limits
            sessionLimits.limitMode = storageLimitMode
            let storage = CaptureEngine(
                sourceFactory: { _ in source },
                sinkFactory: sinkFactory,
                limits: sessionLimits,
                automaticPolling: false,
                securityPolicy: securityPolicy
            )
            createdEngine = storage
            engine = storage
            buffer = source
            try await storage.start(interface: interface, directory: directory, authorized: true)
            guard generation == token else { throw HelperClientError.connectionClosed }
            guard await storage.processAvailablePackets() else {
                let state = await storage.status()
                throw CaptureFileError.invalid(state.failure ?? HelperClientError.connectionClosed.localizedDescription)
            }
            guard generation == token else { throw HelperClientError.connectionClosed }
            if automaticPolling {
                worker = Task { [weak self] in
                    while !Task.isCancelled {
                        do { try await Task.sleep(for: .milliseconds(20)) } catch { return }
                        guard await self?.pump(token: token) == true else { return }
                    }
                }
            }
        } catch {
            let reason = error.localizedDescription
            if generation == token {
                await end(token: token, reason: reason)
            } else {
                await connected.close()
                // Stop only this start's storage; a subsequent start may already own self.engine.
                do { try await createdEngine?.stop() }
                catch {
                    let combined = reason + "\n" + error.localizedDescription
                    if displayGeneration == token { failure = combined }
                    throw CaptureFileError.invalid(combined)
                }
            }
            throw error
        }
    }

    public func stop() async throws {
        generation = nil
        let oldClient = client
        let oldEngine = engine
        let oldWorker = worker
        let oldOpening = opening
        client = nil
        buffer = nil
        worker = nil
        oldWorker?.cancel()
        var errors: [String] = []
        do { try await oldClient?.stop() } catch { errors.append(error.localizedDescription) }
        await oldOpening?.wait()
        await oldWorker?.value
        do { try await oldEngine?.stop() } catch { errors.append(error.localizedDescription) }
        if !errors.isEmpty { throw CaptureFileError.invalid(errors.joined(separator: "\n")) }
    }

    private func pump(token: UUID) async -> Bool {
        guard generation == token, let client, let buffer, let engine else { return false }
        do {
            let batch = try await client.next()
            guard generation == token else { return false }
            try buffer.load(batch)
            guard await engine.processAvailablePackets() else {
                let state = await engine.status()
                await end(token: token, reason: state.failure ?? HelperClientError.connectionClosed.localizedDescription)
                return false
            }
            return generation == token
        } catch {
            await end(token: token, reason: error.localizedDescription)
            return false
        }
    }

    private func end(token: UUID, reason: String) async {
        guard generation == token else { return }
        generation = nil
        let oldClient = client
        let oldEngine = engine
        client = nil
        buffer = nil
        worker?.cancel()
        worker = nil
        var errors = [reason]
        do { try await oldClient?.stop() } catch { errors.append(error.localizedDescription) }
        do { try await oldEngine?.stop() } catch { errors.append(error.localizedDescription) }
        if displayGeneration == token { failure = errors.joined(separator: "\n") }
    }
}

/// Bounded, synchronous adapter consumed by the existing CaptureEngine actor.
private final class HelperBatchSource: CaptureSource, @unchecked Sendable {
    private let lock = NSLock()
    let linkType: Int32
    let warning: String?
    private var frames: [CaptureFrame] = []
    private var cursor = 0
    private var closed = false
    private var drops: CaptureStatistics?
    private var statisticsError: String?

    init(batch: HelperCaptureBatch) throws {
        linkType = batch.linkType
        warning = batch.warning
        try load(batch)
    }

    func load(_ batch: HelperCaptureBatch) throws {
        lock.lock(); defer { lock.unlock() }
        guard !closed, cursor >= frames.count, batch.linkType == linkType, batch.packets.count <= 128,
              batch.packets.reduce(0, { $0 + $1.data.count }) <= 1048576 else { throw HelperClientError.invalidReply }
        frames = batch.packets.map { CaptureFrame(timestamp: Date(timeIntervalSince1970: $0.timestamp), wireLength: $0.wireLength, data: $0.data) }
        cursor = 0
        if let kernel = batch.kernelDrops, let device = batch.interfaceDrops {
            drops = CaptureStatistics(kernelDrops: kernel, interfaceDrops: device)
        } else { drops = nil }
        statisticsError = batch.statisticsError
    }

    func next() throws -> CaptureFrame? {
        lock.lock(); defer { lock.unlock() }
        guard !closed else { throw HelperClientError.connectionClosed }
        guard cursor < frames.count else { return nil }
        defer { cursor += 1 }
        return frames[cursor]
    }

    func statistics() throws -> CaptureStatistics {
        lock.lock(); defer { lock.unlock() }
        if let statisticsError { throw CaptureFileError.invalid(statisticsError) }
        guard let drops else { throw HelperClientError.invalidReply }
        return drops
    }

    func close() { lock.lock(); closed = true; frames = []; cursor = 0; lock.unlock() }
}

/// Multiple concurrent stop calls can join an in-progress start without blocking a thread.
private final class HelperOpeningCompletion: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    func wait() async { await withCheckedContinuation { install($0) } }
    private func install(_ waiter: CheckedContinuation<Void, Never>) {
        lock.lock()
        if done { lock.unlock(); waiter.resume() }
        else { waiters.append(waiter); lock.unlock() }
    }
    func finish() {
        lock.lock()
        done = true
        let pending = waiters
        waiters = []
        lock.unlock()
        for waiter in pending { waiter.resume() }
    }
}

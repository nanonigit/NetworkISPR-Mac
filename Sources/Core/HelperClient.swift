import Foundation

public enum HelperClientError: String, Error, Sendable, Equatable {
    case invalidReply, timedOut, connectionClosed, busy, notRunning
}

protocol HelperRPCTransport: Sendable {
    func send(_ request: Data) async throws -> Data
    func close()
}

public actor HelperCaptureClient {
    @MainActor public private(set) static var lastVerifiedBatch: Date?
    private let transport: any HelperRPCTransport
    private var running = false
    private var closed = false
    private var busy = false
    private var nextNumber = 1
    private var linkType: Int32?

    init(transport: any HelperRPCTransport) { self.transport = transport }

    public static func connect() throws -> HelperCaptureClient {
        HelperCaptureClient(transport: NativeHelperRPC(trust: try HelperTrustConfiguration.currentApp()))
    }

    func start(interface: String, authorized: Bool, clientIPv4: String? = nil) async throws {
        guard authorized else { throw HelperCaptureError.permissionRequired }
        guard !closed else { throw HelperClientError.connectionClosed }
        guard !running else { throw HelperClientError.busy }
        let reply = try await request(HelperCaptureRequest(action: .start, interface: interface, authorized: true, clientIPv4: clientIPv4))
        guard reply.batch == nil else { close(); throw HelperClientError.invalidReply }
        running = true
    }

    public func next() async throws -> HelperCaptureBatch {
        guard running else { throw HelperClientError.notRunning }
        let reply = try await request(HelperCaptureRequest(action: .next))
        do {
            guard let batch = reply.batch, batch.linkType >= 0, linkType == nil || linkType == batch.linkType,
                  batch.packets.count <= 128, (batch.warning?.utf8.count ?? 0) <= 4096,
                  (batch.statisticsError?.utf8.count ?? 0) <= 4096 else { throw HelperClientError.invalidReply }
            if batch.statisticsError != nil {
                guard batch.kernelDrops == nil, batch.interfaceDrops == nil else { throw HelperClientError.invalidReply }
            } else {
                guard batch.kernelDrops != nil, batch.interfaceDrops != nil else { throw HelperClientError.invalidReply }
            }
            var expected = nextNumber
            var total = 0
            for packet in batch.packets {
                guard packet.number == expected, packet.data.count <= 262144,
                      packet.data.count <= packet.wireLength, packet.timestamp.isFinite,
                      packet.timestamp >= 0, packet.timestamp < 4294967296 else { throw HelperClientError.invalidReply }
                expected += 1
                total += packet.data.count
                guard total <= 1048576 else { throw HelperClientError.invalidReply }
            }
            nextNumber = expected
            linkType = batch.linkType
            if transport is NativeHelperRPC { await MainActor.run { Self.lastVerifiedBatch = Date() } }
            return batch
        } catch { close(); throw error }
    }

    public func stop() async throws {
        guard !closed else { return }
        defer { close() }
        if running, !busy {
            let reply = try await request(HelperCaptureRequest(action: .stop))
            guard reply.batch == nil else { throw HelperClientError.invalidReply }
        }
    }

    public func close() {
        guard !closed else { return }
        closed = true
        running = false
        transport.close()
    }

    private func request(_ request: HelperCaptureRequest) async throws -> HelperCaptureReply {
        guard !closed else { throw HelperClientError.connectionClosed }
        guard !busy else { throw HelperClientError.busy }
        busy = true
        defer { busy = false }
        do {
            let data = try JSONEncoder().encode(request)
            _ = try HelperCaptureRequest.decode(data)
            let reply = try await transport.send(data)
            try Task.checkCancellation()
            guard !closed, !reply.isEmpty, reply.count <= 2 * 1024 * 1024 else { throw HelperClientError.invalidReply }
            let decoded = try JSONDecoder().decode(HelperCaptureReply.self, from: reply)
            guard decoded.version == 1 else { throw HelperClientError.invalidReply }
            return decoded
        } catch {
            close()
            let wire = error as NSError
            if wire.domain == HelperTrustConfiguration.helperIdentifier {
                if let typed = HelperCaptureError(rawValue: wire.localizedDescription) { throw typed }
                if let typed = HelperIPCError(rawValue: wire.localizedDescription) { throw typed }
            }
            throw error
        }
    }
}

/// Resolves reply/error/cancel races without resuming a checked continuation more than once.
final class HelperRPCReply: @unchecked Sendable {
    private let lock = NSLock()
    private var result: Result<Data, Error>?
    private var continuation: CheckedContinuation<Data, Error>?

    @discardableResult func resolve(_ result: Result<Data, Error>) -> Bool {
        lock.lock()
        guard self.result == nil else { lock.unlock(); return false }
        self.result = result
        let waiting = continuation
        continuation = nil
        lock.unlock()
        waiting?.resume(with: result)
        return true
    }

    func value() async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in install(continuation) }
    }

    func value(timeout: Duration, onTimeout: @escaping @Sendable () -> Void) async throws -> Data {
        let deadline = Task { [weak self] in
            do { try await Task.sleep(for: timeout) } catch { return }
            if self?.resolve(.failure(HelperClientError.timedOut)) == true { onTimeout() }
        }
        defer { deadline.cancel() }
        return try await value()
    }

    private func install(_ waiting: CheckedContinuation<Data, Error>) {
        lock.lock()
        if let result { lock.unlock(); waiting.resume(with: result) }
        else if continuation != nil { lock.unlock(); waiting.resume(throwing: HelperClientError.busy) }
        else { continuation = waiting; lock.unlock() }
    }
}

/// Owns one signed XPC connection; it never registers a daemon or elevates the caller.
private final class NativeHelperRPC: HelperRPCTransport, @unchecked Sendable {
    private let connection: NSXPCConnection
    private let lock = NSLock()
    private var active: HelperRPCReply?
    private var closed = false

    init(trust: HelperTrustConfiguration) {
        connection = trust.makeHelperConnection()
        connection.remoteObjectInterface = NSXPCInterface(with: HelperCaptureXPC.self)
        connection.interruptionHandler = { [weak self] in self?.close() }
        connection.invalidationHandler = { [weak self] in self?.close() }
        connection.resume()
    }

    func send(_ request: Data) async throws -> Data {
        let reply = try reserve()
        defer { release(reply) }
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            if let remote = connection.remoteObjectProxyWithErrorHandler({ error in reply.resolve(.failure(error)) }) as? HelperCaptureXPC {
                remote.perform(request) { data, error in
                    if let error { reply.resolve(.failure(error)) }
                    else if let data, data.count <= 2 * 1024 * 1024 { reply.resolve(.success(data)) }
                    else { reply.resolve(.failure(HelperClientError.invalidReply)) }
                }
            } else { reply.resolve(.failure(HelperClientError.invalidReply)) }
            return try await reply.value(timeout: .seconds(5), onTimeout: { self.close() })
        } onCancel: {
            reply.resolve(.failure(CancellationError()))
            self.close()
        }
    }

    func close() {
        lock.lock()
        guard !closed else { lock.unlock(); return }
        closed = true
        let reply = active
        active = nil
        lock.unlock()
        reply?.resolve(.failure(HelperClientError.connectionClosed))
        connection.invalidate()
    }

    private func reserve() throws -> HelperRPCReply {
        lock.lock(); defer { lock.unlock() }
        guard !closed else { throw HelperClientError.connectionClosed }
        guard active == nil else { throw HelperClientError.busy }
        let reply = HelperRPCReply()
        active = reply
        return reply
    }

    private func release(_ reply: HelperRPCReply) {
        lock.lock()
        if active === reply { active = nil }
        lock.unlock()
    }

    deinit { close() }
}

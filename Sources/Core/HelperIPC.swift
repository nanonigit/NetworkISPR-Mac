import Foundation

@objc public protocol HelperCaptureXPC {
    func perform(_ request: Data, withReply reply: @escaping @Sendable (Data?, NSError?) -> Void)
}

public enum HelperIPCError: String, Error, Sendable {
    case invalidRequest, connectionClosed, requestInProgress
}

public struct HelperCaptureRequest: Codable, Sendable {
    public enum Action: String, Codable, Sendable { case start, next, stop }
    public let action: Action
    public let interface: String?
    public let authorized: Bool?
    public let clientIPv4: String?

    public init(action: Action, interface: String? = nil, authorized: Bool? = nil, clientIPv4: String? = nil) {
        self.clientIPv4 = clientIPv4
        self.action = action
        self.interface = interface
        self.authorized = authorized
    }

    public static func decode(_ data: Data) throws -> HelperCaptureRequest {
        guard !data.isEmpty, data.count <= 4096,
              let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw HelperIPCError.invalidRequest
        }
        let request = try JSONDecoder().decode(Self.self, from: data)
        var expected: Set<String> = request.action == .start ? ["action", "interface", "authorized"] : ["action"]
        if let address = request.clientIPv4 {
            guard request.action == .start else { throw HelperIPCError.invalidRequest }
            try CaptureClientFilter.validate(address)
            expected.insert("clientIPv4")
        }
        guard Set(object.keys) == expected else { throw HelperIPCError.invalidRequest }
        if request.action == .start {
            guard let name = request.interface, !name.isEmpty, name.utf8.count < 16,
                  name.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) }),
                  request.authorized != nil else { throw HelperIPCError.invalidRequest }
        }
        return request
    }
}

public struct HelperCaptureReply: Codable, Sendable {
    public let version: Int
    public let batch: HelperCaptureBatch?
    init(batch: HelperCaptureBatch? = nil) { version = 1; self.batch = batch }
}

/// Synchronous ingress backpressure before spawning an async task for an XPC request.
public final class HelperRequestGate: @unchecked Sendable {
    private let lock = NSLock()
    private var busy = false
    private var closed = false
    public init() {}
    public func begin(byteCount: Int) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard byteCount > 0, byteCount <= 4096, !busy, !closed else { return false }
        busy = true
        return true
    }
    public func finish() { lock.lock(); busy = false; lock.unlock() }
    @discardableResult public func close() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !closed else { return false }
        closed = true
        return true
    }
}

/// The owner is generated on the server and never decoded from a client message.
public actor HelperConnectionSession {
    private let owner = UUID()
    private let broker: HelperCaptureBroker
    private var closed = false
    private var busy = false
    private let policyStore: ProtectedPolicyStore?

    package init(broker: HelperCaptureBroker, callerUID: uid_t) throws {
        self.broker = broker
        policyStore = try ProtectedPolicyStore.system(uid: callerUID)
    }

    init(broker: HelperCaptureBroker, policyStore: ProtectedPolicyStore? = nil) {
        self.broker = broker
        self.policyStore = policyStore
    }

    package func handle(_ data: Data) async throws -> Data {
        guard !closed else { throw HelperIPCError.connectionClosed }
        guard !busy else { throw HelperIPCError.requestInProgress }
        busy = true
        defer { busy = false }
        let request = try HelperCaptureRequest.decode(data)
        let response: HelperCaptureReply
        switch request.action {
        case .start:
            // decode guarantees these fields, but keep the privileged call fail-closed if the contract changes.
            guard let name = request.interface, let authorized = request.authorized else { throw HelperIPCError.invalidRequest }
            // The signed app already evaluated Ask. Recheck revocation without consuming a second grant.
            if let policyStore {
                let bytes = try policyStore.apply(.init(command: .read), administrator: false)
                let current = try ProtectedPolicyStore.decode(bytes)
                guard !CaptureService.operations(usesHelper: true).contains(where: {
                    current.disposition(for: $0) == .deny
                }) else { throw HelperCaptureError.permissionRequired }
            }
            try await broker.start(owner: owner, interface: name, authorized: authorized, clientIPv4: request.clientIPv4)
            response = HelperCaptureReply()
        case .next: response = try await HelperCaptureReply(batch: broker.next(owner: owner))
        case .stop:
            try await broker.stop(owner: owner)
            response = HelperCaptureReply()
        }
        // close can re-enter while awaiting broker.start; remove any source opened during that race.
        guard !closed else {
            await broker.disconnected(owner: owner)
            throw HelperIPCError.connectionClosed
        }
        return try JSONEncoder().encode(response)
    }

    public func close() async {
        closed = true
        await broker.disconnected(owner: owner)
    }
}

import Foundation
import Darwin
import CryptoKit
import Security

// The helper derives the user namespace from the connection, never from a request.
enum PolicyCommand: String, Codable { case read, commit, migrate, recover }
struct PolicyEnvelope: Codable {
    let command: PolicyCommand
    var revision: Data?
    var payload: Data?
    var credential: Data?
}

protocol PolicyChannel: Sendable {
    func send(_ request: PolicyEnvelope) throws -> Data
}

struct ProtectedPolicyStore: Sendable {
    let directory: URL
    let owner: uid_t
    private var live: URL { directory.appendingPathComponent("policy.json") }
    private var backup: URL { directory.appendingPathComponent("original.json") }
    private let failure = SecurityPolicyError.configurationUnreadable

    static func system(uid: uid_t) throws -> Self {
        guard geteuid() == 0, uid != 0, uid != uid_t.max else {
            throw SecurityPolicyError.configurationUnreadable
        }
        let base = URL(fileURLWithPath: "/private/var/db/com.nanonigit.NetworkISPRMac.Policy")
        try secureDirectory(base, owner: 0)
        return Self(directory: base.appendingPathComponent(String(uid)), owner: 0)
    }

    private static func secureDirectory(_ url: URL, owner: uid_t) throws {
        guard mkdir(url.path, 0o700) == 0 || errno == EEXIST else {
            throw SecurityPolicyError.configurationUnreadable
        }
        let fd = open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw SecurityPolicyError.configurationUnreadable }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == owner, info.st_mode & 0o777 == 0o700 else {
            throw SecurityPolicyError.configurationUnreadable
        }
    }

    static func decode(_ data: Data) throws -> SecurityPolicySnapshot {
        guard data.count <= 1_048_576 else { throw SecurityPolicyError.configurationUnreadable }
        let value = try JSONDecoder().decode(SecurityPolicySnapshot.self, from: data)
        guard value.configurationIssue == nil,
              Set(value.approvals.map(\.id)).count == value.approvals.count else {
            throw SecurityPolicyError.configurationUnreadable
        }
        return value
    }

    private func read(_ url: URL) throws -> Data? {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if fd < 0 && errno == ENOENT { return nil }
        guard fd >= 0 else { throw failure }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == owner, info.st_nlink == 1,
              info.st_mode & S_IFMT == S_IFREG, info.st_mode & 0o777 == 0o600,
              info.st_size >= 0, info.st_size <= 1_048_576 else { throw failure }
        if info.st_size == 0 { return Data() }
        guard let data = try file.read(upToCount: Int(info.st_size)), data.count == info.st_size else { throw failure }
        return data
    }

    private func publish(_ data: Data, to url: URL) throws {
        let stage = directory.appendingPathComponent(UUID().uuidString)
        let fd = open(stage.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw failure }
        defer { unlink(stage.path) }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        try file.write(contentsOf: data)
        try file.synchronize()
        try file.close()
        guard try read(stage) == data, rename(stage.path, url.path) == 0 else { throw failure }
    }

    // Exclusive across all helper connections. Stale clients cannot replay a consumed grant.
    func apply(_ request: PolicyEnvelope, administrator: Bool) throws -> Data {
        try Self.secureDirectory(directory, owner: owner)
        let fd = open(directory.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        guard fd >= 0 else { throw failure }
        defer { close(fd) }
        guard flock(fd, LOCK_EX) == 0 else { throw failure }
        defer { flock(fd, LOCK_UN) }
        let current = try read(live)
        switch request.command {
        case .read:
            guard let current else { throw failure }
            _ = try Self.decode(current)
            return current
        case .migrate:
            guard administrator, current == nil, let data = request.payload else { throw failure }
            _ = try Self.decode(data)
            if let prior = try read(backup) {
                // A missing live file could also mean loss after a successful migration.
                // Never republish a grant that may already have been consumed.
                guard prior == data, try Self.decode(prior).approvals.isEmpty else { throw failure }
            } else {
                try publish(data, to: backup)
            }
            try publish(data, to: live)
        case .recover:
            guard administrator, let original = try read(backup),
                  current.flatMap({ try? Self.decode($0) }) == nil else { throw failure }
            // An older helper cannot distinguish a newer valid policy from corruption
            // by decoding the full snapshot. Never roll it back on a version mismatch.
            struct VersionHeader: Decodable { let schemaVersion: Int }
            if let current, let header = try? JSONDecoder().decode(VersionHeader.self, from: current),
               header.schemaVersion > SecurityPolicySnapshot.currentSchemaVersion {
                throw failure
            }
            var restored = try Self.decode(original)
            // Never resurrect pre-migration authorizations after a rollback.
            restored.approvals.removeAll()
            let data = try JSONEncoder().encode(restored)
            _ = try Self.decode(data)
            try publish(data, to: live)
        case .commit:
            guard let current, let data = request.payload,
                  request.revision == Data(SHA256.hash(data: current)) else { throw failure }
            let next = try Self.decode(data)
            let previous = try Self.decode(current)
            guard administrator || previous.permitsRuntimeUpdate(next) else {
                throw SecurityPolicyError.administratorAuthorizationRequired
            }
            try publish(data, to: live)
        }
        return Data()
    }
}

/// Own the AuthorizationRef until the corresponding commit has been acknowledged.
final class PolicyAdminRight: @unchecked Sendable {
    private let ref: AuthorizationRef
    private init(_ ref: AuthorizationRef) { self.ref = ref }
    deinit { AuthorizationFree(ref, [.destroyRights]) }

    static func acquire() throws -> PolicyAdminRight {
        var ref: AuthorizationRef?
        guard AuthorizationCreate(nil, nil, [], &ref) == errAuthorizationSuccess, let ref else {
            throw SecurityPolicyError.administratorAuthorizationRequired
        }
        let right = PolicyAdminRight(ref)
        guard check(ref, flags: [.interactionAllowed, .extendRights]) else {
            throw SecurityPolicyError.administratorAuthorizationRequired
        }
        return right
    }

    private static func check(_ ref: AuthorizationRef, flags: AuthorizationFlags) -> Bool {
        "system.privilege.admin".withCString { name in
            var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
            return withUnsafeMutablePointer(to: &item) { pointer in
                var rights = AuthorizationRights(count: 1, items: pointer)
                let status = AuthorizationCopyRights(ref, &rights, nil, flags, nil)
                #if NETWORKISPR_VERIFICATION
                if flags.contains(.interactionAllowed) {
                    let result = status == errAuthorizationCanceled ? "cancelled" : String(status)
                    FileHandle.standardError.write(Data("admin-right=\(result)\n".utf8))
                }
                #endif
                return status == errAuthorizationSuccess
            }
        }
    }

    func export() throws -> Data {
        var form = AuthorizationExternalForm()
        guard AuthorizationMakeExternalForm(ref, &form) == errAuthorizationSuccess else {
            throw SecurityPolicyError.administratorAuthorizationRequired
        }
        return withUnsafeBytes(of: &form) { Data($0) }
    }

    static func verify(_ data: Data) -> Bool {
        var form = AuthorizationExternalForm()
        guard data.count == MemoryLayout.size(ofValue: form) else { return false }
        _ = withUnsafeMutableBytes(of: &form) { data.copyBytes(to: $0) }
        var ref: AuthorizationRef?
        guard AuthorizationCreateFromExternalForm(&form, &ref) == errAuthorizationSuccess, let ref else { return false }
        defer { AuthorizationFree(ref, [.destroyRights]) }
        return check(ref, flags: [])
    }
}

@objc public protocol PolicyAuthorityXPC {
    func exchange(_ data: Data, reply: @escaping @Sendable (Data?) -> Void)
}

public final class PolicyListener: NSObject, NSXPCListenerDelegate, Sendable {
    public static let service = HelperTrustConfiguration.helperIdentifier + ".Policy"
    public func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard let store = try? ProtectedPolicyStore.system(uid: connection.effectiveUserIdentifier) else { return false }
        connection.exportedInterface = NSXPCInterface(with: PolicyAuthorityXPC.self)
        connection.exportedObject = PolicyEndpoint(store: store)
        connection.resume()
        return true
    }
}

final class PolicyEndpoint: NSObject, PolicyAuthorityXPC {
    let store: ProtectedPolicyStore
    init(store: ProtectedPolicyStore) { self.store = store }

    func exchange(_ data: Data, reply: @escaping @Sendable (Data?) -> Void) {
        guard data.count <= 1_500_000, let request = try? JSONDecoder().decode(PolicyEnvelope.self, from: data) else {
            reply(nil)
            return
        }
        let authorized = request.credential.map(PolicyAdminRight.verify) ?? false
        guard request.credential == nil || authorized else { reply(nil); return }
        reply(try? store.apply(request, administrator: authorized))
    }
}

private final class PolicyReply: @unchecked Sendable {
    private let condition = NSCondition()
    private var done = false
    private var result: Data?
    func finish(_ data: Data?) {
        condition.lock()
        defer { condition.unlock() }
        guard !done else { return }
        result = data
        done = true
        condition.signal()
    }
    func wait() throws -> Data {
        let limit = Date().addingTimeInterval(5)
        condition.lock()
        defer { condition.unlock() }
        while !done {
            if !condition.wait(until: limit) { throw SecurityPolicyError.configurationUnreadable }
        }
        guard let result else { throw SecurityPolicyError.configurationUnreadable }
        return result
    }
}

struct SignedPolicyChannel: PolicyChannel {
    func send(_ request: PolicyEnvelope) throws -> Data {
        let trust = try HelperTrustConfiguration.currentPolicyClient()
        let connection = NSXPCConnection(machServiceName: PolicyListener.service, options: .privileged)
        connection.setCodeSigningRequirement(trust.helperRequirement)
        return try Self.exchange(request, over: connection)
    }

    static func exchange(_ request: PolicyEnvelope, over connection: NSXPCConnection) throws -> Data {
        connection.remoteObjectInterface = NSXPCInterface(with: PolicyAuthorityXPC.self)
        let response = PolicyReply()
        connection.interruptionHandler = { response.finish(nil) }
        connection.invalidationHandler = { response.finish(nil) }
        connection.resume()
        defer { connection.invalidate() }
        guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in response.finish(nil) }) as? PolicyAuthorityXPC else {
            throw SecurityPolicyError.configurationUnreadable
        }
        #if NETWORKISPR_UID_PROBE
        // Only an actual nil reply counts as rejection. Transport failures still throw.
        proxy.exchange(try JSONEncoder().encode(request)) { response.finish($0 ?? UIDPolicyProbe.rejected) }
        #else
        proxy.exchange(try JSONEncoder().encode(request)) { response.finish($0) }
        #endif
        let result = try response.wait()
        #if NETWORKISPR_UID_PROBE
        if result == UIDPolicyProbe.rejected { throw UIDPolicyProbe.Failure.rejected }
        #endif
        return result
    }
}

public enum PolicyMigration {
    static func source(at url: URL) throws -> Data {
        let data: Data
        if let existing = try SecurityPolicyEngine.legacyBytes(from: url) {
            data = existing
        } else {
            // Stable encoding for a fresh installation. The decoder supplies Secure defaults.
            data = Data(#"{"schemaVersion":3,"activeProfile":"secure"}"#.utf8)
        }
        _ = try ProtectedPolicyStore.decode(data)
        return data
    }

    public static func run(_ arguments: [String]) throws -> String {
        let channel = SignedPolicyChannel()
        let command: PolicyCommand
        var payload: Data?
        if arguments == ["--policy-recover", "--confirm"] {
            command = .recover
        } else {
            let data = try source(at: SecurityPolicyEngine.defaultFileURL)
            let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
            if arguments == ["--policy-preview"] {
                let snapshot = try ProtectedPolicyStore.decode(data)
                return "SHA256=\(digest) profile=\(snapshot.activeProfile.rawValue) approvals=\(snapshot.approvals.count) audit=\(snapshot.auditEvents.count)"
            }
            #if NETWORKISPR_PERSONAL_PINNED
            if arguments == ["--policy-register", digest, "--confirm"] {
                return try HelperRegistration.registerInitialPackage(source: data)
            }
            #endif
            guard arguments == ["--policy-import", digest, "--confirm"] else {
                throw SecurityPolicyError.configurationUnreadable
            }
            command = .migrate
            payload = data
        }
        _ = try HelperTrustConfiguration.currentApp()
        let right = try PolicyAdminRight.acquire()
        try withExtendedLifetime(right) {
            _ = try channel.send(PolicyEnvelope(command: command, payload: payload, credential: try right.export()))
        }
        let saved = try channel.send(PolicyEnvelope(command: .read))
        if let payload, saved != payload { throw SecurityPolicyError.configurationUnreadable }
        _ = try ProtectedPolicyStore.decode(saved)
        return "OK"
    }
}

#if NETWORKISPR_UID_PROBE
public enum UIDPolicyProbe {
    enum Failure: Error { case wrongUser, wrongFixture, rejected, unexpectedSuccess, changed }
    static let rejected = Data([0xff])
    static let fixture = Data(#"{"schemaVersion":3,"activeProfile":"secure","fixture":"NetworkISPR-G26-only"}"#.utf8)

    public static func run() throws {
        guard getuid() == geteuid(), geteuid() == uid_t.max - 1 else { throw Failure.wrongUser }
        try verify(SignedPolicyChannel())
    }

    static func verify(_ channel: any PolicyChannel) throws {
        let initial = try channel.send(.init(command: .read))
        guard initial == fixture else { throw Failure.wrongFixture }
        var changed = try ProtectedPolicyStore.decode(initial)
        changed.activeProfile = .testing
        let revision = Data(SHA256.hash(data: initial))
        let payload = try JSONEncoder().encode(changed)
        _ = try ProtectedPolicyStore.decode(payload)
        guard try channel.send(.init(command: .commit, revision: revision, payload: initial)).isEmpty,
              try channel.send(.init(command: .read)) == initial else { throw Failure.changed }
        do {
            _ = try channel.send(.init(command: .commit, revision: revision, payload: payload))
            throw Failure.unexpectedSuccess
        } catch Failure.rejected {}
        guard try channel.send(.init(command: .read)) == initial else { throw Failure.changed }
    }
}
#endif

import Foundation
import ServiceManagement
#if NETWORKISPR_PERSONAL_PINNED
import AppKit
#endif

public enum HelperRegistration {
    public static let scope = "NetworkISPR helper registration"

    public static func verifyPackage() throws {
        let trust = try HelperTrustConfiguration.currentApp()
        let bundle = Bundle.main.bundleURL
        try trust.verifyClient(at: bundle)
        #if NETWORKISPR_PERSONAL_PINNED
        try trust.verifyMCP(at: bundle.appendingPathComponent("Contents/Helpers/NetworkISPRMCP.app"))
        #endif
        try trust.verifyHelper(at: bundle.appendingPathComponent("Contents/Library/LaunchServices/NetworkISPRHelper"))
    }

    // At first registration the protected authority is not yet running. Only
    // an explicit admin operation against the reviewed migration source can register it.
    // macOS can report notFound for a valid bundled plist with no registration record.
    // Only the explicit bootstrap path verifies the root-owned package before registering.
    private struct RegistrationFailure: LocalizedError {
        let status: HelperRegistrationStatus
        var errorDescription: String? { status.localizedDescription }
    }

    private static func initialStatus(_ status: HelperRegistrationStatus) -> Bool {
        status == .notRegistered || status == .notFound
    }

    static func bootstrap(source: Data, reread: () throws -> Data, verify: () throws -> Void,
                          status: () -> HelperRegistrationStatus, authenticateAndInstall: () throws -> Void) throws {
        let before = status()
        guard initialStatus(before) else { throw RegistrationFailure(status: before) }
        try verify()
        let snapshot = try ProtectedPolicyStore.decode(source)
        guard snapshot.disposition(for: .installPrivilegedHelper) != .deny else {
            throw SecurityPolicyError.operationDenied(operation: .installPrivilegedHelper, scope: scope)
        }
        guard try reread() == source else { throw SecurityPolicyError.configurationUnreadable }
        try authenticateAndInstall()
    }

    static let updateScope = "NetworkISPR helper update"

    static func prepareUpdate(using policy: SecurityPolicyEngine,
                              check: @Sendable () throws -> Void,
                              authenticate: @Sendable () throws -> Void,
                              unregister: @Sendable () async throws -> Void) async throws {
        try check()
        try await policy.preflightHelperUpdate()
        try Task.checkCancellation()
        try authenticate()
        try Task.checkCancellation()
        try check()
        try await policy.require(.installPrivilegedHelper, scope: updateScope)
        try await unregister()
    }

    #if NETWORKISPR_PERSONAL_PINNED
    private static func verifyInstalledPackage() throws {
        try verifyPackage()
        let bundle = Bundle.main.bundleURL
        guard geteuid() != 0 else { throw HelperTrustError.untrustedSignature }
        // Protect the registration path as well as the signed executable.
        for relative in ["Contents/Library/LaunchServices/NetworkISPRHelper",
                         "Contents/Library/LaunchDaemons/\(HelperTrustConfiguration.helperIdentifier).plist"] {
            var item = bundle.appendingPathComponent(relative)
            while item.path != "/" {
                var info = stat()
                guard lstat(item.path, &info) == 0, info.st_uid == 0,
                      info.st_mode & S_IFMT != S_IFLNK, info.st_mode & 0o022 == 0,
                      !FileManager.default.isWritableFile(atPath: item.path) else {
                    throw HelperTrustError.untrustedSignature
                }
                item.deleteLastPathComponent()
            }
        }
    }

    public static func verifyInstalledConnection() throws {
        try verifyInstalledPackage()
        let status = HelperRegistrationStatus.read()
        guard status == .enabled else { throw RegistrationFailure(status: status) }
        let data = try SignedPolicyChannel().send(PolicyEnvelope(command: .read))
        _ = try ProtectedPolicyStore.decode(data)
    }

    public static func prepareInstalledUpdate() async throws {
        let policy = SecurityPolicyEngine(fileURL: nil)
        try await prepareUpdate(using: policy, check: {
            try verifyInstalledPackage()
            let clients = NSRunningApplication.runningApplications(withBundleIdentifier: HelperTrustConfiguration.clientIdentifier)
            guard !clients.contains(where: { $0.processIdentifier != getpid() && !$0.isTerminated }) else {
                throw HelperClientError.busy
            }
            let status = HelperRegistrationStatus.read()
            guard status == .enabled else { throw RegistrationFailure(status: status) }
        }, authenticate: {
            _ = try PolicyAdminRight.acquire()
        }, unregister: {
            let daemon = SMAppService.daemon(plistName: HelperTrustConfiguration.helperIdentifier + ".plist")
            try await daemon.unregister()
            let status = HelperRegistrationStatus.read()
            guard initialStatus(status) else { throw RegistrationFailure(status: status) }
        })
    }

    static func registerInitialPackage(source: Data) throws -> String {
        let read = { try PolicyMigration.source(at: SecurityPolicyEngine.defaultFileURL) }
        let check = { try verifyInstalledPackage() }
        try bootstrap(source: source, reread: read, verify: check, status: HelperRegistrationStatus.read) {
            let right = try PolicyAdminRight.acquire()
            try withExtendedLifetime(right) {
                try check()
                guard try read() == source, initialStatus(HelperRegistrationStatus.read()) else {
                    throw SecurityPolicyError.configurationUnreadable
                }
                try SMAppService.daemon(plistName: HelperTrustConfiguration.helperIdentifier + ".plist").register()
            }
        }
        return HelperRegistrationStatus.read().localizedDescription
    }
    #endif

    public static func register(using policy: SecurityPolicyEngine) async throws -> HelperRegistrationStatus {
        try await perform(using: policy, check: verifyPackage, status: HelperRegistrationStatus.read) {
            try SMAppService.daemon(plistName: HelperTrustConfiguration.helperIdentifier + ".plist").register()
        }
    }

    static func perform(using policy: SecurityPolicyEngine,
                        check: @Sendable () throws -> Void,
                        status: @Sendable () -> HelperRegistrationStatus,
                        install: @Sendable () throws -> Void) async throws -> HelperRegistrationStatus {
        try check()
        let before = status()
        guard before == .notRegistered else { return before }
        try Task.checkCancellation()
        try await policy.require(.installPrivilegedHelper, scope: scope)
        try Task.checkCancellation()
        try check()
        let current = status()
        guard current == .notRegistered else { return current }
        try install()
        return status()
    }
}

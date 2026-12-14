import Foundation
import ServiceManagement

public enum HelperRegistration {
    public static let scope = "NetworkISPR helper registration"

    public static func verifyPackage() throws {
        let trust = try HelperTrustConfiguration.currentApp()
        let bundle = Bundle.main.bundleURL
        try trust.verifyClient(at: bundle)
        try trust.verifyHelper(at: bundle.appendingPathComponent("Contents/Library/LaunchServices/NetworkISPRHelper"))
    }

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

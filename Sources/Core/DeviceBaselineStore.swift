import Foundation

/// Persists learned device baselines only after the shared traffic-analysis policy allows the update.
public actor DeviceBaselineStore {
    private static let configurationScope = "device baseline profile configuration"

    private let fileURL: URL
    private let securityPolicy: SecurityPolicyEngine

    public init(fileURL: URL, securityPolicy: SecurityPolicyEngine) {
        self.fileURL = fileURL
        self.securityPolicy = securityPolicy
    }

    public func save(_ profiles: [DeviceBaselineProfile]) async throws {
        try await securityPolicy.require(.trafficAnalysis, scope: Self.configurationScope)
        _ = try SecureJSONFileWriter.decodeExisting([DeviceBaselineProfile].self, from: fileURL)
        try DeviceBaselineEngine.saveProfiles(profiles, to: fileURL)
    }
}

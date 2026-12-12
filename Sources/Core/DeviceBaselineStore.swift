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

    public func learnAndSave(
        database: FlowDatabase, deviceIdentifier: String, targetLearningSeconds: Double, conditionsNote: String
    ) async throws -> [DeviceBaselineProfile] {
        try await securityPolicy.require(.trafficAnalysis, scope: Self.configurationScope)
        let profile = try await DeviceBaselineEngine.learnStoredFlows(
            database: database, deviceIdentifier: deviceIdentifier,
            targetLearningSeconds: targetLearningSeconds, conditionsNote: conditionsNote
        )
        let previous = try SecureJSONFileWriter.decodeExisting([DeviceBaselineProfile].self, from: fileURL) ?? []
        // Each explicit learning run creates a separate version; older comparisons remain reproducible.
        let profiles = [profile] + previous
        try DeviceBaselineEngine.saveProfiles(profiles, to: fileURL)
        return profiles
    }
}

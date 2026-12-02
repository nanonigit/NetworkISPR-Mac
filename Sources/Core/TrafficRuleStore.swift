import Foundation

/// Persists traffic-rule changes only after the shared security policy allows analysis configuration.
public actor TrafficRuleStore {
    private static let configurationScope = "traffic rule configuration"
    private static let emergencyDisableScope = "disable traffic fault simulation"

    private let fileURL: URL
    private let securityPolicy: SecurityPolicyEngine

    public init(fileURL: URL, securityPolicy: SecurityPolicyEngine) {
        self.fileURL = fileURL
        self.securityPolicy = securityPolicy
    }

    public func load() -> TrafficRuleSet {
        TrafficRuleSet.load(from: fileURL)
    }

    public func save(_ rules: TrafficRuleSet) async throws {
        try await securityPolicy.require(.trafficAnalysis, scope: Self.configurationScope)
        _ = try SecureJSONFileWriter.decodeExisting(TrafficRuleSet.self, from: fileURL)
        try rules.save(to: fileURL)
    }

    /// Emergency disable remains available even when normal analysis configuration is denied.
    @discardableResult
    public func disableAllFaults() async throws -> TrafficRuleSet {
        try await securityPolicy.require(.automaticStopAndRecovery, scope: Self.emergencyDisableScope)
        var rules = try SecureJSONFileWriter.decodeExisting(TrafficRuleSet.self, from: fileURL) ?? TrafficRuleSet()
        rules.disableAllFaults()
        try rules.save(to: fileURL)
        return rules
    }
}

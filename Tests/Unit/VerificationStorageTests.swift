import XCTest
import Security
@testable import NetworkISPRCore

final class VerificationStorageTests: XCTestCase {
    func testDefaultServicesCannotSelectNormalStorage() async throws {
        let root = RuntimeStorage.root
        guard RuntimeStorage.isTestRunner, root != RuntimeStorage.normalRoot else {
            return XCTFail("Refusing to test with the normal app root")
        }
        defer { try? FileManager.default.removeItem(at: root.appendingPathComponent("Security/policy.json")) }
        let config = try FlowStorageConfiguration(environment: [:])
        XCTAssertEqual(config.databaseURL, root.appendingPathComponent("flows.sqlite"))
        XCTAssertEqual(ProxyCAManager.defaultConfigDirectory(), root.appendingPathComponent("mitmproxy", isDirectory: true))
        XCTAssertEqual(SecurityPolicyEngine.defaultFileURL, root.appendingPathComponent("Security/policy.json"))
        XCTAssertNotEqual(KeychainSecretStore().service, "com.nanonigit.NetworkISPRMac.ai")
        let query = KeychainFlowPayloadKeyStore.personal.query(id: UUID())
        XCTAssertNotEqual(query[kSecAttrService as String] as? String, "com.nanonigit.NetworkISPRMac.personal.flow-payload")
        let normal = RuntimeStorage.normalRoot.appendingPathComponent("Security/policy.json")
        let before = try? Data(contentsOf: normal)
        let engine = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)
        try await engine.require(.trafficAnalysis, scope: "verification storage check")
        XCTAssertTrue(FileManager.default.fileExists(atPath: SecurityPolicyEngine.defaultFileURL.path))
        XCTAssertTrue((try? Data(contentsOf: normal)) == before)
    }

    func testVerificationPreflightRejectsOverridesAndLinkedFiles() throws {
        let base = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: base) }
        let normal = base.appendingPathComponent("ordinary")
        let root = base.appendingPathComponent("verification")
        try FileManager.default.createDirectory(at: normal, withIntermediateDirectories: true)
        let target = normal.appendingPathComponent("flows.sqlite")
        try Data("unchanged".utf8).write(to: target)
        func validate(_ environment: [String: String] = [:]) throws {
            try RuntimeStorage.validate(root: root, normal: normal, environment: environment)
        }
        try validate()
        for key in ["NETWORKISPR_FLOW_DB", "NETWORKISPR_FLOW_KEYCHAIN_GROUP", "NETWORKISPR_MCP_AUDIT_LOG"] {
            XCTAssertThrowsError(try validate([key: target.path]))
        }
        XCTAssertThrowsError(try RuntimeStorage.validate(root: normal, normal: normal, environment: [:]))
        let link = root.appendingPathComponent("flows.sqlite")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
        XCTAssertThrowsError(try validate())
        try FileManager.default.removeItem(at: link)
        try FileManager.default.linkItem(at: target, to: link)
        XCTAssertThrowsError(try validate())
        XCTAssertEqual(try Data(contentsOf: target), Data("unchanged".utf8))
    }
}

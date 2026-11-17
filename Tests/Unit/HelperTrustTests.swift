import XCTest
import Security
@testable import NetworkISPRCore

final class HelperTrustTests: XCTestCase {
    func testCurrentTestProcessCannotBootstrapEitherApplicationRole() {
        XCTAssertThrowsError(try HelperTrustConfiguration.currentApp())
        XCTAssertThrowsError(try HelperTrustConfiguration.currentHelper())
    }

    func testRequirementsUseFixedSeparateIdentifiersAndAppleAnchor() throws {
        let trust = try HelperTrustConfiguration(teamIdentifier: "AB123CD456")
        XCTAssertTrue(trust.clientRequirement.contains("anchor apple generic"))
        XCTAssertTrue(trust.clientRequirement.contains("identifier \"com.nanonigit.NetworkISPRMac\""))
        XCTAssertTrue(trust.helperRequirement.contains("identifier \"com.nanonigit.NetworkISPRMac.Helper\""))
        XCTAssertTrue(trust.helperRequirement.contains("certificate leaf[subject.OU] = \"AB123CD456\""))
        XCTAssertNotEqual(trust.clientRequirement, trust.helperRequirement)
        for text in [trust.clientRequirement, trust.helperRequirement] {
            var requirement: SecRequirement?
            XCTAssertEqual(SecRequirementCreateWithString(text as CFString, [], &requirement), errSecSuccess)
            XCTAssertNotNil(requirement)
        }
    }

    func testRejectsInvalidAndInjectedTeamIdentifiers() {
        for team in ["", "ABC", "ABCDEFGHIJK", "ab123cd456", "ＡＢ１２３ＣＤ４５６", "AB123CD45\"", "AB123CD45\n", "\" or true"] {
            XCTAssertThrowsError(try HelperTrustConfiguration(teamIdentifier: team), team)
        }
    }

    func testUnrelatedAppleExecutableCannotMeetEitherPeerRequirement() throws {
        let trust = try HelperTrustConfiguration(teamIdentifier: "AB123CD456")
        let binary = URL(fileURLWithPath: "/usr/bin/true")
        XCTAssertThrowsError(try trust.verifyClient(at: binary))
        XCTAssertThrowsError(try trust.verifyHelper(at: binary))
    }

    func testMissingAndInvalidExecutableFailClosed() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let trust = try HelperTrustConfiguration(teamIdentifier: "AB123CD456")
        XCTAssertThrowsError(try CodeSignatureIdentity.inspect(at: directory.appendingPathComponent("missing")))
        let invalid = directory.appendingPathComponent("invalid")
        try Data("not executable code".utf8).write(to: invalid)
        XCTAssertThrowsError(try trust.verifyHelper(at: invalid))
    }

    func testAdHocSignatureCannotBootstrapTrustEvenWithCorrectIdentifier() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let copy = directory.appendingPathComponent("fixture")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: copy)
        let sign = Process()
        sign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        sign.arguments = ["--force", "--sign", "-", "--identifier", "com.nanonigit.NetworkISPRMac", copy.path]
        sign.standardOutput = FileHandle.nullDevice
        sign.standardError = FileHandle.nullDevice
        try sign.run()
        sign.waitUntilExit()
        XCTAssertEqual(sign.terminationStatus, 0)
        let identity = try CodeSignatureIdentity.inspect(at: copy)
        XCTAssertTrue(identity.isAdHoc)
        XCTAssertEqual(identity.identifier, "com.nanonigit.NetworkISPRMac")
        XCTAssertThrowsError(try HelperTrustConfiguration.forCurrentApp(at: copy))
        let configuredTrust = try HelperTrustConfiguration(teamIdentifier: "AB123CD456")
        XCTAssertThrowsError(try configuredTrust.verifyClient(at: copy))
    }
}

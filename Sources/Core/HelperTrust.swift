import Foundation
import Security

public enum HelperTrustError: LocalizedError {
    case invalidTeamIdentifier, untrustedSignature, securityFailure(OSStatus)

    public var errorDescription: String? {
        let l = Localization.current
        switch self {
        case .invalidTeamIdentifier: return l.text("署名のTeam IDが不正です。")
        case .untrustedSignature:
            #if NETWORKISPR_PERSONAL_PINNED
            return l.text("Personal protection requires administrator-installed signature hashes matching this build.")
            #else
            return l.text("特権ヘルパーにはAppleの証明書による署名が必要です。ad hoc署名では接続できません。")
            #endif
        case .securityFailure(let code): return l.format("コード署名の検証に失敗しました（%@）。", String(code))
        }
    }
}

/// Inspection of a file's validated on-disk signature. Never use this alone to authenticate a running peer.
struct CodeSignatureIdentity {
    let identifier: String
    let teamIdentifier: String?
    let isAdHoc: Bool

    static func inspect(at url: URL) throws -> CodeSignatureIdentity {
        let code = try staticCode(at: url)
        try checkSecurity(SecStaticCodeCheckValidity(code, validationFlags, nil))
        return try read(from: code)
    }

    static func read(from code: SecStaticCode) throws -> CodeSignatureIdentity {
        var information: CFDictionary?
        try checkSecurity(SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &information))
        guard let information else { throw HelperTrustError.untrustedSignature }
        let values = information as NSDictionary
        guard let identifier = values[kSecCodeInfoIdentifier] as? String else {
            throw HelperTrustError.untrustedSignature
        }
        let flags = (values[kSecCodeInfoFlags] as? NSNumber)?.uint32Value ?? 0
        return CodeSignatureIdentity(identifier: identifier, teamIdentifier: values[kSecCodeInfoTeamIdentifier] as? String,
                                     isAdHoc: flags & SecCodeSignatureFlags.adhoc.rawValue != 0)
    }
}

/// Fixed peer identifiers and precompiled requirement syntax. Does not register or start a helper.
public struct HelperTrustConfiguration: Sendable {
    public static let clientIdentifier = "com.nanonigit.NetworkISPRMac"
    public static let helperIdentifier = "com.nanonigit.NetworkISPRMac.Helper"
    static let mcpIdentifier = clientIdentifier + ".MCP"
    let mcpRequirement: String
    public let clientRequirement: String
    public let helperRequirement: String

    // Team selection is internal; production callers bootstrap only from this app's validated signature.
    init(teamIdentifier: String) throws {
        let bytes = Array(teamIdentifier.utf8)
        guard bytes.count == 10, bytes.allSatisfy({ (65...90).contains($0) || (48...57).contains($0) }) else {
            throw HelperTrustError.invalidTeamIdentifier
        }
        func text(for identifier: String) -> String {
            "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(teamIdentifier)\""
        }
        mcpRequirement = text(for: Self.mcpIdentifier)
        clientRequirement = text(for: Self.clientIdentifier)
        helperRequirement = text(for: Self.helperIdentifier)
        _ = try compileRequirement(clientRequirement)
        _ = try compileRequirement("(\(clientRequirement)) or (\(mcpRequirement))")
        _ = try compileRequirement(helperRequirement)
    }

    init(pins: PersonalPolicyPins) throws {
        clientRequirement = try pins.requirement(identifier: Self.clientIdentifier, hash: pins.app)
        mcpRequirement = try pins.requirement(identifier: Self.mcpIdentifier, hash: pins.mcp)
        helperRequirement = try pins.requirement(identifier: Self.helperIdentifier, hash: pins.helper)
        _ = try compileRequirement(clientRequirement)
        _ = try compileRequirement("(\(clientRequirement)) or (\(mcpRequirement))")
        _ = try compileRequirement(helperRequirement)
    }

    func verifyMCP(at url: URL) throws { try verify(at: url, requirement: mcpRequirement) }

    public static func currentApp() throws -> HelperTrustConfiguration {
        try forCurrentProcess(identifier: clientIdentifier)
    }

    static func forCurrentApp(at url: URL) throws -> HelperTrustConfiguration {
        let identity = try CodeSignatureIdentity.inspect(at: url)
        guard !identity.isAdHoc, identity.identifier == clientIdentifier, let team = identity.teamIdentifier else {
            throw HelperTrustError.untrustedSignature
        }
        let trust = try HelperTrustConfiguration(teamIdentifier: team)
        try trust.verifyClient(at: url)
        return trust
    }

    static func currentPolicyClient() throws -> HelperTrustConfiguration {
        try forCurrentProcess(identifier: Bundle.main.bundleIdentifier == mcpIdentifier ? mcpIdentifier : clientIdentifier)
    }

    public func makePolicyListener() -> NSXPCListener {
        let listener = NSXPCListener(machServiceName: PolicyListener.service)
        listener.setConnectionCodeSigningRequirement("(\(clientRequirement)) or (\(mcpRequirement))")
        return listener
    }

    public static func currentHelper() throws -> HelperTrustConfiguration {
        try forCurrentProcess(identifier: helperIdentifier)
    }

    private static func forCurrentProcess(identifier: String) throws -> HelperTrustConfiguration {
        var dynamicCode: SecCode?
        try checkSecurity(SecCodeCopySelf([], &dynamicCode))
        guard let dynamicCode else { throw HelperTrustError.untrustedSignature }
        try checkSecurity(SecCodeCheckValidity(dynamicCode, [], nil))
        var staticCode: SecStaticCode?
        try checkSecurity(SecCodeCopyStaticCode(dynamicCode, [], &staticCode))
        guard let staticCode else { throw HelperTrustError.untrustedSignature }
        let identity = try CodeSignatureIdentity.read(from: staticCode)
        #if NETWORKISPR_PERSONAL_PINNED
        guard identity.isAdHoc, identity.identifier == identifier else { throw HelperTrustError.untrustedSignature }
        let trust = try HelperTrustConfiguration(pins: .installed())
        #else
        guard !identity.isAdHoc, identity.identifier == identifier, let team = identity.teamIdentifier else {
            throw HelperTrustError.untrustedSignature
        }
        let trust = try HelperTrustConfiguration(teamIdentifier: team)
        #endif
        let text = identifier == mcpIdentifier ? trust.mcpRequirement : (identifier == clientIdentifier ? trust.clientRequirement : trust.helperRequirement)
        try checkSecurity(SecCodeCheckValidity(dynamicCode, [], try compileRequirement(text)))
        return trust
    }

    /// Configure the exported interface and error handlers before resuming this connection.
    public func makeHelperConnection() -> NSXPCConnection {
        let connection = NSXPCConnection(machServiceName: Self.helperIdentifier, options: .privileged)
        connection.setCodeSigningRequirement(helperRequirement)
        return connection
    }

    /// The daemon must be registered separately with SMAppService after explicit approval.
    public func makeHelperListener() -> NSXPCListener {
        let listener = NSXPCListener(machServiceName: Self.helperIdentifier)
        listener.setConnectionCodeSigningRequirement(clientRequirement)
        return listener
    }

    func verifyClient(at url: URL) throws { try verify(at: url, requirement: clientRequirement) }
    func verifyHelper(at url: URL) throws { try verify(at: url, requirement: helperRequirement) }

    private func verify(at url: URL, requirement: String) throws {
        let code = try staticCode(at: url)
        try checkSecurity(SecStaticCodeCheckValidity(code, validationFlags, try compileRequirement(requirement)))
    }
}

private let validationFlags = SecCSFlags(rawValue: kSecCSStrictValidate | kSecCSCheckAllArchitectures)

private func staticCode(at url: URL) throws -> SecStaticCode {
    guard url.isFileURL else { throw HelperTrustError.untrustedSignature }
    var code: SecStaticCode?
    try checkSecurity(SecStaticCodeCreateWithPath(url as CFURL, [], &code))
    guard let code else { throw HelperTrustError.untrustedSignature }
    return code
}

private func compileRequirement(_ text: String) throws -> SecRequirement {
    var requirement: SecRequirement?
    try checkSecurity(SecRequirementCreateWithString(text as CFString, [], &requirement))
    guard let requirement else { throw HelperTrustError.untrustedSignature }
    return requirement
}

private func checkSecurity(_ status: OSStatus) throws {
    guard status == errSecSuccess else { throw HelperTrustError.securityFailure(status) }
}

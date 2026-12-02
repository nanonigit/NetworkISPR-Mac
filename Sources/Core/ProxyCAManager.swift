import Foundation
import CryptoKit

public enum ProxyCAState: String, Codable, Sendable, Equatable {
    case notGenerated = "not_generated"
    case generated = "generated"
}

public struct ProxyCAStatus: Codable, Sendable, Equatable {
    public let state: ProxyCAState
    public let configDirectory: URL
    public let certificatePEMPath: URL
    public let sha256Fingerprint: String?

    public init(
        state: ProxyCAState,
        configDirectory: URL,
        certificatePEMPath: URL,
        sha256Fingerprint: String?
    ) {
        self.state = state
        self.configDirectory = configDirectory
        self.certificatePEMPath = certificatePEMPath
        self.sha256Fingerprint = sha256Fingerprint
    }
}

public struct ProxyCAManager: Sendable {
    public let configDirectory: URL

    public init(configDirectory: URL = ProxyCAManager.defaultConfigDirectory()) {
        self.configDirectory = configDirectory
    }

    public static func defaultConfigDirectory() -> URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("NetworkISPR Mac/mitmproxy", isDirectory: true)
    }

    public var certificatePEMURL: URL {
        configDirectory.appendingPathComponent("mitmproxy-ca-cert.pem")
    }

    /// mitmproxy creates its CA key and certificate bundle when this file is absent.
    public var caKeyAndCertificateURL: URL {
        configDirectory.appendingPathComponent("mitmproxy-ca.pem")
    }

    public var requiresGenerationAuthorization: Bool {
        !FileManager.default.fileExists(atPath: caKeyAndCertificateURL.path)
    }

    public func ensureConfigDirectory() throws {
        try FileManager.default.createDirectory(
            at: configDirectory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
    }

    public func inspect() -> ProxyCAStatus {
        guard FileManager.default.fileExists(atPath: certificatePEMURL.path),
              let pemData = try? Data(contentsOf: certificatePEMURL),
              !pemData.isEmpty else {
            return ProxyCAStatus(
                state: .notGenerated,
                configDirectory: configDirectory,
                certificatePEMPath: certificatePEMURL,
                sha256Fingerprint: nil
            )
        }
        let fingerprint = Self.computeSHA256Fingerprint(pemData: pemData)
        return ProxyCAStatus(
            state: .generated,
            configDirectory: configDirectory,
            certificatePEMPath: certificatePEMURL,
            sha256Fingerprint: fingerprint
        )
    }

    public func exportCertificate(
        to destinationURL: URL,
        securityPolicy: SecurityPolicyEngine
    ) async throws {
        try await securityPolicy.require(.manageCertificates, scope: "CA certificate export")
        guard FileManager.default.fileExists(atPath: certificatePEMURL.path) else {
            throw CocoaError(.fileNoSuchFile)
        }
        if FileManager.default.fileExists(atPath: destinationURL.path) {
            try FileManager.default.removeItem(at: destinationURL)
        }
        try FileManager.default.copyItem(at: certificatePEMURL, to: destinationURL)
    }

    public static func computeSHA256Fingerprint(pemData: Data) -> String {
        let derData = extractDER(fromPEM: pemData) ?? pemData
        let digest = SHA256.hash(data: derData)
        return digest.map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    private static func extractDER(fromPEM data: Data) -> Data? {
        guard let text = String(data: data, encoding: .utf8) else { return nil }
        let lines = text.components(separatedBy: .newlines)
        var inside = false
        var base64Lines: [String] = []
        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix("-----BEGIN CERTIFICATE-----") {
                inside = true
                continue
            }
            if trimmed.hasPrefix("-----END CERTIFICATE-----") {
                break
            }
            if inside {
                base64Lines.append(trimmed)
            }
        }
        guard !base64Lines.isEmpty else { return nil }
        return Data(base64Encoded: base64Lines.joined())
    }
}

import Foundation
import CryptoKit
import Darwin
import Security

public enum ProxyCAState: String, Codable, Sendable, Equatable {
    case notGenerated = "not_generated"
    case generated = "generated"
    case invalid = "invalid"
}

private enum ProxyCertificateError: LocalizedError {
    case invalidPublicCertificate
    case destinationInsideConfiguration

    var errorDescription: String? {
        switch self {
        case .invalidPublicCertificate:
            return Localization.current.text("The file must contain exactly one public X.509 certificate.")
        case .destinationInsideConfiguration:
            return Localization.current.text("Choose an export destination outside the proxy configuration directory.")
        }
    }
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
        let state: ProxyCAState
        let fingerprint: String?
        do {
            fingerprint = try readPublicCertificate().map { Self.computeSHA256Fingerprint(pemData: $0) }
            state = fingerprint == nil ? .notGenerated : .generated
        } catch {
            fingerprint = nil
            state = .invalid
        }
        return ProxyCAStatus(
            state: state,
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
        guard let certificate = try readPublicCertificate() else { throw CocoaError(.fileNoSuchFile) }
        let proxyPath = configDirectory.standardizedFileURL.resolvingSymlinksInPath().path
        let destinationPath = destinationURL.standardizedFileURL.resolvingSymlinksInPath().path
        guard destinationURL.isFileURL, destinationPath != proxyPath, !destinationPath.hasPrefix(proxyPath + "/") else {
            throw ProxyCertificateError.destinationInsideConfiguration
        }
        try Task.checkCancellation()
        let pem = "-----BEGIN CERTIFICATE-----\n"
            + certificate.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
            + "\n-----END CERTIFICATE-----\n"
        try Data(pem.utf8).write(to: destinationURL, options: .atomic)
    }

    private func readPublicCertificate() throws -> Data? {
        let maxBytes = 64 * 1024
        let descriptor = open(certificatePEMURL.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else {
            if errno == ENOENT { return nil }
            throw ProxyCertificateError.invalidPublicCertificate
        }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var attributes = stat()
        guard fstat(descriptor, &attributes) == 0, attributes.st_mode & S_IFMT == S_IFREG,
              attributes.st_nlink == 1, attributes.st_size <= maxBytes,
              let data = try file.read(upToCount: maxBytes + 1), data.count <= maxBytes,
              let text = String(data: data, encoding: .utf8) else {
            throw ProxyCertificateError.invalidPublicCertificate
        }
        let lines = text.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        guard lines.count >= 3, lines.first == "-----BEGIN CERTIFICATE-----",
              lines.last == "-----END CERTIFICATE-----",
              let der = Data(base64Encoded: lines.dropFirst().dropLast().joined()),
              let certificate = SecCertificateCreateWithData(nil, der as CFData),
              SecCertificateCopyData(certificate) as Data == der else {
            throw ProxyCertificateError.invalidPublicCertificate
        }
        return der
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

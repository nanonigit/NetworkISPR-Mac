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
    case unsafeStorage
    case storageChanged
    case noCAFiles
    case incompleteArchive(String)
    case archiveRecoveryRequired
    case invalidArchive
    case currentCAExists

    var errorDescription: String? {
        switch self {
        case .invalidPublicCertificate:
            return Localization.current.text("The file must contain exactly one public X.509 certificate.")
        case .destinationInsideConfiguration:
            return Localization.current.text("Choose an export destination outside the proxy configuration directory.")
        case .unsafeStorage:
            return Localization.current.text("The proxy CA storage is unsafe or inaccessible. Check the file ownership, links, and permissions.")
        case .storageChanged:
            return Localization.current.text("The proxy CA storage changed during approval. Start the proxy again to reevaluate the policy.")
        case .noCAFiles:
            return Localization.current.text("There are no proxy CA files to archive.")
        case .incompleteArchive(let path):
            return Localization.current.format("The CA archive could not be rolled back completely. Review %@ before starting the proxy.", path)
        case .archiveRecoveryRequired:
            return Localization.current.text("A CA archive was interrupted. Review the archive in the proxy configuration folder before restarting.")
        case .invalidArchive:
            return Localization.current.text("Choose a NetworkISPR CA archive containing the public certificate and its key bundle.")
        case .currentCAExists:
            return Localization.current.text("Archive the current proxy CA before restoring another CA.")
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

    private var privateFileNames: [String] { [caKeyAndCertificateURL.lastPathComponent, "mitmproxy-ca.p12"] }
    private var publicFileNames: [String] {
        [certificatePEMURL.lastPathComponent, "mitmproxy-ca-cert.p12", "mitmproxy-ca-cert.cer"]
    }
    private static let archiveMarkerName = ".ca-archive-in-progress"
    private static let archivePrefix = "ca-archive-"

    public var requiresGenerationAuthorization: Bool {
        (try? needsGeneration()) ?? true
    }

    func needsGeneration() throws -> Bool {
        try validateStorage(protectPermissions: false)
    }

    public func ensureConfigDirectory() throws {
        _ = try prepareStorage()
    }

    private func prepareStorage() throws -> Bool {
        try FileManager.default.createDirectory(
            at: configDirectory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return try validateStorage(protectPermissions: true)
    }

    func prepareForStartup(authorizedGeneration: Bool) throws {
        guard try prepareStorage() == authorizedGeneration else { throw ProxyCertificateError.storageChanged }
    }

    /// Inspect only the files that mitmproxy owns for its CA and key material.
    private func validateStorage(protectPermissions: Bool) throws -> Bool {
        let directory = open(configDirectory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else {
            if errno == ENOENT && !protectPermissions { return true }
            throw ProxyCertificateError.unsafeStorage
        }
        defer { _ = close(directory) }
        var folder = stat()
        guard fstat(directory, &folder) == 0, folder.st_uid == geteuid() else {
            throw ProxyCertificateError.unsafeStorage
        }
        var marker = stat()
        if fstatat(directory, Self.archiveMarkerName, &marker, AT_SYMLINK_NOFOLLOW) == 0 {
            throw ProxyCertificateError.archiveRecoveryRequired
        }
        guard errno == ENOENT else { throw ProxyCertificateError.unsafeStorage }
        if protectPermissions, fchmod(directory, 0o700) != 0 { throw ProxyCertificateError.unsafeStorage }

        let bundleName = caKeyAndCertificateURL.lastPathComponent
        var needsGeneration = true
        for name in privateFileNames + publicFileNames + ["mitmproxy-dhparam.pem"] {
            let descriptor = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
            guard descriptor >= 0 else {
                if errno == ENOENT { continue }
                throw ProxyCertificateError.unsafeStorage
            }
            defer { _ = close(descriptor) }
            var item = stat()
            guard fstat(descriptor, &item) == 0, item.st_mode & S_IFMT == S_IFREG,
                  item.st_uid == geteuid(), item.st_nlink == 1 else {
                throw ProxyCertificateError.unsafeStorage
            }
            if name == bundleName { needsGeneration = false }
            if protectPermissions, privateFileNames.contains(name), fchmod(descriptor, 0o600) != 0 {
                throw ProxyCertificateError.unsafeStorage
            }
        }
        return needsGeneration
    }

    /// Retire the CA used by this app. Preserve the files so the administrator can recover them.
    func archiveLocalCA() throws -> URL {
        _ = try validateStorage(protectPermissions: false)
        let manager = FileManager.default
        // Move the primary key last. Until then, mitmproxy still has its existing key.
        let names = publicFileNames + Array(privateFileNames.reversed())
        let existing = names.filter { manager.fileExists(atPath: configDirectory.appendingPathComponent($0).path) }
        guard !existing.isEmpty else { throw ProxyCertificateError.noCAFiles }
        _ = try validateStorage(protectPermissions: true)
        let archive = configDirectory.appendingPathComponent(Self.archivePrefix + UUID().uuidString, isDirectory: true)
        try manager.createDirectory(at: archive, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        do {
            try transferCAFiles(existing, from: configDirectory, to: archive, recoveryArchive: archive)
        } catch {
            _ = rmdir(archive.path)
            throw error
        }
        return archive
    }

    func restoreLocalCA(from archive: URL) throws {
        let archiveName = archive.lastPathComponent
        guard archive.isFileURL, archiveName.hasPrefix(Self.archivePrefix),
              UUID(uuidString: String(archiveName.dropFirst(Self.archivePrefix.count))) != nil,
              archive.deletingLastPathComponent().standardizedFileURL.resolvingSymlinksInPath().path
                == configDirectory.standardizedFileURL.resolvingSymlinksInPath().path else {
            throw ProxyCertificateError.invalidArchive
        }
        _ = try validateStorage(protectPermissions: false)
        let names = publicFileNames + Array(privateFileNames.reversed())
        let manager = FileManager.default
        guard names.allSatisfy({ !manager.fileExists(atPath: configDirectory.appendingPathComponent($0).path) }) else {
            throw ProxyCertificateError.currentCAExists
        }
        let archivedCA = ProxyCAManager(configDirectory: archive)
        guard try !archivedCA.needsGeneration(), try archivedCA.readPublicCertificate() != nil else {
            throw ProxyCertificateError.invalidArchive
        }
        _ = try archivedCA.validateStorage(protectPermissions: true)
        _ = try validateStorage(protectPermissions: true)
        let existing = names.filter { manager.fileExists(atPath: archive.appendingPathComponent($0).path) }
        try transferCAFiles(existing, from: archive, to: configDirectory, recoveryArchive: archive)
        _ = rmdir(archive.path)
    }

    private func transferCAFiles(_ names: [String], from source: URL, to destination: URL, recoveryArchive: URL) throws {
        let manager = FileManager.default
        let marker = configDirectory.appendingPathComponent(Self.archiveMarkerName)
        try Data(recoveryArchive.lastPathComponent.utf8).write(to: marker, options: .withoutOverwriting)
        var moved: [String] = []
        do {
            for name in names {
                try manager.moveItem(at: source.appendingPathComponent(name), to: destination.appendingPathComponent(name))
                moved.append(name)
            }
            try manager.removeItem(at: marker)
        } catch {
            var allRestored = true
            for name in moved.reversed() {
                do {
                    try manager.moveItem(at: destination.appendingPathComponent(name), to: source.appendingPathComponent(name))
                } catch {
                    allRestored = false
                }
            }
            guard allRestored else { throw ProxyCertificateError.incompleteArchive(recoveryArchive.path) }
            try manager.removeItem(at: marker)
            throw error
        }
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

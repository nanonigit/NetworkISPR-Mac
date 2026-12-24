import Foundation
import Darwin

/// The verification build and XCTest must never inherit the personal app's writable defaults.
public enum RuntimeStorage {
    private static let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    static let normalRoot = support.appendingPathComponent("NetworkISPR Mac", isDirectory: true)
    static let isTestRunner = Bundle.allBundles.contains { $0.bundleURL.pathExtension == "xctest" }
        || ProcessInfo.processInfo.processName == "xctest"

    public static let root: URL = {
        if isTestRunner {
            return FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
                .appendingPathComponent("NetworkISPR Mac", isDirectory: true)
        }
        #if NETWORKISPR_VERIFICATION
        return support.appendingPathComponent("NetworkISPR Verification", isDirectory: true)
        #else
        return normalRoot
        #endif
    }()

    static func keychainService(_ service: String) -> String {
        if isTestRunner { return "com.nanonigit.NetworkISPRMac.Tests." + service }
        #if NETWORKISPR_VERIFICATION
        return "com.nanonigit.NetworkISPRMac.Verification." + service
        #else
        return service
        #endif
    }

    static func validate(root: URL, normal: URL, environment: [String: String]) throws {
        let overrides = ["NETWORKISPR_FLOW_DB", "NETWORKISPR_FLOW_KEYCHAIN_GROUP", "NETWORKISPR_MCP_AUDIT_LOG"]
        let canonical = root.standardizedFileURL.resolvingSymlinksInPath().path
        let production = normal.standardizedFileURL.resolvingSymlinksInPath().path
        guard !overrides.contains(where: { environment[$0] != nil }),
              canonical != production, !canonical.hasPrefix(production + "/") else {
            throw CocoaError(.fileWriteNoPermission)
        }
        let fm = FileManager.default
        try fm.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        func check(_ url: URL) throws {
            var info = stat()
            guard lstat(url.path, &info) == 0, info.st_uid == geteuid(),
                  (info.st_mode & S_IFMT == S_IFDIR || (info.st_mode & S_IFMT == S_IFREG && info.st_nlink == 1))
            else { throw CocoaError(.fileWriteNoPermission) }
        }
        try check(root)
        var failed = false
        guard let files = fm.enumerator(at: root, includingPropertiesForKeys: nil,
                                        errorHandler: { _, _ in failed = true; return false }) else {
            throw CocoaError(.fileReadNoPermission)
        }
        for case let url as URL in files { try check(url) }
        if failed { throw CocoaError(.fileReadNoPermission) }
    }

    public static func preflight() {
        #if !NETWORKISPR_VERIFICATION
        // A misplaced normal executable must never open personal storage during preflight.
        if CommandLine.arguments.contains("--verify-storage") ||
            Bundle.main.bundleIdentifier?.hasPrefix("com.nanonigit.NetworkISPRMac.Verification") == true {
            FileHandle.standardError.write(Data("Verification build required.\n".utf8))
            exit(78)
        }
        #else
        do {
            let ids = ["com.nanonigit.NetworkISPRMac.Verification", "com.nanonigit.NetworkISPRMac.Verification.MCP"]
            guard let id = Bundle.main.bundleIdentifier, ids.contains(id) else {
                throw CocoaError(.fileWriteNoPermission)
            }
            try validate(root: root, normal: normalRoot, environment: ProcessInfo.processInfo.environment)
            if CommandLine.arguments.dropFirst().elementsEqual(["--verify-storage"]) {
                print(id, root.path, keychainService("com.nanonigit.NetworkISPRMac.ai"))
                exit(0)
            }
        } catch {
            FileHandle.standardError.write(Data("Verification storage check failed. Check bundle ID, overrides and links.\n".utf8))
            exit(78)
        }
        #endif
    }
}

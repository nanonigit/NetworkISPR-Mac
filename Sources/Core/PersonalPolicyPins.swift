import Foundation
import Darwin

/// Only the administrator-installed file can establish trust for a running peer.
struct PersonalPolicyPins: Codable, Sendable {
    let app: String
    let mcp: String
    let helper: String

    static func installed() throws -> Self {
        try read(at: URL(fileURLWithPath: "/private/var/db/com.nanonigit.NetworkISPRMac.pins.json"), owner: 0)
    }

    static func read(at url: URL, owner: uid_t) throws -> Self {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw HelperTrustError.untrustedSignature }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == owner, info.st_nlink == 1,
              info.st_mode & S_IFMT == S_IFREG, info.st_mode & 0o777 == 0o644,
              (1...1024).contains(info.st_size),
              let data = try file.read(upToCount: Int(info.st_size)), data.count == info.st_size else {
            throw HelperTrustError.untrustedSignature
        }
        return try JSONDecoder().decode(Self.self, from: data)
    }

    func requirement(identifier: String, hash: String) throws -> String {
        guard Set([app, mcp, helper]).count == 3,
              hash.utf8.count == 40, hash.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            throw HelperTrustError.untrustedSignature
        }
        return "identifier \"\(identifier)\" and cdhash H\"\(hash)\""
    }
}

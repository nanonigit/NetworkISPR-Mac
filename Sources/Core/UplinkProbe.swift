import Foundation
import Darwin

public enum UplinkProbeError: LocalizedError {
    case invalidInterface, interfaceChanged, transferFailed(Int32), unexpectedResponse, sourceMismatch

    public var errorDescription: String? {
        let l = Localization.current
        switch self {
        case .invalidInterface: return l.text("稼働中のIPv4を持つiPhone USB候補を選択してください。")
        case .interfaceChanged: return l.text("試験中にUSB回線の状態が変わりました。再検出して試してください。")
        case .transferFailed(let code): return l.format("USBのHTTPS試験に失敗しました（終了コード %@）。接続とテザリングを確認してください。", String(code))
        case .unexpectedResponse: return l.text("HTTPS応答またはTLS検証を確認できませんでした。")
        case .sourceMismatch: return l.text("送信元が選択したUSB回線のIPv4と一致しませんでした。")
        }
    }
}

/// Point-in-time evidence for the Mac's IPv4 HTTPS uplink, never for Internet Sharing as a whole.
public struct UplinkProbeEvidence: Sendable {
    public let interface: InterfaceObservation
    public let checkedAt: Date

    public func isCurrent(for selectedInterface: String, in snapshot: NetworkSnapshot, at date: Date = Date()) -> Bool {
        let age = date.timeIntervalSince(checkedAt)
        return interface.name == selectedInterface && age >= 0 && age < 60
            && snapshot.iPhoneCandidates.contains(interface)
    }
}

struct UplinkProbeRequest: Sendable {
    let interface: InterfaceObservation
    let ipv4Addresses: [String]

    static func isValidInterfaceName(_ name: String) -> Bool {
        let bytes = name.utf8
        guard let first = bytes.first, bytes.count < Int(IFNAMSIZ),
              (65...90).contains(first) || (97...122).contains(first) else { return false }
        return bytes.allSatisfy { (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) }
    }

    init(interface: InterfaceObservation) throws {
        let ipv4 = interface.addresses.filter { address in
            var value = in_addr()
            guard inet_pton(AF_INET, address, &value) == 1 else { return false }
            let host = UInt32(bigEndian: value.s_addr)
            return host >> 24 != 0 && host >> 24 != 127 && host >> 24 < 224 && host >> 16 != 0xa9fe
        }
        guard Self.isValidInterfaceName(interface.name), interface.isUp, !ipv4.isEmpty,
              NetworkSnapshot(interfaces: [interface]).iPhoneCandidates.count == 1 else {
            throw UplinkProbeError.invalidInterface
        }
        self.interface = interface
        ipv4Addresses = ipv4
    }

    var arguments: [String] {
        ["--disable", "--ipv4", "--interface", "if!" + interface.name, "--noproxy", "*",
         "--proto", "=https", "--connect-timeout", "8", "--max-time", "15", "--max-filesize", "65536",
         "--silent", "--output", "/dev/null", "--write-out", "%{http_code}\n%{local_ip}\n%{ssl_verify_result}\n",
         "https://www.apple.com/library/test/success.html"]
    }

    func evaluate(exitStatus: Int32, output: String, after: InterfaceObservation?, at date: Date = Date()) throws -> UplinkProbeEvidence {
        guard exitStatus == 0 else { throw UplinkProbeError.transferFailed(exitStatus) }
        guard after == interface else { throw UplinkProbeError.interfaceChanged }
        let fields = output.split(separator: "\n", omittingEmptySubsequences: false)
        guard fields.count == 4, fields[3].isEmpty, fields[0] == "200", fields[2] == "0" else {
            throw UplinkProbeError.unexpectedResponse
        }
        guard ipv4Addresses.contains(String(fields[1])) else { throw UplinkProbeError.sourceMismatch }
        return UplinkProbeEvidence(interface: interface, checkedAt: date)
    }
}

public enum UplinkProbe {
    /// Explicit user action only. Does not modify any network setting or persist addresses or response data.
    public static func verify(
        interfaceName: String,
        securityPolicy: SecurityPolicyEngine = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)
    ) async throws -> UplinkProbeEvidence {
        try Task.checkCancellation()
        guard UplinkProbeRequest.isValidInterfaceName(interfaceName) else { throw UplinkProbeError.invalidInterface }
        let scope = "USB uplink HTTPS verification"
        let requirements = [
            SecurityPolicyRequirement(.generateTestEvidence, scope: scope),
            SecurityPolicyRequirement(.selectNetworkInterface, scope: interfaceName),
            SecurityPolicyRequirement(.networkIsolation, scope: scope)
        ]
        try await securityPolicy.preflightAll(requirements)
        let snapshot = try await Task.detached(priority: .utility) { try NetworkDiscovery.snapshot() }.value
        guard let interface = snapshot.iPhoneCandidates.first(where: { $0.name == interfaceName }) else {
            throw UplinkProbeError.invalidInterface
        }
        let request = try UplinkProbeRequest(interface: interface)
        try Task.checkCancellation()
        try await securityPolicy.requireAll(requirements)
        let worker = UplinkProbeProcess()
        let result = try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await Task.detached(priority: .utility) { try worker.run(arguments: request.arguments) }.value
        } onCancel: { worker.cancel() }
        try Task.checkCancellation()
        let after = try await Task.detached(priority: .utility) { try NetworkDiscovery.snapshot() }.value
        return try request.evaluate(exitStatus: result.status, output: result.output,
                                    after: after.interfaces.first { $0.name == interfaceName })
    }
}

/// All access to launch/cancel state is locked; the worker exclusively drains the fixed, small write-out.
final class UplinkProbeProcess: @unchecked Sendable {
    private let lock = NSLock()
    private let process = Process()
    private var cancelled = false

    func cancel() {
        lock.lock()
        defer { lock.unlock() }
        cancelled = true
        if process.isRunning { process.terminate() }
    }

    func run(arguments: [String]) throws -> (status: Int32, output: String) {
        let output = Pipe()
        lock.lock()
        if cancelled { lock.unlock(); throw CancellationError() }
        process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        process.arguments = arguments
        // Do not inherit proxies, custom CA bundles, SSL key logging, or user curl configuration.
        process.environment = ["PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { lock.unlock(); throw error }
        lock.unlock()
        process.waitUntilExit()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        lock.lock()
        let wasCancelled = cancelled
        lock.unlock()
        if wasCancelled { throw CancellationError() }
        return (process.terminationStatus, String(decoding: data, as: UTF8.self))
    }
}

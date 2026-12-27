import Foundation
import NetworkISPRCore

/// Passive observation only. Never connect to a socket or launch the registered service.
struct DashboardRuntime: Sendable, Equatable {
    enum Job: Sendable { case running, idle, failed, unknown }
    var helper: Job = .unknown
    var connections: Int?
    var listener: Bool?
    var proxyPID: Int32?
    var xpc: Date?

    static func read(pid: Int32?, port: Int?, lastReply: Date?) -> Self {
        var result = Self(proxyPID: pid, xpc: lastReply)
        if let job = output("/bin/launchctl", ["print", "system/" + HelperTrustConfiguration.helperIdentifier]) {
            let fields = job.split(separator:"\n").map { $0.trimmingCharacters(in:.whitespaces) }
            if fields.contains("state = running") { result.helper = .running }
            else if fields.contains("state = not running") {
                if fields.contains("last exit code = (never exited)") || fields.contains("last exit code = 0") {
                    result.helper = .idle
                } else if fields.contains(where: { $0.hasPrefix("last exit code = ") || $0.hasPrefix("last terminating signal = ") }) {
                    result.helper = .failed
                }
            }
        }
        if let pid, pid > 0, let port,
           let sockets = output("/usr/sbin/lsof", ["-nP","-a","-p",String(pid),"-iTCP","-FfnT"]) {
            var localPortMatches = false
            var established = 0
            result.listener = false
            for field in sockets.split(separator: "\n") {
                if field.first == "f" { localPortMatches = false }
                if field.first == "n" {
                    localPortMatches = field.components(separatedBy: "->").first?.hasSuffix(":\(port)") == true
                }
                guard localPortMatches else { continue }
                if field == "TST=LISTEN" { result.listener = true }
                if field == "TST=ESTABLISHED" { established += 1 }
            }
            result.connections = established
        }
        return result
    }

    private static func output(_ path: String,_ arguments: [String]) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath:path)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { return nil }
        let bytes = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return process.terminationStatus == 0 ? String(decoding:bytes,as:UTF8.self) : nil
    }
}

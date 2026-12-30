import CryptoKit
import Foundation
import Security
import CoreWLAN
import SystemConfiguration

/// The wizard can open macOS settings. macOS manages downstream AP, DHCP and NAT changes.
public enum SharingSetup {
    @MainActor
    public static func openUSBSettings(uplink: String, policy: SecurityPolicyEngine,
                                       currentSelection: () -> String, open: (URL) -> Bool) async throws {
        try await perform(uplink: uplink, policy: policy, discover: NetworkDiscovery.snapshot,
                          currentSelection: currentSelection, usbSettings: true) {
            if let pane = URL(string: "x-apple.systempreferences:com.apple.Network-Settings.extension"),
               open(pane) { return }
            guard open(URL(fileURLWithPath: "/System/Applications/System Settings.app")) else {
                throw CocoaError(.fileReadUnknown)
            }
        }
    }

    @MainActor
    public static func openSharingPane(uplink: String, policy: SecurityPolicyEngine,
                                       currentSelection: () -> String, open: (URL) -> Bool) async throws {
        try await openSettings(uplink: uplink, policy: policy, currentSelection: currentSelection) {
            try routeToSharing(using: open)
        }
    }

    @MainActor
    static func routeToSharing(using open: (URL) -> Bool) throws {
        if let pane = URL(string: "x-apple.systempreferences:com.apple.Sharing-Settings.extension"),
           open(pane) { return }
        guard open(URL(fileURLWithPath: "/System/Applications/System Settings.app")) else {
            throw CocoaError(.fileReadUnknown)
        }
    }

    @MainActor
    public static func openSettings(
        uplink: String, policy: SecurityPolicyEngine,
        currentSelection: () -> String, open: () throws -> Void
    ) async throws {
        try await perform(uplink: uplink, policy: policy, discover: NetworkDiscovery.snapshot,
                          currentSelection: currentSelection, open: open)
    }

    @MainActor
    static func perform(
        uplink: String, policy: SecurityPolicyEngine, discover: @Sendable () throws -> NetworkSnapshot,
        currentSelection: () -> String, usbSettings: Bool = false, open: () throws -> Void
    ) async throws {
        try Task.checkCancellation()
        var requirements: [SecurityPolicyRequirement] = []
        if usbSettings && uplink.isEmpty { throw UplinkProbeError.invalidInterface }
        let scope = usbSettings ? "USB IPv4 \(uplink)" : uplink.isEmpty ? "Internet Sharing" : "Internet Sharing \(uplink) Wi-Fi"
        if !uplink.isEmpty {
            guard UplinkProbeRequest.isValidInterfaceName(uplink) else { throw UplinkProbeError.invalidInterface }
            requirements.append(.init(.selectNetworkInterface, scope: uplink))
        }
        requirements.append(.init(.networkConfiguration, scope: scope))
        if !usbSettings { requirements.append(.init(.networkSharing, scope: scope)) }
        requirements.append(.init(.networkIsolation, scope: scope))
        try await policy.preflightAll(requirements)
        try Task.checkCancellation()
        guard currentSelection() == uplink else { throw UplinkProbeError.interfaceChanged }
        if !uplink.isEmpty {
            let snapshot = try discover()
            guard snapshot.iPhoneCandidates.contains(where: { $0.name == uplink }) else {
                throw UplinkProbeError.interfaceChanged
            }
        }
        try await policy.requireAll(requirements)
        try Task.checkCancellation()
        guard currentSelection() == uplink else { throw UplinkProbeError.interfaceChanged }
        try open()
    }
}

public struct SharingObservation: Sendable {
    public let hostAccessPoints: [String]
    public let uplinkIPv4Methods: [String]
    public let activeBridges: [String]
    public let observedAt: Date
}

extension SharingSetup {
    public static func inspectAfterHandoff(uplink: String, policy: SecurityPolicyEngine) async throws -> SharingObservation? {
        let checks = try statusRequirements(uplink)
        try Task.checkCancellation()
        guard try await policy.authorizeSharingObservation(checks) else { return nil }
        return try observe(uplink: uplink)
    }

    private static func statusRequirements(_ uplink: String) throws -> [SecurityPolicyRequirement] {
        var checks = [SecurityPolicyRequirement(.networkSharing, scope: "Internet Sharing status")]
        if !uplink.isEmpty {
            guard UplinkProbeRequest.isValidInterfaceName(uplink) else { throw UplinkProbeError.invalidInterface }
            checks.append(.init(.selectNetworkInterface, scope: uplink))
        }
        return checks
    }

    public static func inspect(uplink: String, policy: SecurityPolicyEngine) async throws -> SharingObservation {
        try Task.checkCancellation()
        try await policy.requireAll(statusRequirements(uplink))
        return try observe(uplink: uplink)
    }

    private static func observe(uplink: String) throws -> SharingObservation {
        try Task.checkCancellation()
        let snapshot = try NetworkDiscovery.snapshot()
        guard uplink.isEmpty || snapshot.iPhoneCandidates.contains(where: { $0.name == uplink }) else {
            throw UplinkProbeError.interfaceChanged
        }
        let accessPoints = (CWWiFiClient.shared().interfaces() ?? []).compactMap { interface in
            interface.interfaceMode() == .hostAP ? interface.interfaceName : nil
        }
        var methods = Set<String>()
        if !uplink.isEmpty,
           let preferences = SCPreferencesCreate(nil, "NetworkISPR Sharing" as CFString, nil),
           let current = SCNetworkSetCopyCurrent(preferences),
           let services = SCNetworkSetCopyServices(current) as? [SCNetworkService] {
            for service in services where SCNetworkServiceGetEnabled(service) {
                guard let interface = SCNetworkServiceGetInterface(service),
                      SCNetworkInterfaceGetBSDName(interface) as String? == uplink,
                      let ipv4 = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeIPv4),
                      SCNetworkProtocolGetEnabled(ipv4),
                      let config = SCNetworkProtocolGetConfiguration(ipv4) as? [String: Any],
                      let method = config[kSCPropNetIPv4ConfigMethod as String] as? String else { continue }
                methods.insert(method)
            }
        }
        return SharingObservation(hostAccessPoints: accessPoints.sorted(), uplinkIPv4Methods: methods.sorted(),
                                  activeBridges: snapshot.bridgeCandidates.filter(\.isUp).map(\.name).sorted(),
                                  observedAt: snapshot.observedAt)
    }
}

extension SharingSetup {
    @MainActor
    public static func configureDHCP(on candidate: InterfaceObservation, policy: SecurityPolicyEngine,
                                     currentSelection: () -> String) async throws {
        guard !needsUSBRecoveryReview else { throw DHCPRetryError.restoreFailed }
        try await auditedUSBChange(policy: policy) { report in
            try await retryDHCP(on: candidate, policy: policy, currentSelection: currentSelection,
                                discover: NetworkDiscovery.snapshot, configure: true) { name in
                try requestRefresh(name, configuring: candidate, outcome: report)
            }
        }
    }

    @MainActor
    static func auditedUSBChange(policy: SecurityPolicyEngine,
        perform: @MainActor (_ report: (UUID, USBRecoveryOutcome) -> Void) async throws -> Void) async throws {
        var events: [(UUID, USBRecoveryOutcome)] = []
        let operation: Result<Void, Error>
        do {
            try await perform { events.append(($0, $1)) }
            operation = .success(())
        } catch { operation = .failure(error) }
        for (id, outcome) in events {
            do { try await policy.recordUSBRecovery(id: id, outcome: outcome) }
            catch { throw DHCPRetryError.auditFailed }
        }
        try operation.get()
    }

    /// Requests a retry on the upstream DHCP client. No preferences are written.
    @MainActor
    public static func retryDHCP(on candidate: InterfaceObservation, policy: SecurityPolicyEngine,
                                 currentSelection: () -> String) async throws {
        try await retryDHCP(on: candidate, policy: policy, currentSelection: currentSelection,
                            discover: NetworkDiscovery.snapshot, request: { try requestRefresh($0) })
    }

    @MainActor
    static func retryDHCP(on candidate: InterfaceObservation, policy: SecurityPolicyEngine,
                          currentSelection: () -> String, discover: () throws -> NetworkSnapshot,
                          configure: Bool = false, request: (String) throws -> Void) async throws {
        let name = candidate.name
        guard UplinkProbeRequest.isValidInterfaceName(name),
              NetworkSnapshot(interfaces: [candidate]).iPhoneCandidates.contains(candidate),
              currentSelection() == name else { throw UplinkProbeError.interfaceChanged }
        try Task.checkCancellation()
        let scope = (configure ? "USB IPv4 DHCP " : "USB DHCP ") + name
        let requirements = [
            SecurityPolicyRequirement(.selectNetworkInterface, scope: name),
            .init(.networkConfiguration, scope: scope),
            .init(.networkIsolation, scope: scope)
        ]
        try await policy.preflightAll(requirements)
        try Task.checkCancellation()
        guard currentSelection() == name, try discover().iPhoneCandidates.contains(candidate) else {
            throw UplinkProbeError.interfaceChanged
        }
        try await policy.requireAll(requirements)
        try Task.checkCancellation()
        guard currentSelection() == name else { throw UplinkProbeError.interfaceChanged }
        try request(name)
    }

    static func usesDHCP(_ config: [String: Any]) -> Bool {
        config[kSCPropNetIPv4ConfigMethod as String] as? String == kSCValNetIPv4ConfigMethodDHCP as String
    }

    static func applyDHCP(_ original: [String: Any], commit: ([String: Any]) -> Bool,
                          apply: () -> Bool) throws {
        if usesDHCP(original) { return }
        guard original["ConfigMethod"] as? String == "Manual" else { throw DHCPRetryError.unsupported }
        var next = original
        for key in ["Addresses", "SubnetMasks", "Router", "BroadcastAddresses", "DestAddresses"] {
            next.removeValue(forKey: key)
        }
        next["ConfigMethod"] = "DHCP"
        guard commit(next) else { throw DHCPRetryError.unavailable }
        guard apply() else {
            guard commit(original), apply() else { throw DHCPRetryError.restoreFailed }
            throw DHCPRetryError.unavailable
        }
    }

    private static func requestRefresh(_ name: String, configuring candidate: InterfaceObservation? = nil, outcome: (UUID, USBRecoveryOutcome) -> Void = { _, _ in }) throws {
        var auth: AuthorizationRef?
        guard AuthorizationCreate(nil, nil, [], &auth) == errAuthorizationSuccess, let auth else {
            throw DHCPRetryError.unavailable
        }
        defer { AuthorizationFree(auth, []) }
        guard let prefs = SCPreferencesCreateWithAuthorization(nil, "NetworkISPR USB DHCP" as CFString, nil, auth) else {
            throw DHCPRetryError.unavailable
        }
        if candidate != nil {
            guard SCPreferencesLock(prefs, false) else { throw DHCPRetryError.unavailable }
        }
        defer { if candidate != nil { SCPreferencesUnlock(prefs) } }
        guard let set = SCNetworkSetCopyCurrent(prefs),
              let services = SCNetworkSetCopyServices(set) as? [SCNetworkService] else {
            throw DHCPRetryError.unavailable
        }
        let matches = services.filter { service in
            guard SCNetworkServiceGetEnabled(service), let interface = SCNetworkServiceGetInterface(service) else { return false }
            return SCNetworkInterfaceGetBSDName(interface) as String? == name
        }
        guard matches.count == 1, let service = matches.first,
              let interface = SCNetworkServiceGetInterface(service),
              let ipv4 = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeIPv4),
              SCNetworkProtocolGetEnabled(ipv4),
              let config = SCNetworkProtocolGetConfiguration(ipv4) as? [String: Any]
        else { throw DHCPRetryError.notDHCP }
        if let candidate {
            guard try NetworkDiscovery.snapshot().iPhoneCandidates.contains(candidate) else {
                throw UplinkProbeError.interfaceChanged
            }
            try Task.checkCancellation()
            guard let serviceID = SCNetworkServiceGetServiceID(service) as String? else { throw DHCPRetryError.unavailable }
            try guardedDHCP(config, service: serviceID, journal: USBChangeRecord.location, current: {
                guard let current = SCNetworkProtocolGetConfiguration(ipv4) as? [String: Any] else { return nil }
                guard let identifier = SCNetworkServiceGetServiceID(service) as String? else { return nil }
                return (identifier, current)
            }, commit: {
                SCNetworkProtocolSetConfiguration(ipv4, $0 as CFDictionary) && SCPreferencesCommitChanges(prefs)
            }, apply: { SCPreferencesApplyChanges(prefs) }, outcome: outcome)
            return
        }
        guard usesDHCP(config) else { throw DHCPRetryError.notDHCP }
        guard SCNetworkInterfaceForceConfigurationRefresh(interface) else { throw DHCPRetryError.unavailable }
    }
}

enum USBRecoveryOutcome: String {
    case applied, restored, review, recoveryRequested, recoveryStarted, conflict, recoveryFailed
}

private enum DHCPRetryError: LocalizedError {
    case notDHCP, unavailable, unsupported, restoreFailed, auditFailed
    var errorDescription: String? {
        switch self {
        case .auditFailed: Localization.current.resolvedLanguage == .japanese
            ? "USB変更結果の監査保存に失敗しました。再実行前にIPv4設定、復旧記録、監査保存先を確認してください。"
            : "USB outcome audit failed. Check IPv4 settings, recovery record and audit storage before retrying."
        case .restoreFailed: Localization.current.text("Could not restore USB IPv4. Check TCP/IP in Network settings before retrying.")
        case .unsupported: Localization.current.text("Select an enabled USB service with manual IPv4 or DHCP.")
        case .notDHCP: Localization.current.text("Check that the selected USB service has IPv4 enabled and uses DHCP. No settings were changed.")
        case .unavailable: Localization.current.text("macOS could not refresh USB networking. Check permissions or renew the lease in Network settings under TCP/IP.")
        }
    }
}

/// Only the initiating transaction may roll back, while it still owns the preferences lock.
/// A previous process's file is evidence for manual review, never authority to write settings.
struct USBChangeRecord: Codable, Equatable {
    let id: UUID
    let service: String
    let before: Data
    let digest: Data
    let created: Date
    var phase: String
    var updated: Date

    static var location: URL {
        RuntimeStorage.root.appendingPathComponent("Recovery/usb-ipv4.json")
    }

    static func checked(at url: URL) throws -> Self? {
        guard let record = try SecureJSONFileWriter.decodeExisting(Self.self, from: url) else { return nil }
        guard record.digest == Data(SHA256.hash(data: record.before)) else { throw DHCPRetryError.restoreFailed }
        return record
    }

    static func pending(at url: URL) throws -> Bool {
        guard let record = try checked(at: url) else { return false }
        return !["applied", "restored"].contains(record.phase)
    }

    func save(to url: URL) throws {
        try SecureJSONFileWriter.write(JSONEncoder().encode(self), to: url)
        guard try SecureJSONFileWriter.decodeExisting(Self.self, from: url) == self else {
            throw DHCPRetryError.restoreFailed
        }
    }

    mutating func advance(_ state: String, at url: URL) throws {
        guard try SecureJSONFileWriter.decodeExisting(Self.self, from: url) == self else {
            throw DHCPRetryError.restoreFailed
        }
        phase = state
        updated = Date()
        try save(to: url)
    }
}

extension SharingSetup {
    public static var needsUSBRecoveryReview: Bool {
        (try? USBChangeRecord.pending(at: USBChangeRecord.location)) ?? true
    }

    static func guardedDHCP(_ original: [String: Any], service: String, journal: URL,
                            current: () -> (String, [String: Any])?,
                            commit: ([String: Any]) -> Bool, apply: () -> Bool,
                            outcome: (UUID, USBRecoveryOutcome) -> Void = { _, _ in }) throws {
        let previous = try USBChangeRecord.checked(at: journal)
        guard !service.isEmpty, previous.map({ ["applied", "restored"].contains($0.phase) }) ?? true else { throw DHCPRetryError.restoreFailed }
        if usesDHCP(original) { return }
        let data = try PropertyListSerialization.data(fromPropertyList: original, format: .binary, options: 0)
        var record = USBChangeRecord(id: UUID(), service: service, before: data,
            digest: Data(SHA256.hash(data: data)), created: Date(), phase: "prepared", updated: Date())
        func matches(_ expected: [String: Any]) -> Bool {
            guard let (name, config) = current() else { return false }
            return name == service && NSDictionary(dictionary: config).isEqual(to: expected)
        }
        guard original["ConfigMethod"] as? String == "Manual", matches(original) else {
            throw DHCPRetryError.unsupported
        }
        var status = USBRecoveryOutcome.review
        defer { outcome(record.id, status) }
        guard try USBChangeRecord.checked(at: journal) == previous else { throw DHCPRetryError.restoreFailed }
        try record.save(to: journal)
        var expected = original
        var restoring = false
        func stillOwned() -> Bool {
            guard matches(expected) else {
                status = .conflict
                return false
            }
            return true
        }
        do {
            try applyDHCP(original, commit: { next in
                restoring = !usesDHCP(next)
                if restoring { outcome(record.id, .recoveryRequested) }
                guard stillOwned() else { return false }
                do { try record.advance(restoring ? "restoring" : "applying", at: journal) }
                catch { return false }
                guard stillOwned() else { return false }
                if restoring { outcome(record.id, .recoveryStarted) }
                guard commit(next) else { return false }
                expected = next
                return true
            }, apply: {
                guard stillOwned(), apply(), stillOwned() else { return false }
                return true
            })
            try record.advance("applied", at: journal)
            status = .applied
        } catch {
            if restoring && status != .conflict { status = .recoveryFailed }
            let restored = status != .conflict && restoring && matches(original) && (error as? DHCPRetryError) == .unavailable
            try record.advance(restored ? "restored" : "review", at: journal)
            if restored { status = .restored }
            guard restored else { throw DHCPRetryError.restoreFailed }
            throw error
        }
    }
}

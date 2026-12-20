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
    public static func inspect(uplink: String, policy: SecurityPolicyEngine) async throws -> SharingObservation {
        var checks = [SecurityPolicyRequirement(.networkSharing, scope: "Internet Sharing status")]
        if !uplink.isEmpty {
            guard UplinkProbeRequest.isValidInterfaceName(uplink) else { throw UplinkProbeError.invalidInterface }
            checks.append(.init(.selectNetworkInterface, scope: uplink))
        }
        try Task.checkCancellation()
        try await policy.requireAll(checks)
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
    /// Requests a retry on the upstream DHCP client. No preferences are written.
    @MainActor
    public static func retryDHCP(on candidate: InterfaceObservation, policy: SecurityPolicyEngine,
                                 currentSelection: () -> String) async throws {
        try await retryDHCP(on: candidate, policy: policy, currentSelection: currentSelection,
                            discover: NetworkDiscovery.snapshot, request: requestRefresh)
    }

    @MainActor
    static func retryDHCP(on candidate: InterfaceObservation, policy: SecurityPolicyEngine,
                          currentSelection: () -> String, discover: () throws -> NetworkSnapshot,
                          request: (String) throws -> Void) async throws {
        let name = candidate.name
        guard UplinkProbeRequest.isValidInterfaceName(name),
              NetworkSnapshot(interfaces: [candidate]).iPhoneCandidates.contains(candidate),
              currentSelection() == name else { throw UplinkProbeError.interfaceChanged }
        try Task.checkCancellation()
        let scope = "USB DHCP " + name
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

    private static func requestRefresh(_ name: String) throws {
        var auth: AuthorizationRef?
        guard AuthorizationCreate(nil, nil, [], &auth) == errAuthorizationSuccess, let auth else {
            throw DHCPRetryError.unavailable
        }
        defer { AuthorizationFree(auth, []) }
        guard let prefs = SCPreferencesCreateWithAuthorization(nil, "NetworkISPR USB DHCP" as CFString, nil, auth),
              let set = SCNetworkSetCopyCurrent(prefs),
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
              let config = SCNetworkProtocolGetConfiguration(ipv4) as? [String: Any],
              usesDHCP(config)
        else { throw DHCPRetryError.notDHCP }
        guard SCNetworkInterfaceForceConfigurationRefresh(interface) else { throw DHCPRetryError.unavailable }
    }
}

private enum DHCPRetryError: LocalizedError {
    case notDHCP, unavailable
    var errorDescription: String? {
        switch self {
        case .notDHCP: Localization.current.text("Check that the selected USB service has IPv4 enabled and uses DHCP. No settings were changed.")
        case .unavailable: Localization.current.text("macOS could not refresh USB networking. Check permissions or renew the lease in Network settings under TCP/IP.")
        }
    }
}

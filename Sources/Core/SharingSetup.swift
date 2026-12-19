import Foundation
import CoreWLAN
import SystemConfiguration

/// The wizard can open macOS settings. Only macOS applies AP, DHCP and NAT changes.
public enum SharingSetup {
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
        currentSelection: () -> String, open: () throws -> Void
    ) async throws {
        try Task.checkCancellation()
        var requirements: [SecurityPolicyRequirement] = []
        let scope = uplink.isEmpty ? "Internet Sharing" : "Internet Sharing \(uplink) Wi-Fi"
        if !uplink.isEmpty {
            guard UplinkProbeRequest.isValidInterfaceName(uplink) else { throw UplinkProbeError.invalidInterface }
            requirements.append(.init(.selectNetworkInterface, scope: uplink))
        }
        requirements.append(.init(.networkConfiguration, scope: scope))
        requirements.append(.init(.networkSharing, scope: scope))
        requirements.append(.init(.networkIsolation, scope: scope))
        try await policy.requireAll(requirements)
        try Task.checkCancellation()
        guard currentSelection() == uplink else { throw UplinkProbeError.interfaceChanged }
        if !uplink.isEmpty {
            let snapshot = try discover()
            guard snapshot.iPhoneCandidates.contains(where: { $0.name == uplink }) else {
                throw UplinkProbeError.interfaceChanged
            }
        }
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

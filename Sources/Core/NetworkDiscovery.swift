import Foundation
import SystemConfiguration
import Darwin

public enum NetworkDiscovery {
    /// Read-only public APIs. No shell, preference writes, routing changes, or authorization prompts.
    public static func snapshot() throws -> NetworkSnapshot {
        var labels: [String: String] = [:]
        var kinds: [String: InterfaceKind] = [:]
        let interfaces = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] ?? []
        func record(_ interface: SCNetworkInterface, serviceName: String? = nil) {
            guard let name = SCNetworkInterfaceGetBSDName(interface) as String? else { return }
            labels[name] = serviceName ?? (SCNetworkInterfaceGetLocalizedDisplayName(interface) as String?) ?? name
            let type = SCNetworkInterfaceGetInterfaceType(interface)
            kinds[name] = type == kSCNetworkInterfaceTypeIEEE80211 ? .wifi
                : type == kSCNetworkInterfaceTypeEthernet ? .ethernet : .other
        }
        interfaces.forEach { record($0) }
        if let preferences = SCPreferencesCreate(nil, "NetworkISPR discovery" as CFString, nil),
           let services = SCNetworkServiceCopyAll(preferences) as? [SCNetworkService] {
            for service in services {
                if let interface = SCNetworkServiceGetInterface(service) {
                    record(interface, serviceName: SCNetworkServiceGetName(service) as String?)
                }
            }
        }

        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { freeifaddrs(list) }
        var addresses: [String: Set<String>] = [:]
        var flags: [String: UInt32] = [:]
        var current = list
        while let item = current {
            let entry = item.pointee
            let name = String(cString: entry.ifa_name)
            flags[name] = entry.ifa_flags
            if let address = entry.ifa_addr, address.pointee.sa_family == UInt8(AF_INET)
                || address.pointee.sa_family == UInt8(AF_INET6) {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(address, socklen_t(address.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                    addresses[name, default: []].insert(String(decoding: host.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self))
                }
            }
            current = entry.ifa_next
        }
        let registry = USBRegistryDiscovery.snapshot()
        let observations = flags.keys.sorted().map { name in
            let bits = flags[name] ?? 0
            // BSD bridge prefix is a candidate classification, never proof of Internet Sharing.
            let kind: InterfaceKind = bits & UInt32(IFF_LOOPBACK) != 0 ? .loopback
                : name.hasPrefix("bridge") ? .bridge : kinds[name] ?? .other
            return InterfaceObservation(name: name, displayName: labels[name] ?? name, kind: kind,
                addresses: (addresses[name] ?? []).sorted(),
                isUp: bits & UInt32(IFF_UP) != 0 && bits & UInt32(IFF_RUNNING) != 0,
                usbHardware: registry.interfaces[name])
        }
        var primary: [String: Any] = [:]
        if let store = SCDynamicStoreCreate(nil, "NetworkISPR discovery" as CFString, nil, nil),
           let value = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? [String: Any] {
            primary = value
        }
        return NetworkSnapshot(interfaces: observations,
            primaryIPv4Interface: primary["PrimaryInterface"] as? String,
            primaryIPv4Router: primary["Router"] as? String,
            warnings: registry.warning.map { [$0] } ?? [])
    }
}

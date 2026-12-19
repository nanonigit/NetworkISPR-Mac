import Foundation
import Darwin

public enum InterfaceKind: String, Codable, Sendable {
    case wifi, ethernet, bridge, loopback, other
}

/// USB descriptors are discovery hints, not device authentication or connectivity proof.
public struct USBHardwareEvidence: Codable, Sendable, Equatable {
    public let vendorID: UInt32
    public let productName: String

    public init(vendorID: UInt32, productName: String) {
        self.vendorID = vendorID
        self.productName = String(productName.prefix(256))
    }

    public var isAppleMobileDeviceHint: Bool {
        vendorID == 0x05ac && (productName.localizedCaseInsensitiveContains("iPhone")
            || productName.localizedCaseInsensitiveContains("iPad"))
    }
}

public struct InterfaceObservation: Identifiable, Codable, Sendable, Equatable {
    public var id: String { name }
    public let name: String
    public let displayName: String
    public let kind: InterfaceKind
    public let addresses: [String]
    public let isUp: Bool
    public let usbHardware: USBHardwareEvidence?

    public init(name: String, displayName: String, kind: InterfaceKind, addresses: [String], isUp: Bool,
                usbHardware: USBHardwareEvidence? = nil) {
        self.name = name
        self.displayName = displayName
        self.kind = kind
        self.addresses = addresses
        self.isUp = isUp
        self.usbHardware = usbHardware
    }

    /// Link-local, loopback, unspecified, and multicast addresses are not upstream evidence.
    public var hasUsableAddress: Bool {
        guard isUp else { return false }
        return addresses.contains { address in
            guard let first = address.split(separator: "%", omittingEmptySubsequences: false).first, !first.isEmpty else { return false }
            let host = String(first)
            var v4 = in_addr()
            if inet_pton(AF_INET, host, &v4) == 1 {
                let value = UInt32(bigEndian: v4.s_addr)
                return value >> 24 != 0 && value >> 24 != 127 && value >> 24 < 224
                    && value >> 16 != 0xa9fe
            }
            var v6 = in6_addr()
            if inet_pton(AF_INET6, host, &v6) == 1 {
                let bytes = withUnsafeBytes(of: v6) { Array($0) }
                let local = bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80
                let loopback = bytes.dropLast().allSatisfy { $0 == 0 } && bytes.last == 1
                return !local && !loopback && bytes[0] != 0xff && bytes.contains { $0 != 0 }
            }
            return false
        }
    }
}

public struct NetworkSnapshot: Codable, Sendable {
    public let observedAt: Date
    public let interfaces: [InterfaceObservation]
    public let primaryIPv4Interface: String?
    public let primaryIPv4Router: String?
    public let warnings: [String]

    public init(interfaces: [InterfaceObservation], primaryIPv4Interface: String? = nil,
                primaryIPv4Router: String? = nil, observedAt: Date = Date(), warnings: [String] = []) {
        self.interfaces = interfaces
        self.primaryIPv4Interface = primaryIPv4Interface
        self.primaryIPv4Router = primaryIPv4Router
        self.observedAt = observedAt
        self.warnings = warnings
    }

    /// Detect observable adapter changes without treating a DHCP renewal as replacement.
    public func stillContainsCaptureInterface(_ selected: InterfaceObservation) -> Bool {
        interfaces.contains {
            $0.name == selected.name && $0.kind == selected.kind &&
            $0.displayName == selected.displayName && $0.usbHardware == selected.usbHardware
        }
    }

    /// A label is a hint, not a hardware identity or an Internet connectivity test.
    public var iPhoneCandidates: [InterfaceObservation] {
        interfaces.filter { interface in
            guard interface.kind == .ethernet else { return false }
            if let hardware = interface.usbHardware {
                guard hardware.vendorID == 0x05ac else { return false }
                if !hardware.productName.isEmpty { return hardware.isAppleMobileDeviceHint }
            }
            return interface.displayName.localizedCaseInsensitiveContains("iPhone")
        }
    }
    public var wifiInterfaces: [InterfaceObservation] { interfaces.filter { $0.kind == .wifi } }
    public var bridgeCandidates: [InterfaceObservation] { interfaces.filter { $0.kind == .bridge } }

    /// Discovery alone cannot establish end-to-end Internet Sharing. Live verification is a separate milestone.
    public var gatewayVerified: Bool { false }
}


/// Separates observations made by the Mac from setup steps confirmed by the operator.
public struct GatewayReadiness: Sendable {
    public enum UplinkStatus: Sendable, Equatable {
        case noSelection
        case unavailable
        case readyForTest
        case verified
    }

    public let uplink: UplinkStatus
    public let sharingConfirmedByOperator: Bool
    public let clientConfirmedByOperator: Bool

    public init(snapshot: NetworkSnapshot?, selectedUplink: String, evidence: UplinkProbeEvidence?,
                sharingConfirmed: Bool, clientConfirmed: Bool, now: Date = Date()) {
        if selectedUplink.isEmpty {
            uplink = .noSelection
        } else if let snapshot,
                  let interface = snapshot.iPhoneCandidates.first(where: { $0.name == selectedUplink }),
                  (try? UplinkProbeRequest(interface: interface)) != nil {
            uplink = evidence?.isCurrent(for: selectedUplink, in: snapshot, at: now) == true ? .verified : .readyForTest
        } else {
            uplink = .unavailable
        }
        let isUplinkAvailable = uplink == .readyForTest || uplink == .verified
        sharingConfirmedByOperator = isUplinkAvailable && snapshot?.wifiInterfaces.isEmpty == false && sharingConfirmed
        clientConfirmedByOperator = sharingConfirmedByOperator && clientConfirmed
    }
}

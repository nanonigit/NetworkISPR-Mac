import Darwin
import Foundation

public struct LinkReading: Sendable {
    public let name: String
    public let instant: TimeInterval
    public let rx, tx, incoming, outgoing: UInt64

    // One IFMIB record, never sum a bridge and its members.
    public static func read(_ name: String) -> Self? {
        let index = if_nametoindex(name)
        guard index != 0 else { return nil }
        var mib: [Int32] = [CTL_NET, PF_LINK, NETLINK_GENERIC, IFMIB_IFDATA, Int32(index), IFDATA_GENERAL]
        var data = ifmibdata()
        var size = MemoryLayout.size(ofValue: data)
        guard sysctl(&mib, 6, &data, &size, nil, 0) == 0, size == MemoryLayout.size(ofValue: data),
              data.ifmd_flags & UInt32(IFF_UP) != 0 else { return nil }
        let d = data.ifmd_data
        return Self(name: name, instant: ProcessInfo.processInfo.systemUptime,
                    rx: d.ifi_ibytes, tx: d.ifi_obytes, incoming: d.ifi_ipackets, outgoing: d.ifi_opackets)
    }
}

public struct LinkRate: Identifiable, Sendable {
    public let id: Date
    public let down, up, receivedPPS, sentPPS: Double
    public var total: Double { down + up }
}

public struct LinkHistory: Sendable {
    public init() {}
    public private(set) var points: [LinkRate] = []
    public private(set) var previous: LinkReading?
    public private(set) var rx: UInt64 = 0, tx: UInt64 = 0
    public private(set) var elapsed = 0.0
    public private(set) var peak = 0.0
    public var average: Double? { elapsed > 0 ? (Double(rx)+Double(tx))*8/elapsed : nil }

    public mutating func sample(_ next: LinkReading?, at date: Date = Date()) {
        defer { previous = next }
        guard let next else { return }
        guard let old = previous, old.name == next.name, next.instant > old.instant,
              next.rx >= old.rx, next.tx >= old.tx, next.incoming >= old.incoming,
              next.outgoing >= old.outgoing else {
            self = Self()
            return
        }
        let dt = next.instant-old.instant
        let point = LinkRate(id: date, down: Double(next.rx-old.rx)*8/dt, up: Double(next.tx-old.tx)*8/dt,
                             receivedPPS: Double(next.incoming-old.incoming)/dt, sentPPS: Double(next.outgoing-old.outgoing)/dt)
        rx += next.rx-old.rx
        tx += next.tx-old.tx
        elapsed += dt
        peak = max(peak, point.total)
        points.append(point)
        if points.count > 120 { points.removeFirst(points.count-120) }
    }
}

import Foundation
import Darwin

public enum HelperCaptureError: String, Error, Sendable {
    case permissionRequired, invalidInterface, busy, notOwner, inactive, malformedFrame
}

public struct HelperCapturedPacket: Codable, Sendable {
    public let number: Int
    public let timestamp: Double
    public let wireLength: UInt32
    public let data: Data
}

public struct HelperCaptureBatch: Codable, Sendable {
    public let linkType: Int32
    public let packets: [HelperCapturedPacket]
    public let kernelDrops: UInt32?
    public let interfaceDrops: UInt32?
    public let statisticsError: String?
    public let warning: String?
}

/// The privileged side owns raw capture only; saving and all filesystem paths stay in the unprivileged app.
public actor HelperCaptureBroker {
    private let sourceFactory: @Sendable (String) throws -> any CaptureSource
    private var source: (any CaptureSource)?
    private var owner: UUID?
    private var pending: CaptureFrame?
    private var number = 0
    private var lastActivity: ContinuousClock.Instant?

    public init() { sourceFactory = { try PcapCaptureSource(interface: $0) } }
    init(sourceFactory: @escaping @Sendable (String) throws -> any CaptureSource) { self.sourceFactory = sourceFactory }

    func start(owner: UUID, interface: String, authorized: Bool, clientIPv4: String? = nil) throws {
        guard authorized else { throw HelperCaptureError.permissionRequired }
        guard source == nil else { throw HelperCaptureError.busy }
        guard !interface.isEmpty, interface.utf8.count < Int(IFNAMSIZ), if_nametoindex(interface) != 0 else {
            throw HelperCaptureError.invalidInterface
        }
        let opened = try sourceFactory(interface)
        if let clientIPv4 {
            do { try opened.restrictToClient(clientIPv4) }
            catch { opened.close(); throw error }
        }
        guard opened.linkType >= 0 else { opened.close(); throw HelperCaptureError.malformedFrame }
        self.owner = owner
        source = opened
        pending = nil
        number = 0
        lastActivity = .now
    }

    public func next(owner: UUID) throws -> HelperCaptureBatch {
        guard let source else { throw HelperCaptureError.inactive }
        guard self.owner == owner else { throw HelperCaptureError.notOwner }
        lastActivity = .now
        do {
            var packets: [HelperCapturedPacket] = []
            var bytes = 0
            for _ in 0..<128 {
                let frame: CaptureFrame
                if let buffered = pending { frame = buffered; pending = nil }
                else if let captured = try source.next() { frame = captured }
                else { break }
                guard frame.data.count <= 262144, frame.data.count <= frame.wireLength,
                      frame.timestamp.timeIntervalSince1970.isFinite else { throw HelperCaptureError.malformedFrame }
                if bytes + frame.data.count > 1048576 { pending = frame; break }
                number += 1
                bytes += frame.data.count
                packets.append(HelperCapturedPacket(number: number, timestamp: frame.timestamp.timeIntervalSince1970,
                                                      wireLength: frame.wireLength, data: frame.data))
            }
            var statistics: CaptureStatistics?
            var statisticsError: String?
            do { statistics = try source.statistics() } catch { statisticsError = error.localizedDescription }
            return HelperCaptureBatch(linkType: source.linkType, packets: packets,
                kernelDrops: statistics?.kernelDrops, interfaceDrops: statistics?.interfaceDrops,
                statisticsError: statisticsError, warning: source.warning)
        } catch { closeSession(); throw error }
    }

    public func stop(owner: UUID) throws {
        guard self.owner != nil else { return }
        guard self.owner == owner else { throw HelperCaptureError.notOwner }
        closeSession()
    }

    public func disconnected(owner: UUID) {
        if self.owner == owner { closeSession() }
    }

    public func expire(at now: ContinuousClock.Instant = .now) {
        if let lastActivity, lastActivity.duration(to: now) >= .seconds(30) { closeSession() }
    }

    private func closeSession() {
        source?.close()
        source = nil
        owner = nil
        pending = nil
        lastActivity = nil
    }
}

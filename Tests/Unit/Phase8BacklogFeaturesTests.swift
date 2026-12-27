import XCTest
@testable import NetworkISPRCore

private struct RingBufferPolicyAuthorizer: SecurityPolicyAdminAuthorizing {
    func authorizePolicyChange() async -> Bool { true }
}

private final class SyntheticCaptureSource: CaptureSource {
    let linkType: Int32 = 1
    let warning: String? = nil
    private var frames: [CaptureFrame]

    init(frames: [CaptureFrame]) {
        self.frames = frames
    }

    func next() throws -> CaptureFrame? {
        frames.isEmpty ? nil : frames.removeFirst()
    }

    func statistics() throws -> CaptureStatistics {
        CaptureStatistics(kernelDrops: 0, interfaceDrops: 0)
    }

    func close() {}
}

final class Phase8BacklogFeaturesTests: XCTestCase {
    func testTLSPinningDetectorExtractsAndRanksSuspectHosts() {
        let now = Date()
        let flows = [
            HTTPFlow(id: "f1", startedAt: now, method: "CONNECT", scheme: "https", host: "bank.example", port: 443, path: "/", tlsState: .failed(reason: "SSL alert: bad_certificate")),
            HTTPFlow(id: "f2", startedAt: now.addingTimeInterval(1), method: "CONNECT", scheme: "https", host: "bank.example", port: 443, path: "/", tlsState: .failed(reason: "tlsv1 alert unknown ca")),
            HTTPFlow(id: "f3", startedAt: now, method: "CONNECT", scheme: "https", host: "chat.example", port: 443, path: "/", tlsState: .failed(reason: "Client rejected certificate (pinning)")),
            HTTPFlow(id: "f4", startedAt: now, method: "GET", scheme: "https", host: "normal.example", port: 443, path: "/", tlsState: .decrypted(alpn: "h2", tlsVersion: "TLSv1.3")),
            HTTPFlow(id: "f5", startedAt: now, method: "CONNECT", scheme: "https", host: "timeout.example", port: 443, path: "/", tlsState: .failed(reason: "upstream TCP connect timeout"))
        ]

        let suspects = TLSPinningDetector.detect(from: flows)
        XCTAssertEqual(suspects.map(\.host), ["bank.example", "chat.example"])
        XCTAssertEqual(suspects[0].failureCount, 2)
        XCTAssertEqual(suspects[0].matchedIndicators, ["bad_certificate", "unknown_ca"])
        XCTAssertEqual(suspects[0].sampleFlowIDs, ["f1", "f2"])
        XCTAssertEqual(suspects[1].failureCount, 1)
    }

    func testTrafficCorrelatorReloadsEndpointCandidatesAndRejectsConflicts() async throws {
        let t0 = Date(timeIntervalSince1970: 1_750_000_000)

        // Build real Ethernet (14B) + IPv4 (20B) + TCP (20B) frame: 192.168.2.10:51234 -> 93.184.216.34:443
        let matchingFrame = makeIPv4TCPFrame(
            srcIP: [192, 168, 2, 10], dstIP: [93, 184, 216, 34],
            srcPort: 51234, dstPort: 443
        )
        let wrongPortFrame = makeIPv4TCPFrame(
            srcIP: [192, 168, 2, 10], dstIP: [93, 184, 216, 34],
            srcPort: 51234, dstPort: 80
        )

        let p1 = CapturedPacket(number: 1, timestamp: t0.addingTimeInterval(0.2), wireLength: UInt32(matchingFrame.count), data: matchingFrame, linkType: 1)
        let p2 = CapturedPacket(number: 2, timestamp: t0.addingTimeInterval(0.3), wireLength: UInt32(wrongPortFrame.count), data: wrongPortFrame, linkType: 1)
        let p3Late = CapturedPacket(number: 3, timestamp: t0.addingTimeInterval(60.0), wireLength: UInt32(matchingFrame.count), data: matchingFrame, linkType: 1)

        let flow = HTTPFlow(
            id: "flow-https-443",
            startedAt: t0,
            durationMs: 500,
            method: "GET",
            scheme: "https",
            host: "example.com",
            port: 443,
            path: "/index",
            clientAddress: "192.168.2.10",
            serverAddress: "93.184.216.34"
        )

        let corr = TrafficCorrelator.correlate(flow: flow, packets: [p1, p2, p3Late], windowSeconds: 5.0)
        XCTAssertEqual(corr.confidence, .endpointsAndServerPort)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let dbURL = dir.appendingPathComponent("synthetic.sqlite")
        let policy = SecurityPolicyEngine(fileURL: nil)
        let db = try FlowDatabase(fileURL: dbURL, securityPolicy: policy)
        try await db.upsert(flow)
        let reopened = try FlowDatabase(fileURL: dbURL, securityPolicy: policy)
        let stored = try await reopened.fetchFlow(id: flow.id)
        let file = dir.appendingPathComponent("sample.pcap")
        let writer = try PCAPWriter(url: file, linkType: 1)
        for (index, data) in [
            matchingFrame,
            makeIPv4TCPFrame(srcIP: [192,168,2,11], dstIP: [93,184,216,34], srcPort: 51234, dstPort: 443),
            makeIPv4TCPFrame(srcIP: [93,184,216,34], dstIP: [192,168,2,10], srcPort: 443, dstPort: 51234),
            makeIPv4TCPFrame(srcIP: [192,168,2,10], dstIP: [93,184,216,34], srcPort: 443, dstPort: 51234)
        ].enumerated() {
            try writer.append(CapturedPacket(number: index+1, timestamp: t0, wireLength: UInt32(data.count), data: data, linkType: 1))
        }
        try writer.close()
        let packets = try PCAPReader.read(url: file).packets
        let saved = TrafficCorrelator.correlate(flow: try XCTUnwrap(stored), packets: packets)
        XCTAssertEqual(saved.matchedPacketNumbers, [1,3])
        XCTAssertEqual(corr.matchedPacketNumbers, [1])

        let reverse = TrafficCorrelator.correlate(packet: p1, flows: [flow], windowSeconds: 5.0)
        XCTAssertEqual(reverse, ["flow-https-443"])
        XCTAssertTrue(TrafficCorrelator.correlate(packet: p2, flows: [flow], windowSeconds: 5.0).isEmpty)
    }

    func testPCAPRingBufferOverwriteEvictsOldestFilesAndKeepsCapturing() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }

        // Each packet record is 16B header + 44B data = 60B.
        // fileBytes = 100B (24B global hdr + 1 packet = 84B; 2nd packet triggers rotation!)
        // sessionBytes = 200B (holds at most 2 rotated files = 168B; 3rd & 4th must evict oldest!)
        let payload = Data(repeating: 0xAB, count: 44)
        let frames = (0..<5).map { i in
            CaptureFrame(timestamp: Date(timeIntervalSince1970: 1_750_000_000 + Double(i)), wireLength: 44, data: payload)
        }
        let limits = CaptureLimits(fileBytes: 100, sessionBytes: 200, limitMode: .ringBufferOverwrite)
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: RingBufferPolicyAuthorizer())
        try await policy.setDisposition(.allow, for: .deleteTrafficData, in: .secure)
        let engine = CaptureEngine(
            sourceFactory: { _ in SyntheticCaptureSource(frames: frames) },
            limits: limits,
            automaticPolling: false,
            securityPolicy: policy
        )

        try await engine.start(interface: "lo0", directory: dir, authorized: true)
        let ok = await engine.processAvailablePackets()
        XCTAssertTrue(ok)

        let status = await engine.status()
        XCTAssertTrue(status.isRunning)
        XCTAssertNil(status.failure)
        XCTAssertEqual(status.packetCount, 5)
        XCTAssertGreaterThanOrEqual(status.evictedFileCount, 3)
        XCTAssertLessThanOrEqual(status.storedBytes, 200)
        XCTAssertLessThanOrEqual(status.files.count, 2)

        // All surviving files exist on disk
        for file in status.files {
            XCTAssertTrue(FileManager.default.fileExists(atPath: file.path))
        }
        try await engine.stop()
    }

    func testUIPreferencesPersistSimpleAdvancedAndAppearanceModes() throws {
        let suiteName = "NetworkISPRUITest-" + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let prefs = UIPreferences(defaults: defaults)
        XCTAssertEqual(prefs.complexityMode, .advanced)
        XCTAssertEqual(prefs.appearanceMode, .system)

        prefs.setComplexityMode(.simple)
        prefs.setAppearanceMode(.dark)

        let reloaded = UIPreferences(defaults: defaults)
        XCTAssertEqual(reloaded.complexityMode, .simple)
        XCTAssertEqual(reloaded.appearanceMode, .dark)
    }

    func testUIPreferencesFontScalePersistenceAndClamping() throws {
        let suiteName = "NetworkISPRFontScaleTest-" + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let prefs = UIPreferences(defaults: defaults)
        XCTAssertEqual(prefs.fontScale, 1.0, accuracy: 0.001)

        // Presets
        XCTAssertEqual(FontScalePreset.small.scale, 0.85, accuracy: 0.001)
        XCTAssertEqual(FontScalePreset.standard.scale, 1.00, accuracy: 0.001)
        XCTAssertEqual(FontScalePreset.large.scale, 1.15, accuracy: 0.001)
        XCTAssertEqual(FontScalePreset.extraLarge.scale, 1.30, accuracy: 0.001)

        // Normal persistence
        prefs.setFontScale(1.15)
        XCTAssertEqual(UIPreferences(defaults: defaults).fontScale, 1.15, accuracy: 0.001)

        // Lower bound clamping
        prefs.setFontScale(0.20)
        XCTAssertEqual(UIPreferences(defaults: defaults).fontScale, UIPreferences.minFontScale, accuracy: 0.001)

        // Upper bound clamping
        prefs.setFontScale(3.50)
        XCTAssertEqual(UIPreferences(defaults: defaults).fontScale, UIPreferences.maxFontScale, accuracy: 0.001)

        // Non-finite fallback to default
        XCTAssertEqual(UIPreferences.clampedFontScale(.nan), UIPreferences.defaultFontScale, accuracy: 0.001)
        XCTAssertEqual(UIPreferences.clampedFontScale(.infinity), UIPreferences.defaultFontScale, accuracy: 0.001)
    }

    func testUIPreferencesDashboardLayoutPersistenceNormalizationAndReset() throws {
        let suiteName = "NetworkISPRDashboardLayoutTest-" + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let prefs = UIPreferences(defaults: defaults)
        XCTAssertEqual(prefs.dashboardSectionOrder, DashboardSectionID.defaultOrder)
        XCTAssertEqual(prefs.hiddenDashboardSections, [])
        XCTAssertEqual(prefs.dashboardChartOrder, DashboardChartID.defaultOrder)

        // Persist custom section order, hidden set, and chart order
        let customSections: [DashboardSectionID] = [
            .charts, .kpi, .topology, .devicesAndEvents, .operatingMode, .operationalPanels
        ]
        let customHidden: Set<DashboardSectionID> = [.operatingMode, .topology]
        let customCharts: [DashboardChartID] = [
            .topHosts, .packetBreakdown, .httpProtocol, .httpStatus
        ]
        prefs.setDashboardSectionOrder(customSections)
        prefs.setHiddenDashboardSections(customHidden)
        prefs.setDashboardChartOrder(customCharts)

        let reloaded = UIPreferences(defaults: defaults)
        XCTAssertEqual(reloaded.dashboardSectionOrder, customSections)
        XCTAssertEqual(reloaded.hiddenDashboardSections, customHidden)
        XCTAssertEqual(reloaded.dashboardChartOrder, customCharts + DashboardChartID.defaultOrder.filter { !customCharts.contains($0) })

        // Normalization: deduplicate, drop unknown IDs, append missing items in default order
        defaults.set(["charts", "unknown_section", "charts", "kpi"], forKey: UIPreferences.dashboardSectionOrderKey)
        defaults.set(["unknown_hidden", "kpi"], forKey: UIPreferences.hiddenDashboardSectionsKey)
        defaults.set(["packetBreakdown", "bogus", "packetBreakdown"], forKey: UIPreferences.dashboardChartOrderKey)

        let normalized = UIPreferences(defaults: defaults)
        XCTAssertEqual(
            normalized.dashboardSectionOrder,
            [.charts, .kpi, .topology, .operatingMode, .operationalPanels, .devicesAndEvents]
        )
        XCTAssertEqual(normalized.hiddenDashboardSections, [.kpi])
        XCTAssertEqual(
            normalized.dashboardChartOrder,
            [.packetBreakdown] + DashboardChartID.defaultOrder.filter { $0 != .packetBreakdown }
        )

        // Reset restores defaults
        normalized.resetDashboardLayout()
        XCTAssertEqual(normalized.dashboardSectionOrder, DashboardSectionID.defaultOrder)
        XCTAssertEqual(normalized.hiddenDashboardSections, [])
        XCTAssertEqual(normalized.dashboardChartOrder, DashboardChartID.defaultOrder)
    }

    private func makeIPv4TCPFrame(srcIP: [UInt8], dstIP: [UInt8], srcPort: UInt16, dstPort: UInt16) -> Data {
        var bytes: [UInt8] = []
        // Ethernet header (14 bytes): dst MAC (6), src MAC (6), EtherType IPv4 (0x0800)
        bytes += [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0x08, 0x00]
        // IPv4 header (20 bytes): version/IHL=0x45, proto=6 (TCP)
        bytes += [0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 64, 6, 0, 0]
        bytes += srcIP
        bytes += dstIP
        // TCP header (20 bytes): srcPort, dstPort, rest zeroes with data offset 5 (0x50)
        bytes += [UInt8(srcPort >> 8), UInt8(srcPort & 0xFF), UInt8(dstPort >> 8), UInt8(dstPort & 0xFF)]
        bytes += [0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0x20, 0x00, 0, 0, 0, 0]
        return Data(bytes)
    }
}

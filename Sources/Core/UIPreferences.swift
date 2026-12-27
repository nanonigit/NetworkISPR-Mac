import Foundation

public enum UIComplexityMode: String, CaseIterable, Identifiable, Codable, Sendable {
    case simple = "Simple"
    case advanced = "Advanced"
    public var id: String { rawValue }
}

public enum AppAppearanceMode: String, CaseIterable, Identifiable, Codable, Sendable {
    case system = "System"
    case light = "Light"
    case dark = "Dark"
    public var id: String { rawValue }
}

public enum FontScalePreset: String, CaseIterable, Identifiable, Codable, Sendable {
    case small = "small"
    case standard = "standard"
    case large = "large"
    case extraLarge = "extraLarge"

    public var id: String { rawValue }

    public var scale: Double {
        switch self {
        case .small: return 0.85
        case .standard: return 1.00
        case .large: return 1.15
        case .extraLarge: return 1.30
        }
    }

    public var percentage: Int {
        Int((scale * 100).rounded())
    }
}

public enum DashboardSectionID: String, CaseIterable, Identifiable, Codable, Sendable {
    case topology
    case kpi
    case charts
    case operatingMode
    case operationalPanels
    case devicesAndEvents

    public var id: String { rawValue }

    public static let defaultOrder: [DashboardSectionID] = [
        .topology,
        .kpi,
        .charts,
        .operatingMode,
        .operationalPanels,
        .devicesAndEvents
    ]
}

public enum DashboardChartID: String, CaseIterable, Identifiable, Codable, Sendable {
    case httpProtocol
    case httpStatus
    case topHosts
    case speed, volume, clientBytes, protocolBytes, hostBytes, errors, anomalies, tokens, cost
    case packetBreakdown

    public var id: String { rawValue }

    public static let defaultOrder: [DashboardChartID] = [
        .speed, .volume, .httpProtocol,
        .httpStatus,
        .topHosts,
        .packetBreakdown, .clientBytes, .protocolBytes, .hostBytes, .errors, .anomalies, .tokens, .cost
    ]
}

public struct UIPreferences {
    public static let complexityKey = "NetworkISPR.uiComplexityMode"
    public static let appearanceKey = "NetworkISPR.appearanceMode"
    public static let fontScaleKey = "NetworkISPR.fontScale"
    public static let dashboardSectionOrderKey = "NetworkISPR.dashboardSectionOrder"
    public static let hiddenDashboardSectionsKey = "NetworkISPR.hiddenDashboardSections"
    public static let dashboardChartOrderKey = "NetworkISPR.dashboardChartOrder"
    public static let defaultFontScale: Double = 1.0
    public static let minFontScale: Double = 0.80
    public static let maxFontScale: Double = 1.40
    public static let fontScaleStep: Double = 0.05
    private let defaults: UserDefaults

    // Navigation only. Never restore authorization, a device address or readiness.
    public var setupStep: Int {
        get {
            let step = defaults.integer(forKey: "setup.step")
            return (0...3).contains(step) ? step : 0
        }
        nonmutating set { defaults.set((0...3).contains(newValue) ? newValue : 0, forKey: "setup.step") }
    }

    public var operatingModeName: String? {
        get { defaults.string(forKey: "analysis.mode") }
        nonmutating set { defaults.set(newValue, forKey: "analysis.mode") }
    }

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    public static func clampedFontScale(_ value: Double) -> Double {
        guard value.isFinite else { return defaultFontScale }
        let clamped = min(max(value, minFontScale), maxFontScale)
        return (clamped * 100).rounded() / 100
    }

    /// Normalizes a persisted ordering list by dropping unknown IDs, deduplicating,
    /// and appending any missing items in `defaultOrder` sequence.
    public static func normalizeOrder<T: RawRepresentable & Hashable>(
        rawValues: [String],
        defaultOrder: [T]
    ) -> [T] where T.RawValue == String {
        var seen = Set<T>()
        var result: [T] = []
        for raw in rawValues {
            guard let item = T(rawValue: raw), seen.insert(item).inserted else { continue }
            result.append(item)
        }
        for item in defaultOrder where seen.insert(item).inserted {
            result.append(item)
        }
        return result
    }

    public var complexityMode: UIComplexityMode {
        defaults.string(forKey: Self.complexityKey).flatMap(UIComplexityMode.init(rawValue:)) ?? .advanced
    }

    public func setComplexityMode(_ mode: UIComplexityMode) {
        defaults.set(mode.rawValue, forKey: Self.complexityKey)
    }

    public var appearanceMode: AppAppearanceMode {
        defaults.string(forKey: Self.appearanceKey).flatMap(AppAppearanceMode.init(rawValue:)) ?? .system
    }

    public func setAppearanceMode(_ mode: AppAppearanceMode) {
        defaults.set(mode.rawValue, forKey: Self.appearanceKey)
    }

    public var fontScale: Double {
        guard defaults.object(forKey: Self.fontScaleKey) != nil else {
            return Self.defaultFontScale
        }
        return Self.clampedFontScale(defaults.double(forKey: Self.fontScaleKey))
    }

    public func setFontScale(_ scale: Double) {
        defaults.set(Self.clampedFontScale(scale), forKey: Self.fontScaleKey)
    }

    public var dashboardSectionOrder: [DashboardSectionID] {
        let raw = defaults.stringArray(forKey: Self.dashboardSectionOrderKey) ?? []
        return Self.normalizeOrder(rawValues: raw, defaultOrder: DashboardSectionID.defaultOrder)
    }

    public func setDashboardSectionOrder(_ order: [DashboardSectionID]) {
        let normalized = Self.normalizeOrder(
            rawValues: order.map(\.rawValue),
            defaultOrder: DashboardSectionID.defaultOrder
        )
        defaults.set(normalized.map(\.rawValue), forKey: Self.dashboardSectionOrderKey)
    }

    public var hiddenDashboardSections: Set<DashboardSectionID> {
        let raw = defaults.stringArray(forKey: Self.hiddenDashboardSectionsKey) ?? []
        return Set(raw.compactMap(DashboardSectionID.init(rawValue:)))
    }

    public func setHiddenDashboardSections(_ hidden: Set<DashboardSectionID>) {
        let sortedRaw = DashboardSectionID.defaultOrder
            .filter { hidden.contains($0) }
            .map(\.rawValue)
        defaults.set(sortedRaw, forKey: Self.hiddenDashboardSectionsKey)
    }

    public var dashboardChartOrder: [DashboardChartID] {
        let raw = defaults.stringArray(forKey: Self.dashboardChartOrderKey) ?? []
        return Self.normalizeOrder(rawValues: raw, defaultOrder: DashboardChartID.defaultOrder)
    }

    public func setDashboardChartOrder(_ order: [DashboardChartID]) {
        let normalized = Self.normalizeOrder(
            rawValues: order.map(\.rawValue),
            defaultOrder: DashboardChartID.defaultOrder
        )
        defaults.set(normalized.map(\.rawValue), forKey: Self.dashboardChartOrderKey)
    }

    public func resetDashboardLayout() {
        defaults.removeObject(forKey: Self.dashboardSectionOrderKey)
        defaults.removeObject(forKey: Self.hiddenDashboardSectionsKey)
        defaults.removeObject(forKey: Self.dashboardChartOrderKey)
    }
}

public struct DashboardBlock: Identifiable, Codable, Equatable, Sendable {
    public let id: String
    public var width: Int
    public var height: Int = 0
    public var hidden = false
    public var collapsed = false

    public static let widths = [3, 4, 6, 8, 9, 12]
    public var isMetric: Bool { id.hasPrefix("metric.") }
    public var standardWidth: Int {
        if isMetric { return 3 }
        if id.hasPrefix("chart.") { return 4 }
        return ["topology", "operating", "guide", "evidence"].contains(id) ? 12 : 6
    }
    init(_ id: String, hidden: Bool) {
        self.id = id
        self.hidden = hidden
        width = 12
        width = standardWidth
    }
}

public struct DashboardBoard: Codable, Equatable, Sendable {
    public var blocks: [DashboardBlock]
    public var locked = false

    public var needsLinkReadings: Bool {
        blocks.contains {
            !$0.hidden && !$0.collapsed &&
                ($0.id == "chart.speed" || $0.id == "metric.rate" || $0.id == "metric.pps")
        }
    }

    public static func members(_ section: DashboardSectionID, charts: [DashboardChartID]) -> [String] {
        switch section {
        case .topology: return ["topology","connection"]
        case .kpi:
            let names = ["packets","http","tls","rules","storage","audit","wifi","tcp","clients","bytes",
                         "requests","faults","errors","WebSocket","HTTP/2","HTTPS","HTTP","dns","pcap",
                         "warnings","pending","reports","tokens","cost","anomalies","rate","pps"]
            return names.map { "metric." + $0 }
        case .charts: return charts.map { "chart." + $0.rawValue }
        case .operatingMode: return ["operating"]
        case .operationalPanels: return ["evidence","analysis","coverage","services"]
        case .devicesAndEvents: return ["devices","events","operations"]
        }
    }

    public mutating func move(_ id: String, beside target: String, after: Bool) {
        guard !locked, id != target, let old = blocks.firstIndex(where: { $0.id == id }),
              blocks.contains(where: { $0.id == target }) else { return }
        let block = blocks.remove(at: old)
        let position = blocks.firstIndex { $0.id == target } ?? blocks.endIndex
        blocks.insert(block, at: min(blocks.count, position + (after ? 1 : 0)))
    }
}

extension UIPreferences {
    public func defaultBoard(_ mode: UIComplexityMode, migrate: Bool = false) -> DashboardBoard {
        let sections = migrate ? dashboardSectionOrder : DashboardSectionID.defaultOrder
        let charts = migrate ? dashboardChartOrder : DashboardChartID.defaultOrder
        let simple = ["topology","chart.speed","metric.packets","metric.http","metric.tls","metric.audit",
                      "metric.clients","metric.bytes","evidence","guide"]
        let basic = Set(["packets","http","tls","rules","storage","audit"])
        var blocks: [DashboardBlock] = []
        for section in sections {
            for id in DashboardBoard.members(section, charts: charts) {
                let extra = section == .kpi && !basic.contains(String(id.dropFirst(7)))
                let hidden = (migrate && hiddenDashboardSections.contains(section)) ||
                    (extra && !(migrate && defaults.bool(forKey:"NetworkISPR.dashboardExtras"))) ||
                    ["operations","connection","analysis"].contains(id)
                blocks.append(DashboardBlock(id, hidden: mode == .simple || hidden))
            }
        }
        if mode == .simple {
            blocks = simple.map { DashboardBlock($0, hidden: false) } + blocks.filter { !simple.contains($0.id) }
        }
        return DashboardBoard(blocks: blocks)
    }

    private func boardKey(_ mode: UIComplexityMode) -> String { "NetworkISPR.board.v1." + mode.rawValue }

    public func board(_ mode: UIComplexityMode) -> DashboardBoard {
        let original = defaultBoard(mode, migrate: true)
        return validatedBoard(defaults.data(forKey: boardKey(mode)), fallback: original) ?? original
    }

    private func validatedBoard(_ data: Data?, fallback original: DashboardBoard) -> DashboardBoard? {
        guard let data,
              var saved = try? JSONDecoder().decode(DashboardBoard.self, from: data) else { return nil }
        var missing = Set(original.blocks.map(\.id))
        saved.blocks = saved.blocks.filter { missing.remove($0.id) != nil }
        guard !saved.blocks.isEmpty, saved.blocks.allSatisfy({
            DashboardBlock.widths.contains($0.width) && (0...900).contains($0.height)
        }) else { return nil }
        saved.blocks += original.blocks.filter { missing.contains($0.id) }
        return saved
    }

    public func saveBoard(_ board: DashboardBoard, mode: UIComplexityMode) {
        if let data = try? JSONEncoder().encode(board) { defaults.set(data, forKey: boardKey(mode)) }
    }
}

extension UIPreferences {
    public func boardNames(_ mode: UIComplexityMode) -> [String] {
        (defaults.dictionary(forKey: boardKey(mode) + ".saved") ?? [:]).keys.sorted()
    }

    public func storeNamedBoard(_ board: DashboardBoard?, name: String, mode: UIComplexityMode) {
        let key = boardKey(mode) + ".saved"
        var names = defaults.dictionary(forKey: key) ?? [:]
        names[name] = board.flatMap { try? JSONEncoder().encode($0) }
        defaults.set(names, forKey: key)
    }

    public func namedBoard(_ name: String, mode: UIComplexityMode) -> DashboardBoard? {
        let names = defaults.dictionary(forKey: boardKey(mode) + ".saved")
        return validatedBoard(names?[name] as? Data, fallback: defaultBoard(mode))
    }
}

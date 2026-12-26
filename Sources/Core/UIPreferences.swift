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

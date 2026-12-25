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

public struct UIPreferences {
    public static let complexityKey = "NetworkISPR.uiComplexityMode"
    public static let appearanceKey = "NetworkISPR.appearanceMode"
    public static let fontScaleKey = "NetworkISPR.fontScale"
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
}

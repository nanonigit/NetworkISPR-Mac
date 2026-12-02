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

public struct UIPreferences {
    public static let complexityKey = "NetworkISPR.uiComplexityMode"
    public static let appearanceKey = "NetworkISPR.appearanceMode"
    private let defaults: UserDefaults

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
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
}

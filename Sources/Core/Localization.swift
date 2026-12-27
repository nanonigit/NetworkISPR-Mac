import Foundation

public enum InterfaceLanguage: String, CaseIterable, Identifiable, Sendable {
    case system, japanese = "ja", english = "en"
    public var id: String { rawValue }

    /// Use autonyms for real languages, even when the surrounding UI changes language.
    public func menuName(using localization: Localization) -> String {
        switch self {
        case .system: return localization.text("システム言語に従う")
        case .japanese: return "日本語"
        case .english: return "English"
        }
    }
}

public struct LanguagePreferences {
    public static let key = "NetworkISPR.interfaceLanguage"
    private let defaults: UserDefaults
    public init(defaults: UserDefaults = .standard) { self.defaults = defaults }
    public var language: InterfaceLanguage {
        defaults.string(forKey: Self.key).flatMap(InterfaceLanguage.init(rawValue:)) ?? .system
    }
    public func setLanguage(_ language: InterfaceLanguage) { defaults.set(language.rawValue, forKey: Self.key) }
}

public struct Localization: Sendable {
    public let resolvedLanguage: InterfaceLanguage
    public var locale: Locale { Locale(identifier: resolvedLanguage.rawValue) }
    public static var current: Localization { Localization(language: LanguagePreferences().language) }

    public init(language: InterfaceLanguage, preferredLanguages: [String] = Locale.preferredLanguages) {
        if language != .system { resolvedLanguage = language; return }
        resolvedLanguage = preferredLanguages.compactMap { name -> InterfaceLanguage? in
            let code = Locale(identifier: name).language.languageCode?.identifier
            return code == "ja" ? .japanese : code == "en" ? .english : nil
        }.first ?? .english
    }

    public func text(_ key: String) -> String {
        guard let path = Self.resourceBundle.path(forResource: resolvedLanguage.rawValue, ofType: "lproj"),
              let bundle = Bundle(path: path) else { return key }
        return bundle.localizedString(forKey: key, value: key, table: nil)
    }

    public func format(_ key: String, _ arguments: String...) -> String {
        String(format: text(key), locale: locale, arguments: arguments)
    }

    static var resourceBundle: Bundle {
        // A packaged app must work after it is moved away from the SwiftPM build directory.
        if let resources = Bundle.main.resourceURL,
           let bundle = Bundle(url: resources.appendingPathComponent("NetworkISPR_NetworkISPRCore.bundle")) {
            return bundle
        }
        if let bundle = enclosingAppResources(startingAt: Bundle.main.bundleURL) { return bundle }
        return .module
    }

    static func enclosingAppResources(startingAt origin: URL) -> Bundle? {
        var location = origin.standardizedFileURL
        for _ in 0..<8 {
            if location.pathExtension == "app",
               let bundle = Bundle(url: location.appendingPathComponent("Contents/Resources/NetworkISPR_NetworkISPRCore.bundle")) {
                return bundle
            }
            let parent = location.deletingLastPathComponent()
            guard parent != location else { return nil }
            location = parent
        }
        return nil
    }

    static func catalog(for language: InterfaceLanguage) throws -> [String: String] {
        guard let url = resourceBundle.url(forResource: "Localizable", withExtension: "strings", subdirectory: nil, localization: language.rawValue),
              let values = try PropertyListSerialization.propertyList(from: Data(contentsOf: url), format: nil) as? [String: String] else {
            throw CocoaError(.fileReadCorruptFile)
        }
        return values
    }
}

extension Localization {
    // Translate generated reasons at display time. Preserve stored profiles and user notes.
    public func baselineReason(_ reason: String) -> String {
        guard resolvedLanguage == .english else { return reason }
        return reason.components(separatedBy: "、").map { part in
            if let m = part.wholeMatch(of: /サンプル件数不足（([0-9]+)\/([0-9]+)件）/) {
                return "Insufficient samples (\(m.1)/\(m.2))"
            }
            if let m = part.wholeMatch(of: /観測時間不足（([0-9]+)秒\/([0-9]+)秒）/) {
                return "Observation too short (\(m.1) s / \(m.2) s)"
            }
            if let m = part.wholeMatch(of: /通信記録の空白が観測幅の半分超（最大約([0-9]+)秒）。待機中か観測が途切れたかを確認してください/) {
                return "A gap exceeds half the observation window (about \(m.1) s). Check for idle time or interrupted collection."
            }
            return text(part)
        }.joined(separator: ", ")
    }

    public func baselineWarning(_ warning: String) -> String {
        guard resolvedLanguage == .english,
              let match = warning.wholeMatch(of: /学習不足プロファイルによる比較です（(.+)）。誤検知・見逃しの可能性があります。/) else { return warning }
        let detail = match.1 == "データ不足" ? "Insufficient data" : baselineReason(String(match.1))
        return "Limited training data (\(detail)). False positives and missed changes are possible."
    }
}

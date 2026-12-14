import Foundation

public enum InterfaceLanguage: String, CaseIterable, Identifiable, Sendable {
    case system, japanese = "ja", english = "en"
    public var id: String { rawValue }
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

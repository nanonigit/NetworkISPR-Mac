import XCTest
@testable import NetworkISPRCore

final class LocalizationTests: XCTestCase {
    func testLanguageMenuKeepsAutonymsInBothLocales() {
        for language in [InterfaceLanguage.japanese, .english] {
            let ui = Localization(language: language)
            let system = language == .japanese ? "システム言語に従う" : "Follow system language"
            XCTAssertEqual(InterfaceLanguage.allCases.map { $0.menuName(using: ui) }, [system, "日本語", "English"])
        }
    }

    func testDynamicErrorsPreserveRawArguments() {
        let ja = Localization(language: .japanese)
        let en = Localization(language: .english)
        let detail = "raw 原文 50% %@"
        let ai = AIProviderError.httpError(503, detail)
        XCTAssertEqual(ai.localizedErrorDescription(using: en), "AI provider returned HTTP 503: " + detail)
        XCTAssertEqual(ai.localizedErrorDescription(using: ja), "AIがHTTP 503を返しました: " + detail)
        XCTAssertEqual(AIProviderError.invalidResponse("Incomplete report").localizedErrorDescription(using: ja),
                       "AIの応答が不正です: レポートが未完成です。")
        XCTAssertEqual(FlowDatabaseError.openFailed(detail).localizedErrorDescription(using: ja), "SQLiteを開けませんでした: " + detail)
        XCTAssertEqual(HARCodecError.invalidJSON.localizedErrorDescription(using: ja), "HARのJSONが不正です。")
        XCTAssertEqual(ExternalMCPError.toolNotAllowed(server: "S", tool: "T").localizedErrorDescription(using: ja),
                       "ツール「T」はサーバー「S」の許可リストにありません。")
        XCTAssertEqual(HTTPTransportError.invalidURL(detail).localizedErrorDescription(using: ja), "URLが不正です: " + detail)
        XCTAssertEqual(ActiveScanError.outOfScope(host: detail).localizedErrorDescription(using: en),
                       "Target host '" + detail + "' is outside the approved scan scope.")
    }

    func testDynamicEvidenceLabelsKeepOriginalValues() {
        let key = "検出指標: %@"
        let raw = "ID-42 / 原文"
        XCTAssertEqual(Localization(language: .english).format(key, raw), "Indicators: " + raw)
        XCTAssertEqual(Localization(language: .japanese).format(key, raw), "検出指標: " + raw)
    }

    func testFaultControlsUseBothLanguagesWithoutChangingWireModes() {
        let ja = Localization(language: .japanese)
        let en = Localization(language: .english)
        for key in ProxyFaultMode.allCases.map({ $0.rawValue }) + ["Fault & QUIC", "Disable all faults now", "Save and apply to proxy"] {
            XCTAssertNotEqual(ja.text(key), en.text(key), key)
        }
        XCTAssertEqual(en.text(ProxyFaultMode.resetConnection.rawValue), "Terminate flow")
    }

    func testQUICCapabilitiesExplainUnsupportedOperationsInBothLanguages() {
        let ja = Localization(language: .japanese)
        let en = Localization(language: .english)
        for item in QUICCapabilityMatrix.items {
            for key in [item.feature, item.status, item.limitation] {
                XCTAssertNotEqual(ja.text(key), en.text(key), key)
            }
        }
        let unsupported = QUICCapabilityMatrix.items.filter { $0.status == "Not supported" }
        XCTAssertTrue(unsupported.contains { $0.feature.contains("HTTP/3") })
        XCTAssertTrue(unsupported.contains { $0.feature.contains("UDP/443") })
    }

    func testPolicyErrorsExplainRecoveryInBothLanguages() {
        let ja = Localization(language: .japanese)
        let en = Localization(language: .english)
        let auth = SecurityPolicyError.administratorAuthorizationRequired
        XCTAssertTrue(auth.localizedErrorDescription(using: ja).contains("管理者として認証"))
        XCTAssertTrue(auth.localizedErrorDescription(using: en).contains("authenticate as an administrator"))
        let read = SecurityPolicyError.configurationUnreadable
        XCTAssertTrue(read.localizedErrorDescription(using: ja).contains("ヘルパー"))
        XCTAssertTrue(read.localizedErrorDescription(using: en).contains("helper"))
    }

    func testBareHelperFindsEnclosingAppResourcesAfterRelocation() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let app = directory.appendingPathComponent("Moved App.app")
        let resources = app.appendingPathComponent("Contents/Resources")
        let helperDirectory = app.appendingPathComponent("Contents/Library/LaunchServices")
        try FileManager.default.createDirectory(at: resources, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: helperDirectory, withIntermediateDirectories: true)
        let expected = resources.appendingPathComponent("NetworkISPR_NetworkISPRCore.bundle")
        try FileManager.default.copyItem(at: Localization.resourceBundle.bundleURL, to: expected)
        let bundle = try XCTUnwrap(Localization.enclosingAppResources(startingAt: helperDirectory))
        XCTAssertEqual(bundle.bundleURL.standardizedFileURL, expected.standardizedFileURL)
        XCTAssertNotNil(bundle.path(forResource: "en", ofType: "lproj"))
        let nestedMCP = app.appendingPathComponent("Contents/Helpers/NetworkISPRMCP.app", isDirectory: true)
        try FileManager.default.createDirectory(at: nestedMCP, withIntermediateDirectories: true)
        let nestedResources = try XCTUnwrap(Localization.enclosingAppResources(startingAt: nestedMCP))
        XCTAssertEqual(nestedResources.bundleURL.standardizedFileURL, expected.standardizedFileURL)
        XCTAssertNil(Localization.enclosingAppResources(startingAt: directory))
    }

    func testExplicitLanguageOverridesSystemPreference() {
        XCTAssertEqual(Localization(language: .english, preferredLanguages: ["ja-JP"]).text("再検出"), "Refresh")
        XCTAssertEqual(Localization(language: .japanese, preferredLanguages: ["en-US"]).text("再検出"), "再検出")
    }

    func testSystemLanguageUsesFirstSupportedLanguageAndEnglishFallback() {
        XCTAssertEqual(Localization(language: .system, preferredLanguages: ["fr", "ja-JP"]).resolvedLanguage, .japanese)
        XCTAssertEqual(Localization(language: .system, preferredLanguages: ["en-GB", "ja"]).resolvedLanguage, .english)
        XCTAssertEqual(Localization(language: .system, preferredLanguages: ["fr"]).resolvedLanguage, .english)
    }

    func testFormattingRetainsObservationArguments() {
        XCTAssertEqual(Localization(language: .english).format("USB回線候補: %@", "en27"), "USB candidates: en27")
        XCTAssertEqual(Localization(language: .japanese).format("USB回線候補: %@", "en27"), "USB回線候補: en27")
    }

    func testUnknownTextIsNotTranslatedAsTrafficContent() {
        XCTAssertEqual(Localization(language: .english).text("device.example.test"), "device.example.test")
    }

    func testPreferencePersistsWithoutChangingSystemLanguages() throws {
        let name = "NetworkISPRLocalizationTest-" + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        let store = LanguagePreferences(defaults: defaults)
        XCTAssertEqual(store.language, .system)
        store.setLanguage(.english)
        XCTAssertEqual(LanguagePreferences(defaults: defaults).language, .english)
        XCTAssertNil(defaults.persistentDomain(forName: name)?["AppleLanguages"])
        defaults.set("unsupported", forKey: LanguagePreferences.key)
        XCTAssertEqual(store.language, .system)
    }

    func testJapaneseAndEnglishCatalogsHaveMatchingNonemptyKeysAndPlaceholders() throws {
        let english = try Localization.catalog(for: .english)
        let japanese = try Localization.catalog(for: .japanese)
        XCTAssertGreaterThan(english.count, 100)
        XCTAssertEqual(Set(english.keys), Set(japanese.keys))
        for key in english.keys {
            let en = try XCTUnwrap(english[key])
            let ja = try XCTUnwrap(japanese[key])
            XCTAssertFalse(en.isEmpty, key)
            XCTAssertFalse(ja.isEmpty, key)
            for placeholder in ["%@", "%lld"] {
                XCTAssertEqual(en.components(separatedBy: placeholder).count,
                               ja.components(separatedBy: placeholder).count, key)
            }
        }
    }
}

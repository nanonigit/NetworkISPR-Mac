import SwiftUI
import AppKit
import NetworkISPRCore

@main
struct NetworkISPRApp: App {
    @NSApplicationDelegateAdaptor(ApplicationDelegate.self) private var delegate
    @State private var model: AppModel

    init() {
        RuntimeStorage.preflight()
        let arguments = Array(CommandLine.arguments.dropFirst())
        #if NETWORKISPR_PERSONAL_PINNED
        if arguments == ["--policy-verify-live"] {
            do {
                try HelperRegistration.verifyInstalledConnection()
                print("ServiceManagement and app policy XPC verified.")
                exit(0)
            } catch {
                FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
                exit(78)
            }
        }
        if arguments.first == "--prepare-helper-update" {
            guard arguments == ["--prepare-helper-update", "--confirm"] else { exit(64) }
            Task.detached {
                do {
                    try await HelperRegistration.prepareInstalledUpdate()
                    print("Helper unregistered. Register the replacement before using protected operations.")
                    exit(0)
                } catch {
                    FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
                    exit(78)
                }
            }
            dispatchMain()
        }
        #endif
        _model = State(initialValue: AppModel.shared)
        if arguments.first?.hasPrefix("--policy-") == true {
            do {
                print(try PolicyMigration.run(arguments))
                exit(0)
            } catch {
                FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
                exit(78)
            }
        }
        if CommandLine.arguments.contains("--helper-preflight") {
            do {
                _ = try HelperTrustConfiguration.currentApp()
                print("Peer signing prerequisite passed; helper registration and notarization remain separate checks.")
            } catch {
                FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
                exit(78)
            }
            exit(0)
        }
        if CommandLine.arguments.contains("--diagnostics") {
            do {
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                print(String(decoding: try encoder.encode(NetworkDiscovery.snapshot()), as: UTF8.self))
                print("libpcap: \(CaptureEngine.libraryVersion)")
            } catch {
                FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
                exit(1)
            }
            exit(0)
        }
    }

    var body: some Scene {
        Window("NetworkISPR Mac", id: "main") {
            RootView(model: model)
                .frame(minWidth: 960, minHeight: 680)
                .environment(\.locale, model.localization.locale)
                .id(model.language)
        }
        .defaultSize(width: 1160, height: 800)
        .windowToolbarStyle(.unifiedCompact)
        .commands {
            CommandGroup(after: .newItem) {
                Button(model.localization.text("PCAPを開く…")) { model.choosePCAP() }
                    .keyboardShortcut("o")
                    .disabled(model.capture.isRunning || model.isBusy)
            }
            CommandMenu(model.localization.resolvedLanguage == .japanese ? "解析" : "Analysis") {
                let ja = model.localization.resolvedLanguage == .japanese
                Button(ja ? "解析開始" : "Start analysis") { Task { await model.start() } }
                    .keyboardShortcut("r", modifiers: [.command, .option])
                    .disabled(!model.canStartAnalysis || model.destination != .dashboard)
                Button(ja ? "解析停止" : "Stop analysis") { Task { await model.stopAnalysis() } }
                    .keyboardShortcut(".")
                    .disabled(!model.analysisRunning || model.stoppingAll)
                Button(ja ? "緊急停止" : "Emergency stop") { Task { await model.emergencyStop() } }
                    .keyboardShortcut(".", modifiers: [.command, .shift])
                    .disabled(model.stoppingAll)
                Divider()
                Button(String(ja ? "更新" : "Refresh")) {
                    Task { await model.refresh(); await model.refreshFlows(); model.dashboardRefresh += 1 }
                }.keyboardShortcut("r")
                Button(ja ? "HTTP検索" : "Find HTTP flows") {
                    model.requestSearch = true
                    model.destination = .flows
                }.keyboardShortcut("f")
                Button(ja ? "期間・端末フィルター" : "Range and client filters") {
                    model.requestFilters = true
                    model.destination = .dashboard
                }.keyboardShortcut("f", modifiers: [.command, .option])
                Button(ja ? "HAR出力…" : "Export HAR…") { model.exportHAR() }
                    .keyboardShortcut("e", modifiers: [.command, .shift])
                    .disabled(model.destination != .flows || model.flows.isEmpty)
                Divider()
                ForEach(Array(model.visibleDestinations.prefix(9).enumerated()), id: \.element.id) { index, item in
                    Button(model.localization.text(item.rawValue)) { model.destination = item }
                        .keyboardShortcut(KeyEquivalent(Character(String(index + 1))))
                }
            }
            CommandGroup(after: .toolbar) {
                Divider()
                Button(model.localization.text("文字を大きく")) {
                    model.increaseFontScale()
                }
                .keyboardShortcut("+", modifiers: .command)
                .disabled(model.fontScale >= UIPreferences.maxFontScale)

                Button(model.localization.text("文字を小さく")) {
                    model.decreaseFontScale()
                }
                .keyboardShortcut("-", modifiers: .command)
                .disabled(model.fontScale <= UIPreferences.minFontScale)

                Button(model.localization.text("標準サイズ (100%)")) {
                    model.resetFontScale()
                }
                .keyboardShortcut("0", modifiers: .command)
                .disabled(abs(model.fontScale - UIPreferences.defaultFontScale) < 0.005)
            }
        }
        Settings {
            AppSettingsView(model: model)
                .environment(\.locale, model.localization.locale)
                .environment(\.isprFontScale, model.fontScale)
                .preferredColorScheme(model.preferredColorScheme)
                .id(model.language)
        }
    }
}

struct AppSettingsView: View {
    @Bindable var model: AppModel

    var body: some View {
        TabView {
            AppearanceAndFontSettingsView(model: model)
                .tabItem {
                    Label(model.localization.text("外観・フォント"), systemImage: "textformat.size")
                }

            LanguageSettingsView(model: model)
                .tabItem {
                    Label(model.localization.text("言語"), systemImage: "globe")
                }
        }
        .frame(width: 560, height: 470)
    }
}

struct AppearanceAndFontSettingsView: View {
    @Bindable var model: AppModel

    private func presetTitle(_ preset: FontScalePreset) -> String {
        switch preset {
        case .small: return model.localization.text("小 (85%)")
        case .standard: return model.localization.text("標準 (100%)")
        case .large: return model.localization.text("大 (115%)")
        case .extraLarge: return model.localization.text("特大 (130%)")
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                GroupBox(model.localization.text("外観")) {
                    HStack {
                        Picker(model.localization.text("外観"), selection: $model.appearanceMode) {
                            Text(LocalizedStringKey("システム外観")).tag(AppAppearanceMode.system)
                            Text(LocalizedStringKey("ライトモード")).tag(AppAppearanceMode.light)
                            Text(LocalizedStringKey("ダークモード")).tag(AppAppearanceMode.dark)
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                    }
                    .padding(8)
                }

                GroupBox(model.localization.text("フォントサイズ")) {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack(spacing: 8) {
                            ForEach(FontScalePreset.allCases) { preset in
                                let isSelected = abs(model.fontScale - preset.scale) < 0.005
                                if isSelected {
                                    Button(presetTitle(preset)) {
                                        model.fontScale = preset.scale
                                    }
                                    .isprProminentButton()
                                } else {
                                    Button(presetTitle(preset)) {
                                        model.fontScale = preset.scale
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                            Spacer()
                            Button(model.localization.text("デフォルトに戻す")) {
                                model.resetFontScale()
                            }
                            .buttonStyle(.bordered)
                            .disabled(abs(model.fontScale - UIPreferences.defaultFontScale) < 0.005)
                        }

                        HStack(spacing: 12) {
                            Text(model.localization.text("カスタム倍率"))
                                .isprFont(.callout)
                                .foregroundStyle(.secondary)
                            Slider(
                                value: $model.fontScale,
                                in: UIPreferences.minFontScale...UIPreferences.maxFontScale,
                                step: UIPreferences.fontScaleStep
                            )
                            Text("\(model.fontScalePercentage)%")
                                .isprFont(.callout, weight: .semibold, monospacedDigit: true)
                                .frame(width: 48, alignment: .trailing)
                        }

                        Text(model.localization.text("変更は再起動不要で全画面に即時反映されます。"))
                            .isprFont(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(8)
                }

                GroupBox(model.localization.text("表示プレビュー")) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(model.localization.text("画面タイトルのプレビュー"))
                            .isprFont(.title3, weight: .bold)
                        Text(model.localization.text("セクション見出し"))
                            .isprFont(.headline)
                        Text(model.localization.text("本文テキストやテーブル・設定項目の読みやすさをリアルタイムで確認できます。"))
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        HStack(spacing: 10) {
                            ISPRStatusBadge(
                                label: model.localization.text("稼働中"),
                                status: .active
                            )
                            Text(verbatim: "GET /api/system/traffic-tls -> 200 OK")
                                .font(.system(size: 12 * model.fontScale, design: .monospaced))
                                .foregroundStyle(.primary)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color.secondary.opacity(0.12), in: RoundedRectangle(cornerRadius: 6))
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
                    .font(.system(size: 13 * model.fontScale))
                    .environment(\.isprFontScale, model.fontScale)
                }
            }
            .padding(20)
        }
    }
}

struct LanguageSettingsView: View {
    @Bindable var model: AppModel
    var body: some View {
        Form {
            Picker(model.localization.text("言語"), selection: $model.language) {
                Text(model.localization.text("システムに合わせる")).tag(InterfaceLanguage.system)
                Text("日本語").tag(InterfaceLanguage.japanese)
                Text("English").tag(InterfaceLanguage.english)
            }
            Text(model.localization.text("変更はすぐに反映され、次回起動時も保持されます。"))
                .isprFont(.callout).foregroundStyle(.secondary)
        }
        .formStyle(.grouped)
        .padding()
    }
}

@MainActor
final class ApplicationDelegate: NSObject, NSApplicationDelegate {
    func application(_ application: NSApplication, open urls: [URL]) {
        guard let url = urls.first, url.isFileURL else { return }
        Task { await AppModel.shared.loadPCAP(url) }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        if let url = Bundle.main.url(forResource: "AppIcon", withExtension: "icns"),
           let icon = NSImage(contentsOf: url) {
            icon.isTemplate = false
            NSApp.applicationIconImage = icon
            NSApp.dockTile.display()
        } else {
            NSLog("NetworkISPR: packaged AppIcon.icns could not be loaded")
        }
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        Task {
            await AppModel.shared.externalClient.disconnect()
            await AppModel.shared.stop()
            sender.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }
}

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
        }
        Settings {
            LanguageSettingsView(model: model)
                .environment(\.locale, model.localization.locale)
                .id(model.language)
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
                .font(.callout).foregroundStyle(.secondary)
        }
        .formStyle(.grouped)
        .padding()
        .frame(width: 470, height: 170)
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

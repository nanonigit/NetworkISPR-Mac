import SwiftUI
import AppKit
import NetworkISPRCore

@main
struct NetworkISPRApp: App {
    @NSApplicationDelegateAdaptor(ApplicationDelegate.self) private var delegate
    @State private var model = AppModel.shared

    init() {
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
        }
        .defaultSize(width: 1160, height: 800)
        .commands {
            CommandGroup(after: .newItem) {
                Button("PCAPを開く…") { model.choosePCAP() }
                    .keyboardShortcut("o")
                    .disabled(model.capture.isRunning || model.isBusy)
            }
        }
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
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        Task {
            await AppModel.shared.stop()
            sender.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }
}

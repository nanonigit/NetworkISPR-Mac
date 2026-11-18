import Foundation
import SwiftUI
import Observation
import AppKit
import UniformTypeIdentifiers
import NetworkISPRCore

enum Destination: String, CaseIterable, Identifiable {
    case dashboard = "Dashboard"
    case setup = "Setup Wizard"
    case interfaces = "Interfaces"
    case packets = "Packets"
    case development = "Development Status"
    var id: String { rawValue }
    var symbol: String {
        switch self {
        case .dashboard: "square.grid.2x2"
        case .setup: "checklist"
        case .interfaces: "network"
        case .packets: "waveform.path"
        case .development: "hammer"
        }
    }
}

enum OperatingMode: String, CaseIterable, Identifiable {
    case gateway = "Gateway Only", capture = "Capture", intercept = "Intercept"
    var id: String { rawValue }
}

struct PacketRow: Identifiable {
    var id: Int { packet.number }
    let packet: CapturedPacket
    let summary: PacketSummary
    init(_ packet: CapturedPacket) { self.packet = packet; summary = packet.summary }
    var source: String { summary.source + (summary.sourcePort.map { ":\($0)" } ?? "") }
    var destination: String { summary.destination + (summary.destinationPort.map { ":\($0)" } ?? "") }
}

@Observable @MainActor
final class AppModel {
    static let shared = AppModel()
    var language = LanguagePreferences().language {
        didSet { LanguagePreferences().setLanguage(language) }
    }
    var localization: Localization { Localization(language: language) }
    var destination: Destination? = .dashboard
    var snapshot: NetworkSnapshot?
    var capture = CaptureStatus()
    var helperRegistrationStatus: HelperRegistrationStatus?
    var rows: [PacketRow] = []
    var selectedInterface = ""
    var mode: OperatingMode = .capture
    var authorized = false
    var isBusy = false
    var isRefreshing = false
    private var isChoosingFile = false
    var errorMessage: String?
    private var importHasMore = false
    var importMessage: String? {
        importHasMore ? localization.text("表示上限（2000件または32 MiB）まで読み込みました。残りのパケットがあります。") : nil
    }
    var importedFile: URL?
    var revision = 0
    var wizardStep = 0
    var sharingUserConfirmed = false
    var clientUserConfirmed = false
    var filter = ""
    var selectedUplink = ""
    var uplinkEvidence: UplinkProbeEvidence?
    var uplinkError: String?
    var isProbingUplink = false
    private var uplinkTask: Task<Void, Never>?
    private var observationTime = Date()
    private let engine = CaptureService()
    private var lastPreviewNumber: Int?

    var currentUplinkEvidence: UplinkProbeEvidence? {
        guard let evidence = uplinkEvidence, let snapshot,
              evidence.isCurrent(in: snapshot, at: observationTime) else { return nil }
        return evidence
    }

    func verifyUplink() {
        guard !isProbingUplink, !selectedUplink.isEmpty else { return }
        isProbingUplink = true
        uplinkError = nil
        uplinkEvidence = nil
        let name = selectedUplink
        uplinkTask = Task {
            defer { isProbingUplink = false; uplinkTask = nil }
            do {
                let evidence = try await UplinkProbe.verify(interfaceName: name)
                try Task.checkCancellation()
                uplinkEvidence = evidence
                await refresh()
                observationTime = Date()
            } catch is CancellationError {
                uplinkError = localization.text("USBの疎通試験をキャンセルしました。")
            } catch { uplinkError = error.localizedDescription }
        }
    }

    func cancelUplinkProbe() { uplinkTask?.cancel() }

    var visibleRows: [PacketRow] {
        guard !filter.isEmpty else { return rows }
        return rows.filter {
            "\($0.source) \($0.destination) \($0.summary.protocolName) \($0.id)"
                .localizedCaseInsensitiveContains(filter)
        }
    }

    var saveDirectory: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("NetworkISPR Mac/Captures", isDirectory: true)
    }

    func refresh() async {
        guard !isRefreshing else { return }
        isRefreshing = true
        defer { isRefreshing = false }
        helperRegistrationStatus = HelperRegistrationStatus.read()
        do {
            snapshot = try await Task.detached(priority: .utility) { try NetworkDiscovery.snapshot() }.value
            if !(snapshot?.iPhoneCandidates.contains { $0.name == selectedUplink } ?? false) {
                selectedUplink = ""
            }
            if !capture.isRunning, !((snapshot?.interfaces ?? []).contains { $0.name == selectedInterface }) {
                selectedInterface = ""
                authorized = false
            }
        } catch { errorMessage = error.localizedDescription }
    }

    func poll() async {
        observationTime = Date()
        let previous = capture
        capture = await engine.status()
        if capture.isRunning || previous.isRunning || capture.packetCount != previous.packetCount {
            if capture.preview.last?.number != lastPreviewNumber {
                rows = capture.preview.map(PacketRow.init)
                lastPreviewNumber = capture.preview.last?.number
            }
        }
        if capture.failure != previous.failure, let failure = capture.failure { errorMessage = failure }
    }

    func start() async {
        guard !isBusy, !capture.isRunning else { return }
        guard mode == .capture else {
            errorMessage = localization.text(mode == .gateway
                ? "共有の自動検証は実装中です。Setup Wizardから設定手順を確認してください。"
                : "透過プロキシとpfの適用はPhase 2で実装します。現在はCaptureのみ利用できます。")
            return
        }
        isBusy = true
        defer { isBusy = false }
        do {
            try await engine.start(interface: selectedInterface, directory: saveDirectory, authorized: authorized)
            importedFile = nil
            importHasMore = false
            lastPreviewNumber = nil
            rows = []
            revision += 1
            destination = .packets
            await poll()
        } catch { errorMessage = error.localizedDescription }
    }

    func stop() async {
        let activeProbe = uplinkTask
        activeProbe?.cancel()
        await activeProbe?.value
        do { try await engine.stop() }
        catch { errorMessage = localization.format("保存終了エラー: %@", error.localizedDescription) }
        await poll()
    }

    func choosePCAP() {
        guard !capture.isRunning, !isBusy, !isChoosingFile, let window = NSApp.keyWindow else { return }
        let panel = NSOpenPanel()
        panel.title = localization.text("classic PCAPを開く")
        panel.allowedContentTypes = [.data]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.directoryURL = importedFile?.deletingLastPathComponent()
        isChoosingFile = true
        Task {
            defer { isChoosingFile = false }
            guard await panel.beginSheetModal(for: window) == .OK, let url = panel.url else { return }
            await loadPCAP(url)
        }
    }

    func loadPCAP(_ url: URL) async {
        guard !capture.isRunning, !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            let result = try await Task.detached(priority: .userInitiated) { try PCAPReader.read(url: url) }.value
            rows = result.packets.map(PacketRow.init)
            importedFile = url
            importHasMore = result.hasMore
            revision += 1
            destination = .packets
        } catch { errorMessage = error.localizedDescription }
    }

    func openSystemSettings() {
        let url = URL(fileURLWithPath: "/System/Applications/System Settings.app")
        NSWorkspace.shared.open(url)
    }

    func revealCapture() {
        guard let url = capture.files.last else { return }
        NSWorkspace.shared.activateFileViewerSelecting([url])
    }
}

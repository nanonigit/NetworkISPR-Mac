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
    case flows = "HTTP Flows"
    case rules = "Traffic Rules"
    case securityTools = "Security Tools"
    case security = "Security Settings"
    case aiBaseline = "AI & Baseline"
    case mcpAgent = "MCP & Agent"
    case development = "Development Status"
    var id: String { rawValue }
    var symbol: String {
        switch self {
        case .dashboard: "square.grid.2x2"
        case .setup: "checklist"
        case .interfaces: "network"
        case .packets: "waveform.path"
        case .flows: "globe"
        case .rules: "slider.horizontal.3"
        case .securityTools: "shield.lefthalf.filled"
        case .security: "lock.shield"
        case .aiBaseline: "sparkles"
        case .mcpAgent: "cpu"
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

struct PendingApprovalShortcut: Equatable {
    let operation: SecurityOperation
    let scope: String
}

@Observable @MainActor
final class AppModel {
    static let shared = AppModel()
    var language = LanguagePreferences().language {
        didSet { LanguagePreferences().setLanguage(language) }
    }
    var uiMode = UIPreferences().complexityMode {
        didSet {
            UIPreferences().setComplexityMode(uiMode)
            if let current = destination, !visibleDestinations.contains(current) {
                destination = .dashboard
            }
        }
    }
    var appearanceMode = UIPreferences().appearanceMode {
        didSet {
            UIPreferences().setAppearanceMode(appearanceMode)
            applyWindowAppearance()
        }
    }
    var fontScale: Double = UIPreferences().fontScale {
        didSet {
            let clamped = UIPreferences.clampedFontScale(fontScale)
            if clamped != fontScale {
                fontScale = clamped
                return
            }
            UIPreferences().setFontScale(clamped)
        }
    }
    var fontScalePercentage: Int {
        Int((fontScale * 100).rounded())
    }
    var mappedDynamicTypeSize: DynamicTypeSize {
        switch fontScale {
        case ..<0.85: return .xSmall
        case ..<0.95: return .small
        case ..<1.05: return .medium
        case ..<1.15: return .large
        case ..<1.25: return .xLarge
        case ..<1.35: return .xxLarge
        default: return .xxxLarge
        }
    }

    func increaseFontScale() {
        fontScale = UIPreferences.clampedFontScale(fontScale + UIPreferences.fontScaleStep)
    }

    func decreaseFontScale() {
        fontScale = UIPreferences.clampedFontScale(fontScale - UIPreferences.fontScaleStep)
    }

    func resetFontScale() {
        fontScale = UIPreferences.defaultFontScale
    }

    var preferredColorScheme: ColorScheme? {
        switch appearanceMode {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }

    /// UAT-03: Keep AppKit window titlebar/toolbar synchronized when switching between Dark/Light/System.
    func applyWindowAppearance() {
        switch appearanceMode {
        case .system:
            NSApp?.appearance = nil
        case .light:
            NSApp?.appearance = NSAppearance(named: .aqua)
        case .dark:
            NSApp?.appearance = NSAppearance(named: .darkAqua)
        }
    }

    // UAT-04 & UAT-07: Actionable error recovery shortcuts
    var pendingApprovalShortcut: PendingApprovalShortcut?
    var pendingSecuritySettingsPrefill: PendingApprovalShortcut?
    var suggestedRetryPort: Int?

    func clearActionableError() {
        errorMessage = nil
        pendingApprovalShortcut = nil
        suggestedRetryPort = nil
    }

    func presentError(_ error: Error) {
        pendingApprovalShortcut = nil
        suggestedRetryPort = nil
        if let policyError = error as? SecurityPolicyError {
            switch policyError {
            case .approvalRequired(let operation, let scope):
                pendingApprovalShortcut = PendingApprovalShortcut(operation: operation, scope: scope)
                let opTitle = localization.text(operation.localizedTitleKey)
                let base = policyError.localizedErrorDescription(using: localization)
                let label = localization.resolvedLanguage == .japanese
                    ? "必要な操作: \(opTitle)\n対象範囲: \(scope)"
                    : "Required operation: \(opTitle)\nTarget scope: \(scope)"
                errorMessage = "\(base)\n\n\(label)"
            case .operationDenied(let operation, let scope):
                let opTitle = localization.text(operation.localizedTitleKey)
                let base = policyError.localizedErrorDescription(using: localization)
                let label = localization.resolvedLanguage == .japanese
                    ? "拒否された操作: \(opTitle)\n対象範囲: \(scope)"
                    : "Denied operation: \(opTitle)\nTarget scope: \(scope)"
                errorMessage = "\(base)\n\n\(label)"
            default:
                errorMessage = policyError.localizedErrorDescription(using: localization)
            }
            return
        }
        if let proxyError = error as? MitmproxyError {
            if case .portInUse(_, _, let suggested) = proxyError {
                suggestedRetryPort = suggested
            }
            errorMessage = proxyError.localizedErrorDescription(using: localization)
            return
        }
        errorMessage = error.localizedDescription
    }

    func openApprovalPrefill() {
        guard let shortcut = pendingApprovalShortcut else { return }
        pendingSecuritySettingsPrefill = shortcut
        clearActionableError()
        destination = .security
    }

    func retryProxyWithSuggestedPort() {
        guard let port = suggestedRetryPort else { return }
        proxyListenPort = port
        clearActionableError()
        Task { await startProxy() }
    }
    var visibleDestinations: [Destination] {
        switch uiMode {
        case .simple:
            return [.dashboard, .setup, .flows, .security, .aiBaseline, .packets]
        case .advanced:
            return Destination.allCases
        }
    }
    var localization: Localization { Localization(language: language) }
    var destination: Destination? = .dashboard
    @ObservationIgnored private var latestNetwork: NetworkSnapshot?
    private(set) var networkObservedAt: Date?
    var snapshot: NetworkSnapshot? {
        access(keyPath: \.snapshot)
        return latestNetwork
    }

    private func publishNetwork(_ observed: NetworkSnapshot) {
        if latestNetwork?.hasSameNetwork(as: observed) == true {
            latestNetwork = observed
        } else {
            withMutation(keyPath: \.snapshot) { latestNetwork = observed }
        }
        networkObservedAt = observed.observedAt
    }
    var capture = CaptureStatus()
    var helperRegistrationStatus: HelperRegistrationStatus?
    var rows: [PacketRow] = []
    var selectedInterface = "" {
        didSet {
            if selectedInterface != suggestedBridge { suggestedBridge = nil }
        }
    }
    var captureClientIPv4 = "" {
        didSet {
            guard oldValue != captureClientIPv4 else { return }
            clientUserConfirmed = false
            dhcpConfirmed = false
            authorized = false
            if selectedInterface == suggestedBridge { selectedInterface = "" }
            suggestedBridge = nil
            suggestCaptureBridge()
        }
    }
    private var suggestedBridge: String?
    var dhcpConfirmed = false
    var observedBridge: String? {
        guard let status = sharingObservation, !status.hostAccessPoints.isEmpty,
              let bridge = snapshot?.clientBridge(captureClientIPv4),
              status.activeBridges.contains(bridge) else { return nil }
        return bridge
    }

    var sharingDetected: Bool {
        guard let status = sharingObservation, !status.hostAccessPoints.isEmpty else { return false }
        return snapshot?.bridgeCandidates.contains {
            status.activeBridges.contains($0.name) && $0.hasUsableAddress && $0.ipv4Masks?.isEmpty == false
        } == true
    }

    private func suggestCaptureBridge() {
        guard !selectedUplink.isEmpty, !capture.isRunning, !isBusy, !authorized, selectedInterface.isEmpty,
              let bridge = observedBridge else { return }
        suggestedBridge = bridge
        selectedInterface = bridge
    }
    private var preferredMode = UIPreferences().operatingModeName.flatMap(OperatingMode.init(rawValue:)) ?? .capture
    var mode: OperatingMode {
        get { preferredMode }
        set {
            guard !analysisRunning, !isBusy, !stoppingAll, !isStoppingProxy else { return }
            preferredMode = newValue
            UIPreferences().operatingModeName = newValue.rawValue
        }
    }
    var pcapLimitMode: PCAPStorageLimitMode = .stopAtLimit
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
    var wizardStep = UIPreferences().setupStep {
        didSet { UIPreferences().setupStep = wizardStep }
    }
    var sharingUserConfirmed = false {
        didSet {
            if !sharingUserConfirmed {
                clientUserConfirmed = false
                dhcpConfirmed = false
            }
        }
    }
    var clientUserConfirmed = false
    var filter = ""
    var selectedUplink = "" {
        didSet {
            guard selectedUplink != oldValue else { return }
            authorized = false
            dhcpRetryMessage = nil
            pendingSharingCheck = selectedUplink.isEmpty ? nil : selectedUplink
            sharingObservation = nil
            sharingUserConfirmed = false
            uplinkEvidence = nil
            uplinkError = nil
            uplinkTask?.cancel()
        }
    }
    private(set) var uplinkEvidence: UplinkProbeEvidence?
    var uplinkError: String?
    var isProbingUplink = false
    private var uplinkTask: Task<Void, Never>?
    private var observationTime = Date()
    private let securityPolicy: SecurityPolicyEngine
    private let trafficRuleStore: TrafficRuleStore
    private let baselineStore: DeviceBaselineStore
    private var persistedTrafficRules = TrafficRuleSet()
    private var persistedBaselineProfiles: [DeviceBaselineProfile] = []
    private var trafficRuleSaveTask: Task<Void, Never>?
    private var baselineSaveTask: Task<Void, Never>?
    private let pcapAnalysisService: PCAPAnalysisService
    private let engine: CaptureService
    private var lastPreviewNumber: Int?

    // MARK: - Phase 2: HTTP Flows, SQLite & mitmproxy
    var flows: [HTTPFlow] = []
    /// UAT-13: Unfiltered recent flows for Dashboard & TLS Pinning aggregation, isolated from HTTPFlowsView search filters.
    var allFlows: [HTTPFlow] = []
    var flowDBStats: FlowDatabaseStats?
    private var isRefreshingFlows = false
    private var proxyFlowPollTicks = 0
    var proxyStatus = ProxyStatus(binaryPath: MitmproxyBinaryLocator.locate())
    var proxyMode: ProxyMode = .regular
    var proxyListenHost = "127.0.0.1"
    var proxyListenPort = 8080
    var flowSearchText = ""
    var flowWebSocketOnly = false
    var flowDecryptedOnly = false
    var maskSensitiveOnExport = true
    var trafficRules: TrafficRuleSet = TrafficRuleSet.load(
        from: ProxyCAManager.defaultConfigDirectory().appendingPathComponent("rules.json")
    )
    private var flowDatabase: FlowDatabase?
    private var flowDatabaseOpening: Task<FlowDatabase, Error>?
    private let flowStorageAtLaunch: Task<FlowStorageConfiguration, Error>
    private var mitmproxyService: MitmproxyService?
    private var proxyStartRequest: UUID?
    private(set) var isStoppingProxy = false
    var isStartingProxy: Bool { proxyStartRequest != nil }
    var proxyStatusTitle: String {
        if isStoppingProxy { return "プロキシ停止処理中" }
        if isStartingProxy { return "プロキシ起動処理中" }
        return proxyStatus.isRunning ? "HTTPプロキシ稼働中" : "HTTPプロキシ停止中"
    }

    // MARK: - Phase 4 & 7: Repeater, Intruder & Active Scanner
    var inspectedFlowID: String?
    var replayReceipts: [ReplayReceipt] = []

    func loadToolHistory() async {
        await refreshFlows()
        do {
            if let flowDatabase { replayReceipts = try await flowDatabase.replayReceipts() }
        } catch { errorMessage = error.localizedDescription }
    }

    var repeaterHistory: [RepeaterHistoryEntry] = []
    private let repeaterService: RepeaterService
    private let intruderService: IntruderService
    private let activeScannerService: ActiveScannerService

    func sendRepeater(_ request: HTTPExecutionRequest) async -> RepeaterHistoryEntry {
        let entry = await repeaterService.send(request)
        repeaterHistory = await repeaterService.history()
        do {
            let (db, _) = try await ensureFlowServices()
            try await db.recordReplay(entry)
            replayReceipts = try await db.replayReceipts()
        } catch { errorMessage = error.localizedDescription }
        return entry
    }

    func runIntruder(_ config: IntruderConfig) async throws -> [IntruderResultEntry] {
        try await intruderService.run(config: config)
    }

    func stopIntruder() async {
        await intruderService.emergencyStop()
    }

    func runActiveScan(targetURL: String, config: ActiveScanConfig) async throws -> ActiveScanSummary {
        return try await activeScannerService.scan(targetURL: targetURL, config: config)
    }

    func stopActiveScan() async {
        await activeScannerService.emergencyStop()
    }

    func disableAllFaultSimulations() {
        let previousSave = trafficRuleSaveTask
        trafficRuleSaveTask = Task {
            await previousSave?.value
            do {
                let rules = try await trafficRuleStore.disableAllFaults()
                persistedTrafficRules = rules
                trafficRules = rules
            } catch is SecureJSONFileError {
                if let mitmproxyService { await mitmproxyService.stop() }
                errorMessage = localization.text("Traffic rule data is unreadable. The proxy was stopped and the file was preserved.")
            } catch let error as SecurityPolicyError {
                if let mitmproxyService { await mitmproxyService.stop() }
                errorMessage = error.localizedErrorDescription(using: localization)
            } catch {
                if let mitmproxyService { await mitmproxyService.stop() }
                errorMessage = error.localizedDescription
            }
        }
    }

    // MARK: - Phase 5: AI Providers & Device Baseline (G10-G12, G20)
    var requestSearch = false
    var requestFilters = false
    var dashboardRange = DashboardTimeRange.all
    var dashboardClient = ""
    var dashboardFrom = Date().addingTimeInterval(-3600)
    var dashboardThrough = Date()
    var dashboardRefresh = 0
    private(set) var emergencyGeneration = UUID()
    private(set) var stoppingAll = false
    private typealias StopResult = SecurityPolicyEngine.StopPhase
    private var stopResult: StopResult?
    private var unresolvedStopTargets: [String] = []
    #if NETWORKISPR_VERIFICATION
    private var simulatedStops = ProcessInfo.processInfo.environment["NETWORKISPR_A3_STOP"]?
        .split(separator: ",").map(String.init) ?? []
    #endif
    var stopNotice: String? {
        let ja = localization.resolvedLanguage == .japanese
        if stoppingAll { return ja ? "停止処理中…" : "Stopping…" }
        let names = ["proxy": "プロキシ", "capture": "キャプチャ", "ai": "AI", "uplink": "回線確認",
                     "faults": "障害設定", "scan": "スキャン", "batch": "バッチ"]
        let targets = unresolvedStopTargets.map { ja ? (names[$0] ?? $0) : $0 }.joined(separator: ", ")
        let prefix = targets.isEmpty ? "" : targets + " · "
        switch stopResult {
        case .unconfirmed:
            return prefix + (ja ? "停止未確認。稼働状態を確認し再試行してください" : "Stop unconfirmed. Check running services and retry.")
        case .failed, .partial, .timeout:
            let state = stopResult == .partial ? (ja ? "一部停止" : "Partially stopped") :
                (stopResult == .timeout ? (ja ? "時間切れ" : "Timed out") : (ja ? "停止失敗" : "Stop failed"))
            return prefix + state + (ja ? "。稼働中の処理を確認して再試行してください" : ". Check active services and retry.")
        case .stopping, .requested: return ja ? "停止処理中" : "Stopping"
        case .succeeded:
            return ja ? "取得・プロキシ停止中。検証・AIに停止要求済み。共有は維持" :
                "Capture and proxy idle. Tests and AI asked to stop. Sharing unchanged."
        case nil: return nil
        }
    }
    var generatingProvider: AIProviderKind?
    var providerFailure: [AIProviderKind: Date] = [:]

    var analysisRunning: Bool {
        dashboardStarting || capture.isRunning || isProbingUplink || isStartingProxy || proxyStatus.isRunning
    }

    var canStartAnalysis: Bool {
        !stoppingAll && !isBusy && !analysisRunning && !isStoppingProxy &&
            (mode != .capture || (authorized && !selectedInterface.isEmpty))
    }

    func stopAnalysis() async {
        if proxyStatus.isRunning || isStartingProxy { await stopProxy() }
        else { await stop() }
    }

    func emergencyStop() async {
        guard !stoppingAll else { return }
        stoppingAll = true
        defer { stoppingAll = false }
        let started = Date()
        let request = UUID()
        let hadCapture = capture.isRunning
        let hadProxy = proxyStatus.isRunning || isStartingProxy
        let hadAI = generatingProvider != nil
        let hadProbe = isProbingUplink
        emergencyGeneration = request
        startGeneration = UUID()
        proxyStartRequest = nil
        uplinkTask?.cancel()
        let faults = trafficRules.faultSimulation.enabled || persistedTrafficRules.faultSimulation.enabled
        if faults { disableAllFaultSimulations() }
        async let proxy = stopProxyAndConfirm()
        async let scan: Void = stopActiveScan()
        async let batch: Void = stopIntruder()
        let processing = Date()
        let captureError = await stop()
        let (proxyResult, _, _) = await (proxy, scan, batch)
        if faults { await trafficRuleSaveTask?.value }
        await poll()
        let finished = Date()
        var results: [String: StopResult] = [:]
        if hadCapture { results["capture"] = capture.isRunning ? .failed : .succeeded }
        if let captureError { results["capture"] = captureError }
        if hadProxy || proxyResult != .succeeded {
            results["proxy"] = proxyResult == .succeeded && (proxyStatus.isRunning || isStartingProxy)
                ? .unconfirmed : proxyResult
        }
        if hadAI { results["ai"] = generatingProvider == nil ? .succeeded : .unconfirmed }
        if hadProbe { results["uplink"] = isProbingUplink ? .unconfirmed : .succeeded }
        if faults { results["faults"] = trafficRules.faultSimulation.enabled ||
            persistedTrafficRules.faultSimulation.enabled ? .failed : .succeeded }
        results["scan"] = await activeScannerService.isRunning() ? .unconfirmed : .succeeded
        results["batch"] = await intruderService.isRunning() ? .unconfirmed : .succeeded
        #if NETWORKISPR_VERIFICATION
        // Only inject failures on an idle test instance. Never replace a real stop result.
        if !simulatedStops.isEmpty, !hadCapture, !hadProxy, !hadAI, !hadProbe, !faults,
           !analysisRunning, results.values.allSatisfy({ $0 == .succeeded }) {
            switch simulatedStops.removeFirst() {
            case "partial": results["proxy"] = .failed; results["ai"] = .succeeded
            case "failed": results["proxy"] = .failed
            case "timeout": results["proxy"] = .timeout
            case "unconfirmed": results["proxy"] = .unconfirmed
            default: break
            }
        }
        #endif
        unresolvedStopTargets = results.keys.filter { results[$0] != .succeeded }.sorted()
        let outcome: StopResult
        if results.values.contains(.timeout) {
            outcome = .timeout
        } else if results.values.contains(.failed) {
            outcome = results.contains { !["scan", "batch"].contains($0.key) && $0.value == .succeeded } ? .partial : .failed
        } else if analysisRunning || isStoppingProxy || errorMessage != nil || results.values.contains(.unconfirmed) {
            outcome = .unconfirmed
        } else {
            outcome = .succeeded
        }
        stopResult = outcome
        // Flush after stopping so storage contention cannot delay cancellation.
        do {
            try await securityPolicy.recordStop(id: request, phase: .requested, at: started)
            try await securityPolicy.recordStop(id: request, phase: .stopping, at: processing)
            try await securityPolicy.recordStop(id: request, phase: outcome, at: finished, targets: results)
        } catch {
            let warning = localization.resolvedLanguage == .japanese
                ? "緊急停止の監査記録を保存できませんでした。ポリシーの保存先を確認してください。"
                : "Could not save the emergency stop audit. Check policy storage."
            errorMessage = [errorMessage, warning].compactMap { $0 }.joined(separator: "\n")
        }
    }

    var dashboardEvaluation: BaselineEvaluationReport?
    var dashboardUsage: [(date: Date, usage: AIUsageEstimate)] = []
    var dashboardReports = 0
    var dashboardProviderContact: [AIProviderKind: (String,Date)] = [:]
    var dashboardLink = LinkHistory()
    @ObservationIgnored var dashboardInterval = 1 {
        didSet {
            // Include intervals selected and changed again between two readings.
            lastLinkInterval = max(lastLinkInterval, oldValue, dashboardInterval)
        }
    }
    @ObservationIgnored private var lastLinkPoll = 0.0
    @ObservationIgnored private var lastLinkInterval = 1
    private var startGeneration = UUID()
    private(set) var dashboardStarting = false

    func sampleDashboardLink() async {
        guard destination == .dashboard, !NSApp.isHidden, !Task.isCancelled else { return }
        let name = selectedInterface.isEmpty ? snapshot?.primaryIPv4Interface ?? "" : selectedInterface
        let now = ProcessInfo.processInfo.systemUptime
        let gap = now - lastLinkPoll
        guard gap >= Double(dashboardInterval) || dashboardLink.previous?.name != name else { return }
        let interrupted = gap > Double(max(lastLinkInterval, dashboardInterval)) + 2
        lastLinkInterval = dashboardInterval
        lastLinkPoll = now
        let reading = await Task.detached(priority:.utility) { LinkReading.read(name) }.value
        guard destination == .dashboard, !Task.isCancelled else { return }
        if interrupted { dashboardLink = LinkHistory() }
        dashboardLink.sample(reading)
        #if NETWORKISPR_VERIFICATION
        if ProcessInfo.processInfo.environment["NETWORKISPR_DASH_TIMING"] == "1" {
            NSLog("Dashboard sample uptime %.3f", now)
        }
        #endif
    }

    var dashboardStarted: Date?
    var dashboardConnections = 0
    var dashboardRuntime = DashboardRuntime()
    var dashboardLastAnalysis: String?
    var dashboardFrozen: LinkHistory?

    func refreshDashboardRuntime() async {
        let pid = await mitmproxyService?.runningPID
        let port = proxyStatus.listenAddress.split(separator:":").last.flatMap { Int($0) }
        let reply = HelperCaptureClient.lastVerifiedBatch
        let observed = await Task.detached(priority:.utility) {
            DashboardRuntime.read(pid:pid,port:port,lastReply:reply)
        }.value
        if !Task.isCancelled, dashboardRuntime != observed { dashboardRuntime = observed }
    }


    func dashboardHistory(range: DashboardTimeRange, client: String, start: Date?, end: Date?) async throws -> DashboardHistory {
        let (database, _) = try await ensureFlowServices()
        let stats = try await database.statistics()
        if stats != flowDBStats { flowDBStats = stats }
        let packets = rows.map(\.packet)
        let rules = trafficRules, profiles = baselineProfiles, audit = mcpAuditEntries
        let network = snapshot
        let now = Date()
        let low = start ?? range.intervalSeconds.map { now.addingTimeInterval(-$0) }
        let high = end ?? (range == .all ? nil : now)
        let ids = Set(dashboardEvaluation?.candidates.map(\.flowID) ?? [])
        let base = await Task.detached(priority: .utility) {
            DashboardMetricsAggregator.build(flows: [], packets: packets, rules: rules, baselines: profiles,
                mcpAudit: audit, warnings: network?.warnings ?? [], warningsObservedAt: network?.observedAt,
                timeRange: range, selectedDevice: client.isEmpty ? nil : client, from: low, through: high, now: now)
        }.value
        try Task.checkCancellation()
        var connected = 0
        for server in externalMCPServers where await externalClient.isConnected(to: server) { connected += 1 }
        if dashboardConnections != connected { dashboardConnections = connected }
        #if NETWORKISPR_VERIFICATION
        let started = ProcessInfo.processInfo.systemUptime
        defer {
            if ProcessInfo.processInfo.environment["NETWORKISPR_DASH_TIMING"] == "1" {
                NSLog("Dashboard query ms %.2f", (ProcessInfo.processInfo.systemUptime - started) * 1000)
            }
        }
        #endif
        return try await database.dashboard(base: base, from: low, through: high,
            baselines: Set(profiles.map(\.deviceIdentifier)), evidence: ids)
    }

    var aiConfig = AIProviderConfig()
    var baselineProfiles: [DeviceBaselineProfile] = DeviceBaselineEngine.loadProfiles(
        from: ProxyCAManager.defaultConfigDirectory().appendingPathComponent("baselines.json")
    )
    private(set) var baselineLearning = false
    private let aiClient: AIClient

    init() {
        let policy = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)
        let rulesURL = ProxyCAManager.defaultConfigDirectory().appendingPathComponent("rules.json")
        let baselineURL = ProxyCAManager.defaultConfigDirectory().appendingPathComponent("baselines.json")
        let initialRules = TrafficRuleSet.load(from: rulesURL)
        let initialBaselines = DeviceBaselineEngine.loadProfiles(from: baselineURL)
        securityPolicy = policy
        flowStorageAtLaunch = Task { try await FlowStorageConfiguration.load(securityPolicy: policy) }
        mcpGovernance = MCPGovernanceStore(
            auditLogURL: ProxyCAManager.defaultConfigDirectory().appendingPathComponent("mcp_audit.jsonl"),
            securityPolicy: policy,
            automaticAuditRetention: true
        )
        trafficRuleStore = TrafficRuleStore(
            fileURL: rulesURL,
            securityPolicy: policy
        )
        baselineStore = DeviceBaselineStore(fileURL: baselineURL, securityPolicy: policy)
        trafficRules = initialRules
        persistedTrafficRules = initialRules
        baselineProfiles = initialBaselines
        persistedBaselineProfiles = initialBaselines
        pcapAnalysisService = PCAPAnalysisService(securityPolicy: policy)
        engine = CaptureService(securityPolicy: policy)
        repeaterService = RepeaterService(securityPolicy: policy)
        intruderService = IntruderService(securityPolicy: policy)
        activeScannerService = ActiveScannerService(securityPolicy: policy)
        aiClient = AIClient(securityPolicy: policy)
    }

    func saveBaselineProfiles() {
        guard !baselineLearning else { return }
        let profiles = baselineProfiles
        guard profiles != persistedBaselineProfiles else { return }
        let previousSave = baselineSaveTask
        baselineSaveTask = Task {
            await previousSave?.value
            do {
                try await baselineStore.save(profiles)
                persistedBaselineProfiles = profiles
            } catch is SecureJSONFileError {
                errorMessage = localization.text("Device baseline data is unreadable. Existing data was preserved.")
            } catch let error as SecurityPolicyError {
                errorMessage = error.localizedErrorDescription(using: localization)
                switch error {
                case .approvalRequired, .operationDenied:
                    baselineProfiles = persistedBaselineProfiles
                default:
                    break
                }
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    func learnStoredBaseline(deviceIdentifier: String, minutes: Int, conditions: String) async -> String? {
        guard !baselineLearning else { return nil }
        baselineLearning = true
        defer { baselineLearning = false }
        await baselineSaveTask?.value
        do {
            let (db, _) = try await ensureFlowServices()
            let identifier = deviceIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
            let profiles = try await baselineStore.learnAndSave(
                database: db, deviceIdentifier: identifier.isEmpty ? "ALL" : identifier,
                targetLearningSeconds: Double(max(1, minutes)) * 60, conditionsNote: conditions
            )
            baselineProfiles = profiles
            persistedBaselineProfiles = profiles
            return profiles.first?.id
        } catch is SecureJSONFileError {
            errorMessage = localization.text("Device baseline data is unreadable. Existing data was preserved.")
        } catch let error as SecurityPolicyError {
            errorMessage = error.localizedErrorDescription(using: localization)
        } catch {
            errorMessage = error.localizedDescription
        }
        return nil
    }

    var baselineEvidence: HTTPFlow?

    func inspectEvidence(_ candidate: AnomalyCandidate) async {
        do {
            let (db, _) = try await ensureFlowServices()
            guard let flow = try await db.fetchFlow(id: candidate.flowID),
                  candidate.deviceIdentifier == "ALL" || (flow.clientAddress ?? "unknown") == candidate.deviceIdentifier else {
                errorMessage = localization.text("The evidence flow is no longer available.")
                return
            }
            inspectedFlowID = flow.id
            baselineEvidence = flow
            destination = .flows
        } catch { errorMessage = error.localizedDescription }
    }

    func explainCandidate(_ candidate: AnomalyCandidate) async throws -> String {
        try await aiClient.explainLocally(candidate, config: aiConfig, language: localization.resolvedLanguage)
    }

    func evaluateStoredBaseline(_ profile: DeviceBaselineProfile) async -> BaselineEvaluationReport? {
        do {
            let (database, _) = try await ensureFlowServices()
            let report = try await DeviceBaselineEngine.evaluateStoredFlows(
                database: database, against: profile, securityPolicy: securityPolicy
            )
            dashboardEvaluation = report
            return report
        } catch let error as SecurityPolicyError {
            errorMessage = error.localizedErrorDescription(using: localization)
        } catch {
            errorMessage = error.localizedDescription
        }
        return nil
    }

    func listLocalAIModels() async throws -> [String] {
        let config = aiConfig
        let models: [String]
        do { models = try await aiClient.listLocalModels(config: config) }
        catch {
            if !Task.isCancelled { providerFailure[config.kind] = Date() }
            throw error
        }
        providerFailure[config.kind] = nil
        dashboardProviderContact[config.kind] = (config.model, Date())
        return models
    }

    func runPassiveFlowAnalysis(restore: Bool = false) async throws -> [PassiveFinding] {
        let (db, _) = try await ensureFlowServices()
        return try await db.analyzeStoredFlows(ids: flows.map(\.id), restore: restore)
    }

    func generateOfflineFlowReport(baselineReport: BaselineEvaluationReport?) async throws -> String {
        try await PassiveScanner.authorize(using: securityPolicy)
        return AITrafficReportGenerator.generateOfflineReport(
            flows: flows, passiveFindings: PassiveScanner.scan(flows), baselineReport: baselineReport,
            language: localization.resolvedLanguage
        )
    }

    func runAIAnalysis(
        question: String,
        baselineReport: BaselineEvaluationReport?,
        onTextChunk: (@MainActor @Sendable (String) -> Void)? = nil
    ) async throws -> AICompletionResult {
        let configuration = aiConfig
        try await PassiveScanner.authorize(using: securityPolicy)
        let selectedFlows = flows
        let prompt = AITrafficReportGenerator.generateProviderPrompt(
            flows: selectedFlows, passiveFindings: PassiveScanner.scan(selectedFlows), baselineReport: baselineReport,
            language: localization.resolvedLanguage, question: question,
            maskSensitive: configuration.maskSensitiveBeforeSend
        )
        try Task.checkCancellation()
        generatingProvider = configuration.kind
        defer { generatingProvider = nil }
        let result: AICompletionResult
        do {
            result = try await aiClient.complete(
                systemPrompt: AITrafficReportGenerator.promptInjectionSafeSystemPrompt,
                userPrompt: prompt,
                config: configuration,
                onTextChunk: onTextChunk
            )
            try Task.checkCancellation()
        } catch {
            if !Task.isCancelled { providerFailure[configuration.kind] = Date() }
            throw error
        }
        providerFailure[configuration.kind] = nil
        dashboardProviderContact[configuration.kind] = (configuration.model, Date())
        dashboardLastAnalysis = String(result.text.prefix(320))
        dashboardUsage.append((Date(),result.usage))
        if dashboardUsage.count > 200 { dashboardUsage.removeFirst() }
        return result
    }

    func registerCaptureHelper() async throws {
        guard !capture.isRunning, !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        helperRegistrationStatus = try await HelperRegistration.register(using: securityPolicy)
    }

    func securityPolicySnapshot() async -> SecurityPolicySnapshot {
        await securityPolicy.snapshot()
    }

    func setSecurityProfile(_ profile: SecurityProfile) async throws {
        try await securityPolicy.setActiveProfile(profile)
    }

    func setSecurityDisposition(
        _ disposition: SecurityDisposition,
        for operation: SecurityOperation,
        in profile: SecurityProfile
    ) async throws {
        try await securityPolicy.setDisposition(disposition, for: operation, in: profile)
    }

    func grantSecurityApproval(
        for operation: SecurityOperation,
        scope: String,
        expiresAt: Date,
        oneShot: Bool
    ) async throws -> SecurityPolicyApproval {
        try await securityPolicy.grantApproval(
            for: operation,
            scope: scope,
            expiresAt: expiresAt,
            oneShot: oneShot
        )
    }

    func updateSecurityApproval(
        id: String,
        for operation: SecurityOperation,
        scope: String,
        expiresAt: Date,
        oneShot: Bool
    ) async throws -> SecurityPolicyApproval {
        try await securityPolicy.updateApproval(
            id: id,
            for: operation,
            scope: scope,
            expiresAt: expiresAt,
            oneShot: oneShot
        )
    }

    func revokeSecurityApproval(id: String) async throws {
        try await securityPolicy.revokeApproval(id: id)
    }

    func setSecurityAuditLoggingEnabled(_ enabled: Bool) async throws {
        try await securityPolicy.setAuditLoggingEnabled(enabled)
    }

    func clearSecurityAuditLog() async throws {
        try await securityPolicy.clearAuditLog()
    }

    func setMCPAuditRetentionDays(_ days: Int?) async throws {
        try await securityPolicy.setMCPAuditRetentionDays(days)
    }

    func clearMCPAuditHistory() async throws {
        try await mcpGovernance.clearPersistedAuditHistory()
        await refreshMCPState()
    }

    func pruneMCPAuditHistory(retentionDays: Int) async throws -> Int {
        let removed = try await mcpGovernance.pruneExpiredAuditHistory(retentionDays: retentionDays)
        await refreshMCPState()
        return removed
    }

    // MARK: - Phase 6: MCP Server / Client & Governance (G13)
    var mcpPolicy = MCPPolicyConfig()
    var mcpAuditEntries: [MCPAuditEntry] = []
    var activeUnmaskApprovals: [ScopedUnmaskApproval] = []
    private(set) var externalMCPServers: [ExternalMCPServerConfig] = []
    private let mcpGovernance: MCPGovernanceStore
    @ObservationIgnored lazy var externalClient = ExternalMCPClient(governance: mcpGovernance, securityPolicy: securityPolicy)

    func registerExternalServer(_ server: ExternalMCPServerConfig, arguments: String, environment: String) async -> Bool {
        var config = server
        do {
            let args = try JSONDecoder().decode([String].self, from: Data((arguments.isEmpty ? "[]" : arguments).utf8))
            let env = try JSONDecoder().decode([String: String].self, from: Data((environment.isEmpty ? "{}" : environment).utf8))
            guard !args.contains(where: { $0.contains("\0") }),
                  env.allSatisfy({ !$0.key.isEmpty && !$0.key.contains("=") && !$0.key.contains("\0") && !$0.value.contains("\0") }) else {
                throw ExternalMCPError.invalidRegistration
            }
            if !args.isEmpty || !env.isEmpty {
                config.arguments = args
                config.hasLaunchSettings = true
                try MCPLaunchSettings(arguments: args, environment: env).save(for: config)
            }
            if await changeExternalMCPServer(from: nil, to: config) { return true }
            if config.hasLaunchSettings == true { try MCPLaunchSettings.remove(for: config) }
        } catch is DecodingError {
            errorMessage = localization.text("Use a JSON string array for arguments and a JSON string dictionary for environment variables.")
        } catch {
            errorMessage = error.localizedDescription
        }
        return false
    }

    func refreshMCPState() async {
        externalMCPServers = await securityPolicy.snapshot().externalMCPServers
        mcpPolicy = await mcpGovernance.currentPolicy()
        mcpAuditEntries = await mcpGovernance.recentAuditEntries(limit: 200)
        if await mcpGovernance.auditWriteFailed {
            errorMessage = localization.text("Could not record the MCP audit log.")
        } else if await mcpGovernance.auditRetentionFailed {
            errorMessage = localization.text("Could not apply the MCP audit retention period.")
        }
        activeUnmaskApprovals = await mcpGovernance.activeUnmaskApprovals()
    }

    private(set) var savingMCPPolicy = false

    @discardableResult
    func changeExternalMCPServer(from previous: ExternalMCPServerConfig?, to next: ExternalMCPServerConfig?) async -> Bool {
        guard !savingMCPPolicy else { return false }
        savingMCPPolicy = true
        defer { savingMCPPolicy = false }
        do {
            try await securityPolicy.changeExternalMCPServer(from: previous, to: next)
            if let previous {
                await externalClient.disconnect()
                if next == nil, previous.hasLaunchSettings == true { try MCPLaunchSettings.remove(for: previous) }
            }
            await refreshMCPState()
            return true
        } catch let error as SecurityPolicyError {
            errorMessage = error.localizedErrorDescription(using: localization)
        } catch {
            errorMessage = error.localizedDescription
        }
        await refreshMCPState()
        return false
    }

    func setMCPToolAccess(_ group: MCPGovernanceStore.ToolGroup, enabled: Bool) async {
        guard !savingMCPPolicy else { return }
        savingMCPPolicy = true
        defer { savingMCPPolicy = false }
        do {
            try await mcpGovernance.setToolAccess(group, enabled: enabled)
        } catch let error as SecurityPolicyError {
            errorMessage = error.localizedErrorDescription(using: localization)
        } catch {
            errorMessage = error.localizedDescription
        }
        await refreshMCPState()
    }

    func grantScopedUnmaskApproval(sessionID: String, flowID: String, ttlSeconds: TimeInterval, oneShot: Bool) async -> Bool {
        do {
            try await mcpGovernance.grantUnmaskApproval(
                sessionID: sessionID, flowID: flowID, ttlSeconds: ttlSeconds, oneShot: oneShot
            )
            await refreshMCPState()
            return true
        } catch let error as SecurityPolicyError {
            errorMessage = error.localizedErrorDescription(using: localization)
        } catch {
            errorMessage = error.localizedDescription
        }
        return false
    }

    func revokeAllMCPApprovals() async {
        await mcpGovernance.revokeAllApprovals()
        await refreshMCPState()
    }

    func testMCPJSONRPC(_ line: String) async throws -> String? {
        let profiles = baselineProfiles
        let response = try await MCPServer.runConsoleRequest(
            line, securityPolicy: securityPolicy,
            database: { try await self.ensureFlowServices().0 },
            governance: mcpGovernance, reportURL: evidenceURL, baselineProvider: { profiles }
        )
        await refreshMCPState()
        return response
    }

    func saveTrafficRules() {
        let rules = trafficRules
        guard rules != persistedTrafficRules else { return }
        let previousSave = trafficRuleSaveTask
        trafficRuleSaveTask = Task {
            await previousSave?.value
            do {
                try await trafficRuleStore.save(rules)
                persistedTrafficRules = rules
            } catch is SecureJSONFileError {
                errorMessage = localization.text("Traffic rule data is unreadable. Existing data was preserved.")
            } catch let error as SecurityPolicyError {
                errorMessage = error.localizedErrorDescription(using: localization)
                switch error {
                case .approvalRequired, .operationDenied:
                    trafficRules = persistedTrafficRules
                default:
                    break
                }
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    private func ensureFlowServices() async throws -> (FlowDatabase, MitmproxyService) {
        if let db = flowDatabase, let service = mitmproxyService {
            return (db, service)
        }
        let opening: Task<FlowDatabase, Error>
        let ownsOpening: Bool
        if let flowDatabaseOpening {
            opening = flowDatabaseOpening
            ownsOpening = false
        } else {
            let storage = flowStorageAtLaunch
            let policy = securityPolicy
            opening = Task.detached(priority: .userInitiated) {
                let configuration = try await storage.value
                return try configuration.open(securityPolicy: policy)
            }
            flowDatabaseOpening = opening
            ownsOpening = true
        }
        let db: FlowDatabase
        do {
            db = try await opening.value
        } catch {
            if ownsOpening { flowDatabaseOpening = nil }
            throw error
        }
        if let service = mitmproxyService { return (db, service) }
        flowDatabaseOpening = nil
        let service = MitmproxyService(database: db, securityPolicy: securityPolicy)
        self.flowDatabase = db
        self.mitmproxyService = service
        return (db, service)
    }

    func refreshFlows() async {
        guard !isRefreshingFlows else { return }
        isRefreshingFlows = true
        defer { isRefreshingFlows = false }
        do {
            let (db, service) = try await ensureFlowServices()
            let hasFilter = !flowSearchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                || flowWebSocketOnly
                || flowDecryptedOnly
            if hasFilter {
                let query = FlowQuery(
                    searchText: flowSearchText,
                    webSocketOnly: flowWebSocketOnly,
                    decryptedOnly: flowDecryptedOnly,
                    limit: 500
                )
                flows = try await db.fetchFlows(query: query)
                allFlows = try await db.fetchFlows(query: FlowQuery(limit: 500))
            } else {
                let fetched = try await db.fetchFlows(query: FlowQuery(limit: 500))
                allFlows = fetched
                flows = fetched
            }
            flowDBStats = try await db.statistics()
            proxyStatus = await service.status()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func pendingBreakpoints() async -> [PausedMessage] {
        await mitmproxyService?.pausedMessages ?? []
    }

    func resolveBreakpoint(_ id: String, action: BreakpointAction) async {
        do { try await mitmproxyService?.resolve(id, action: action) }
        catch { errorMessage = error.localizedDescription }
    }

    func startProxy() async {
        guard !stoppingAll, proxyStartRequest == nil, !isStoppingProxy, !proxyStatus.isRunning else { return }
        let config = MitmproxyConfig(mode: proxyMode, listenHost: proxyListenHost, listenPort: proxyListenPort)
        stopResult = nil
        let request = UUID()
        proxyStartRequest = request
        defer { if proxyStartRequest == request { proxyStartRequest = nil } }
        do {
            let (_, service) = try await ensureFlowServices()
            guard proxyStartRequest == request, !Task.isCancelled else { return }
            try await service.start(config: config)
            guard proxyStartRequest == request else { return }
            await refreshFlows()
        } catch is CancellationError {
            return
        } catch {
            guard proxyStartRequest == request else { return }
            presentError(error)
        }
    }

    func stopProxy() async {
        _ = await stopProxyAndConfirm()
    }

    private func stopProxyAndConfirm() async -> StopResult {
        guard !isStoppingProxy else { return .unconfirmed }
        isStoppingProxy = true
        defer { isStoppingProxy = false }
        proxyStartRequest = nil
        if let service = mitmproxyService {
            let result = await service.stopAndConfirm()
            await refreshFlows()
            return result
        }
        return proxyStatus.isRunning ? .unconfirmed : .succeeded
    }

    var tlsPinningSuspects: [TLSPinningSuspect] {
        TLSPinningDetector.detect(from: allFlows)
    }

    func correlatedPackets(for flow: HTTPFlow) -> FlowPacketCorrelation {
        TrafficCorrelator.correlate(flow: flow, packets: rows.map(\.packet))
    }

    var requestedPacketNumber: Int?

    func jumpToPacket(number: Int) {
        guard rows.contains(where: { $0.id == number }) else { return }
        filter = ""
        requestedPacketNumber = number
        destination = .packets
    }

    func saveFlowRetention(days: Int, automaticCleanup: Bool) async throws {
        let (database, _) = try await ensureFlowServices()
        try await database.setFlowRetention(days: days, automaticCleanup: automaticCleanup)
        await refreshFlows()
    }

    func previewExpiredFlows(retentionDays: Int) async throws -> FlowRetentionPreview {
        let (database, _) = try await ensureFlowServices()
        return try await database.previewExpiredFlows(retentionDays: retentionDays)
    }

    func pruneExpiredFlows(matching preview: FlowRetentionPreview) async throws -> Int {
        let (database, _) = try await ensureFlowServices()
        let removed = try await database.pruneExpired(matching: preview)
        await refreshFlows()
        return removed
    }

    func clearFlows() async {
        do {
            let (db, _) = try await ensureFlowServices()
            try await db.deleteAllFlows()
            await repeaterService.clearHistory()
            replayReceipts = []
            repeaterHistory = []
            await refreshFlows()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func importHAR() {
        guard !isChoosingFile, let window = NSApp.keyWindow else { return }
        let panel = NSOpenPanel()
        panel.title = localization.text("HARを開く")
        panel.allowedContentTypes = [.json, .data]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        isChoosingFile = true
        Task {
            defer { isChoosingFile = false }
            guard await panel.beginSheetModal(for: window) == .OK, let url = panel.url else { return }
            do {
                let imported = try await HARCodec.importHAR(from: url, securityPolicy: securityPolicy)
                let (db, _) = try await ensureFlowServices()
                try await db.insertImportedFlows(imported)
                await refreshFlows()
            } catch let error as SecurityPolicyError {
                errorMessage = error.localizedErrorDescription(using: localization)
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    var flowStorageOptions: FlowStorageConfiguration? { try? FlowStorageConfiguration() }

    var hasFlowDatabasePathOverride: Bool {
        ProcessInfo.processInfo.environment["NETWORKISPR_FLOW_DB"] != nil
    }

    func chooseEncryptedFlowDatabase() async throws -> Bool {
        guard !isChoosingFile, let window = NSApp.keyWindow else { return false }
        let panel = NSOpenPanel()
        panel.title = localization.text("Choose encrypted flow database")
        panel.canChooseDirectories = false
        isChoosingFile = true
        defer { isChoosingFile = false }
        guard await panel.beginSheetModal(for: window) == .OK, let url = panel.url else { return false }
        try await saveEncryptedFlowDatabaseSelection(at: url)
        return true
    }

    func saveEncryptedFlowDatabaseSelection(at url: URL?) async throws {
        try await FlowStorageConfiguration().saveEncryptedDatabaseSelection(at: url, securityPolicy: securityPolicy)
    }

    func copyEncryptedFlowDatabase() async throws -> Int? {
        let storage = try await flowStorageAtLaunch.value
        guard !isChoosingFile, let window = NSApp.keyWindow else { return nil }
        let panel = NSSavePanel()
        panel.title = localization.text("Save encrypted flow database copy")
        panel.nameFieldStringValue = "flows-encrypted.sqlite"
        isChoosingFile = true
        defer { isChoosingFile = false }
        guard await panel.beginSheetModal(for: window) == .OK, let url = panel.url else { return nil }
        return try await storage.copyToEncrypted(at: url, securityPolicy: securityPolicy)
    }

    func copyCurlCommand(for flow: HTTPFlow) async {
        do {
            let command = try await flow.exportCurlCommand(
                securityPolicy: securityPolicy, maskSensitive: maskSensitiveOnExport
            )
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(command, forType: .string)
        } catch let error as SecurityPolicyError {
            errorMessage = error.localizedErrorDescription(using: localization)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func copyTrafficReport(_ report: String) async {
        guard !report.isEmpty else { return }
        do {
            try await securityPolicy.require(.exportTrafficData, scope: "traffic report copy")
            try Task.checkCancellation()
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(report, forType: .string)
        } catch let error as SecurityPolicyError {
            errorMessage = error.localizedErrorDescription(using: localization)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func exportHAR() {
        guard !isChoosingFile, !flows.isEmpty, let window = NSApp.keyWindow else { return }
        let panel = NSSavePanel()
        panel.title = localization.text("HARを書き出す")
        panel.nameFieldStringValue = "networkispr-flows.har"
        isChoosingFile = true
        Task {
            defer { isChoosingFile = false }
            guard await panel.beginSheetModal(for: window) == .OK, let url = panel.url else { return }
            do {
                let data = try await HARCodec.exportHAR(
                    flows: flows,
                    securityPolicy: securityPolicy,
                    maskSensitive: maskSensitiveOnExport
                )
                try data.write(to: url, options: .atomic)
            } catch let error as SecurityPolicyError {
                errorMessage = error.localizedErrorDescription(using: localization)
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    func restoreProxyCA() async throws -> Bool {
        guard !isChoosingFile, let window = NSApp.keyWindow else { return false }
        let panel = NSOpenPanel()
        panel.title = localization.text("Choose a proxy CA archive")
        panel.prompt = localization.text("Restore CA")
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.directoryURL = proxyStatus.caStatus.configDirectory
        isChoosingFile = true
        defer { isChoosingFile = false }
        guard await panel.beginSheetModal(for: window) == .OK, let url = panel.url else { return false }
        let (_, service) = try await ensureFlowServices()
        try await service.restoreLocalCA(from: url)
        proxyStatus = await service.status()
        return true
    }

    func archiveProxyCA() async throws -> URL {
        let (_, service) = try await ensureFlowServices()
        let archive = try await service.archiveLocalCA()
        proxyStatus = await service.status()
        return archive
    }

    func exportCACertificate() {
        guard !isChoosingFile, let window = NSApp.keyWindow else { return }
        let panel = NSSavePanel()
        panel.title = localization.text("CA証明書を書き出す")
        panel.nameFieldStringValue = "mitmproxy-ca-cert.pem"
        isChoosingFile = true
        Task {
            defer { isChoosingFile = false }
            guard await panel.beginSheetModal(for: window) == .OK, let url = panel.url else { return }
            do {
                try await ProxyCAManager().exportCertificate(to: url, securityPolicy: securityPolicy)
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    var currentUplinkEvidence: UplinkProbeEvidence? {
        guard let evidence = uplinkEvidence, let snapshot,
              evidence.isCurrent(for: selectedUplink, in: snapshot, at: observationTime) else { return nil }
        return evidence
    }

    var gatewayReadiness: GatewayReadiness {
        GatewayReadiness(snapshot: snapshot, selectedUplink: selectedUplink, evidence: uplinkEvidence,
                         sharingConfirmed: sharingUserConfirmed, clientConfirmed: clientUserConfirmed, now: observationTime)
    }

    private(set) var dhcpRetryMessage: String?
    private(set) var isRetryingDHCP = false

    func retryUSBDHCP(configuring confirmed: InterfaceObservation? = nil) async {
        guard !isRetryingDHCP, !isProbingUplink, !isRefreshing, !capture.isRunning,
              let candidate = snapshot?.iPhoneCandidates.first(where: { $0.name == selectedUplink }) else { return }
        guard confirmed == nil || confirmed == candidate else {
            errorMessage = UplinkProbeError.interfaceChanged.localizedDescription
            return
        }
        isRetryingDHCP = true
        defer { isRetryingDHCP = false }
        dhcpRetryMessage = nil
        do {
            let selection = { self.capture.isRunning || self.isProbingUplink ? "" : self.selectedUplink }
            if confirmed != nil {
                uplinkEvidence = nil
                sharingObservation = nil
                sharingUserConfirmed = false
                try await SharingSetup.configureDHCP(on: candidate, policy: securityPolicy, currentSelection: selection)
            } else {
                try await SharingSetup.retryDHCP(on: candidate, policy: securityPolicy, currentSelection: selection)
            }
            uplinkEvidence = nil
            uplinkError = nil
            sharingObservation = nil
            sharingUserConfirmed = false
            dhcpRetryMessage = confirmed != nil ? localization.text("USB IPv4 is configured for DHCP. Verify connectivity.") : localization.text("DHCP retry requested. Refresh and verify the USB connection again.")
            await refresh()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func verifyUplink() {
        guard !isRetryingDHCP, !isProbingUplink, !selectedUplink.isEmpty else { return }
        isProbingUplink = true
        dhcpRetryMessage = nil
        uplinkError = nil
        uplinkEvidence = nil
        let name = selectedUplink
        uplinkTask = Task {
            defer { isProbingUplink = false; uplinkTask = nil }
            do {
                let evidence = try await UplinkProbe.verify(interfaceName: name, securityPolicy: securityPolicy)
                try Task.checkCancellation()
                guard selectedUplink == name else { return }
                observationTime = Date()
                uplinkEvidence = evidence
                await refresh()
            } catch {
                guard selectedUplink == name else { return }
                if Task.isCancelled || error is CancellationError {
                    uplinkError = localization.text("USBの疎通試験をキャンセルしました。")
                } else {
                    uplinkError = error.localizedDescription
                }
            }
        }
    }

    func cancelUplinkProbe() { uplinkTask?.cancel() }

    var visibleRows: [PacketRow] {
        guard !filter.isEmpty else { return rows }
        return rows.filter {
            "\($0.source) \($0.destination) \($0.summary.protocolLabel) \($0.summary.quic?.packetType ?? "") \($0.id)"
                .localizedCaseInsensitiveContains(filter)
        }
    }

    var saveDirectory: URL {
        RuntimeStorage.root
            .appendingPathComponent("Captures", isDirectory: true)
    }

    func invalidatePathEvidence() {
        sharingUserConfirmed = false
        sharingObservation = nil
        pendingSharingCheck = selectedUplink.isEmpty ? nil : selectedUplink
        uplinkTask?.cancel()
        uplinkEvidence = nil
        authorized = false
        clientUserConfirmed = false
        dhcpConfirmed = false
    }

    func resumeSharingCheck() async {
        guard pendingSharingCheck != nil else { return }
        await refresh(returnedFromSettings: true)
    }

    func refresh(returnedFromSettings: Bool = false) async {
        guard !isRefreshing else { return }
        isRefreshing = true
        defer { isRefreshing = false }
        let registration = HelperRegistrationStatus.read()
        if registration != helperRegistrationStatus { helperRegistrationStatus = registration }
        do {
            let observed = try await Task.detached(priority: .utility) { try NetworkDiscovery.snapshot() }.value
            if snapshot?.hasSameSharingPath(as: observed) != true {
                invalidatePathEvidence()
                if selectedInterface == suggestedBridge, !capture.isRunning, !isBusy {
                    selectedInterface = ""
                    authorized = false
                    suggestedBridge = nil
                }
                if !observed.iPhoneCandidates.contains(where: { $0.name == selectedUplink }) {
                    selectedUplink = ""
                }
                if selectedUplink.isEmpty, let unique = observed.uniqueUSB {
                    let policy = await securityPolicy.snapshot()
                    if policy.configurationIssue == nil, policy.disposition(for: .selectNetworkInterface) == .allow,
                       selectedUplink.isEmpty { selectedUplink = unique }
                }
                if !selectedUplink.isEmpty || !observed.bridgeCandidates.isEmpty {
                    pendingSharingCheck = selectedUplink
                }
            }
            if let selected = snapshot?.interfaces.first(where: { $0.name == selectedInterface }),
               !observed.interfaces.contains(selected) {
                authorized = false
            }
            publishNetwork(observed)
            if !capture.isRunning, (!selectedInterface.isEmpty || authorized), !((snapshot?.interfaces ?? []).contains { $0.name == selectedInterface }) {
                selectedInterface = ""
                authorized = false
            }
            if returnedFromSettings || NSApp.isActive, !checkingSharing, let name = pendingSharingCheck {
                pendingSharingCheck = nil
                guard name == selectedUplink else { return }
                checkingSharing = true
                defer { checkingSharing = false }
                do {
                    let result = try await SharingSetup.inspectAfterHandoff(uplink: name, policy: securityPolicy)
                    if name == selectedUplink {
                        sharingObservation = result
                        suggestCaptureBridge()
                    }
                } catch {
                    if name == selectedUplink { errorMessage = error.localizedDescription }
                }
            }
        } catch {
            invalidatePathEvidence()
            withMutation(keyPath: \.snapshot) { latestNetwork = nil }
            networkObservedAt = nil
            errorMessage = error.localizedDescription
        }
    }

    func poll() async {
        defer {
            if capture.isRunning || proxyStatus.isRunning {
                if dashboardStarted == nil { dashboardStarted = Date() }
            } else if dashboardStarted != nil {
                dashboardFrozen = dashboardLink
                dashboardStarted = nil
            }
        }
        // Keep polling the engine even when hidden. Only publish a changed snapshot.
        if uplinkEvidence != nil { observationTime = Date() }
        let previous = capture
        let latest = await engine.status()
        if latest != previous { capture = latest }
        if capture.isRunning || previous.isRunning || capture.packetCount != previous.packetCount {
            if capture.preview.last?.number != lastPreviewNumber {
                rows = capture.preview.map(PacketRow.init)
                lastPreviewNumber = capture.preview.last?.number
            }
        }
        if capture.failure != previous.failure, let failure = capture.failure { errorMessage = failure }
        if let service = mitmproxyService {
            let nextProxy = await service.status()
            if let failure = nextProxy.lastError, failure != proxyStatus.lastError {
                errorMessage = failure
            }
            if nextProxy != proxyStatus {
                proxyStatus = nextProxy
                proxyFlowPollTicks = 0
                if destination == .flows || destination == .dashboard {
                    await refreshFlows()
                }
            } else if nextProxy.isRunning {
                // UAT-10: Auto-refresh Dashboard and HTTP Flows every ~1.5s while proxy is active.
                proxyFlowPollTicks += 1
                if proxyFlowPollTicks >= 3 {
                    proxyFlowPollTicks = 0
                    if destination == .flows || (destination == .dashboard && uiMode == .simple) {
                        await refreshFlows()
                    }
                }
            } else {
                proxyFlowPollTicks = 0
            }
        }
    }

    func start() async {
        guard canStartAnalysis else { return }
        stopResult = nil
        let generation = UUID()
        startGeneration = generation
        dashboardStarting = true
        defer { dashboardStarting = false }
        if mode == .intercept {
            await startProxy()
            return
        }
        guard !isBusy, !capture.isRunning else { return }
        if !selectedUplink.isEmpty && !checkingSharing && !isRefreshing {
            pendingSharingCheck = selectedUplink
            await refresh()
            guard generation == startGeneration, !isBusy, !capture.isRunning, mode != .intercept else { return }
        }
        if mode == .gateway {
            let uplink = gatewayReadiness.uplink
            guard uplink == .readyForTest || uplink == .verified else { return }
            verifyUplink()
            return
        }
        isBusy = true
        defer { isBusy = false }
        do {
            guard authorized, let selected = snapshot?.interfaces.first(where: { $0.name == selectedInterface }) else {
                throw HelperCaptureError.permissionRequired
            }
            let client = captureClientIPv4
            await engine.setStorageLimitMode(pcapLimitMode)
            let observed = try await Task.detached(priority: .userInitiated) { try NetworkDiscovery.snapshot() }.value
            guard generation == startGeneration else { return }
            guard authorized, snapshot?.hasSameSharingPath(as: observed) == true, selectedInterface == selected.name, captureClientIPv4 == client,
                  suggestedBridge != selected.name || observed.clientBridge(client) == selected.name,
                  observed.interfaces.contains(selected) else {
                authorized = false
                throw CaptureFileError.invalid("Capture selection changed. Refresh and confirm the intended interface and device.")
            }
            try await engine.start(interface: selected.name, directory: saveDirectory, authorized: authorized,
                                   clientIPv4: client.isEmpty ? nil : client)
            guard generation == startGeneration else { return }
            importedFile = nil
            importHasMore = false
            lastPreviewNumber = nil
            rows = []
            revision += 1
            destination = .packets
            await poll()
        } catch { errorMessage = error.localizedDescription }
    }

    @discardableResult
    func stop() async -> SecurityPolicyEngine.StopPhase? {
        startGeneration = UUID()
        let activeProbe = uplinkTask
        activeProbe?.cancel()
        await activeProbe?.value
        var failure: StopResult?
        do { try await engine.stop() }
        catch {
            failure = (error as? HelperClientError) == .timedOut ? .timeout : .failed
            errorMessage = localization.format("保存終了エラー: %@", error.localizedDescription)
        }
        await poll()
        return failure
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
            let result = try await pcapAnalysisService.read(url: url)
            rows = result.packets.map(PacketRow.init)
            importedFile = url
            importHasMore = result.hasMore
            revision += 1
            destination = .packets
        } catch { errorMessage = error.localizedDescription }
    }

    private(set) var sharingObservation: SharingObservation?
    private(set) var checkingSharing = false

    func inspectSharing() async {
        guard !checkingSharing else { return }
        pendingSharingCheck = nil
        checkingSharing = true
        defer { checkingSharing = false }
        let name = selectedUplink
        sharingObservation = nil
        do {
            let result = try await SharingSetup.inspect(uplink: name, policy: securityPolicy)
            guard selectedUplink == name else { return }
            sharingObservation = result
            suggestCaptureBridge()
        } catch let error as SecurityPolicyError {
            errorMessage = error.localizedErrorDescription(using: localization)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private var pendingSharingCheck: String?
    private var openingSharingSettings = false

    func openSystemSettings(usbSettings: Bool = false) {
        guard !openingSharingSettings else { return }
        pendingSharingCheck = nil
        openingSharingSettings = true
        sharingObservation = nil
        let uplink = selectedUplink
        Task {
            defer { openingSharingSettings = false }
            do {
                if usbSettings {
                    try await SharingSetup.openUSBSettings(uplink: uplink, policy: securityPolicy,
                        currentSelection: { self.selectedUplink }) { NSWorkspace.shared.open($0) }
                    return
                }
                try await SharingSetup.openSharingPane(uplink: uplink, policy: securityPolicy,
                                                    currentSelection: { self.selectedUplink }) {
                    NSWorkspace.shared.open($0)
                }
                if selectedUplink == uplink { pendingSharingCheck = uplink }
            } catch let error as SecurityPolicyError {
                errorMessage = error.localizedErrorDescription(using: localization)
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    func revealCapture() {
        guard let url = capture.files.last else { return }
        NSWorkspace.shared.activateFileViewerSelecting([url])
    }
}

extension AppModel {
    private var evidenceURL: URL {
        ProxyCAManager.defaultConfigDirectory().appendingPathComponent("Reports/latest.json")
    }

    func deviceReport(_ profile: DeviceBaselineProfile, after: Date, through: Date, japanese: Bool) async throws -> DeviceEvidenceReport {
        let (db, _) = try await ensureFlowServices()
        let report = try await DeviceEvidenceReport.read(database: db, profile: profile, profiles: baselineProfiles,
            after: after, through: through, japanese: japanese, policy: securityPolicy)
        dashboardEvaluation = report.evaluation
        dashboardReports += 1
        return report
    }

    func saveDeviceReport(_ report: DeviceEvidenceReport) async throws {
        try await report.save(to: evidenceURL, policy: securityPolicy)
    }

    func loadDeviceReport() async throws -> DeviceEvidenceReport {
        let report = try await DeviceEvidenceReport.load(from: evidenceURL, policy: securityPolicy)
        dashboardEvaluation = report.evaluation
        return report
    }

    func explainReport(_ report: DeviceEvidenceReport, limit: Int) async throws -> DeviceEvidenceReport {
        var config = aiConfig
        if limit > 0 { config.localOutputTokenLimit = limit }
        return try await report.explained(client: aiClient, configuration: config)
    }
}

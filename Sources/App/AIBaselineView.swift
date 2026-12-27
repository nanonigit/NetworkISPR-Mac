import SwiftUI
import NetworkISPRCore

struct AIBaselineView: View {
    @Bindable var model: AppModel
    @State private var tab: SectionTab = .baseline

    // Baseline form
    @State private var deviceIdentifier = "ALL"
    @State private var targetMinutes = 30
    @State private var editedConditions: String?
    private var conditionsNote: String { editedConditions ?? model.localization.text("通常待機・基本操作") }
    @State private var selectedProfileID: String?
    @State private var evaluationReport: BaselineEvaluationReport?

    // AI Assistant form
    @State private var apiKeyInput = ""
    @State private var customQuestion = ""
    @State private var reportText = ""
    @State private var lastUsage: AIUsageEstimate?
    @State private var localModels: [String] = []
    @State private var aiTask: Task<Void, Never>?
    @State private var aiDraft = ""
    @State private var aiIsStopping = false
    @State private var aiWasCancelled = false
    @State private var isGeneratingOfflineReport = false

    enum SectionTab: String, CaseIterable, Identifiable {
        case baseline = "機器ベースライン・異常候補 (G20)"
        case aiAssistant = "AI解析・レポート (G10-G12)"
        case evidence = "G12 · 根拠レポート / Evidence"
        var id: String { rawValue }
    }

    // Translate generated reasons at display time. Preserve stored profiles and user notes.
    private func baselineReason(_ reason: String) -> String {
        guard model.localization.resolvedLanguage == .english else { return reason }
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
            return model.localization.text(part)
        }.joined(separator: ", ")
    }

    var body: some View {
        VStack(spacing: 0) {
            Picker("機能切替", selection: $tab) {
                ForEach(SectionTab.allCases) { item in
                    Text(model.localization.text(item.rawValue)).tag(item)
                }
            }
            .labelsHidden()
            .pickerStyle(.segmented)
            .padding(14)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    switch tab {
                    case .evidence: EvidencePanel(model: model)
                    case .baseline: baselineSection.task { await model.refreshFlows() }
                    case .aiAssistant:
                        aiAssistantSection.onDisappear { aiTask?.cancel() }
            .onChange(of: model.emergencyGeneration) { aiTask?.cancel() }
                    }
                }
                .padding(20)
            }
        }
    }

    // MARK: - Device Baseline (G20)
    private var baselineSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            GroupBox("機器ごとの正常通信プロファイルを学習") {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Menu(model.localization.text("Observed clients")) {
                            ForEach(Array(Set(model.flows.compactMap(\.clientAddress))).sorted(), id: \.self) { address in
                                Button(address) { deviceIdentifier = address }
                            }
                        }.fixedSize()
                        TextField("機器識別子（IPまたはALL）", text: $deviceIdentifier)
                        LabeledContent("目標学習時間 (分)") {
                            TextField("分", value: $targetMinutes, format: .number).frame(width: 64)
                        }
                    }
                    HStack {
                        TextField("観測条件メモ（待機・操作・再起動など）", text: Binding(get: { conditionsNote }, set: { editedConditions = $0 }))
                        Button("Learn from saved flows") {
                            let identifier = deviceIdentifier
                            let minutes = targetMinutes
                            let conditions = conditionsNote
                            Task {
                                if let id = await model.learnStoredBaseline(
                                    deviceIdentifier: identifier, minutes: minutes, conditions: conditions
                                ) {
                                    selectedProfileID = id
                                }
                            }
                        }
                        .isprProminentButton()
                        .disabled(model.baselineLearning || deviceIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                    Text(model.localization.text("Addresses are observations, not device identities. ALL combines devices."))
                        .isprFont(.caption).foregroundStyle(.secondary)
                    Text("監視中の通信は自動で正常プロファイルへ取り込みません。再学習は明示的に実行してください。")
                        .isprFont(.caption).foregroundStyle(.secondary)
                }.padding(8)
            }

            if model.baselineProfiles.isEmpty {
                Text("保存済みの正常プロファイルはまだありません。").foregroundStyle(.secondary)
            } else {
                GroupBox("保存済みプロファイル (\(model.baselineProfiles.count))") {
                    VStack(alignment: .leading, spacing: 10) {
                        ForEach(model.baselineProfiles) { profile in
                            HStack(alignment: .top) {
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack {
                                        Text(profile.deviceIdentifier).isprFont(.headline)
                                        if profile.isInsufficientData {
                                            Text("学習不足")
                                                .isprFont(.caption2, weight: .bold)
                                                .padding(.horizontal, 6).padding(.vertical, 2)
                                                .background(Color.orange.opacity(0.2), in: Capsule())
                                                .foregroundStyle(.orange)
                                        }
                                    }
                                    Text("サンプル: \(profile.sampleFlowCount)件 / ホスト: \(profile.knownHosts.count)件 / 観測幅: \(Int(profile.observedSpanSeconds))秒")
                                        .isprFont(.caption).foregroundStyle(.secondary)
                                    BaselineVersionView(profile: profile, profiles: model.baselineProfiles, localization: model.localization)
                                    if let reason = profile.insufficiencyReason {
                                        Text(baselineReason(reason)).isprFont(.caption2).foregroundStyle(.orange)
                                    }
                                }
                                Spacer()
                                Button("異常候補を検出") {
                                    Task { evaluationReport = await model.evaluateStoredBaseline(profile) }
                                }
                                .isprProminentButton()
                                Button(role: .destructive) {
                                    if evaluationReport?.profile.id == profile.id { evaluationReport = nil }
                                    model.baselineProfiles.removeAll { $0.id == profile.id }
                                    model.saveBaselineProfiles()
                                } label: { Image(systemName: "trash") }
                                .disabled(model.baselineLearning)
                            }
                            .padding(8)
                            .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 8))
                        }
                    }.padding(6)
                }
            }

            if let report = evaluationReport {
                GroupBox("異常候補の検出結果（\(report.candidates.count)件 / 評価 \(report.evaluatedFlowCount)フロー）") {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("\(report.profile.deviceIdentifier) • \(report.profile.id)").isprFont(.caption, design: .monospaced)
                        Text(model.localization.text("Candidates are changes to review, not confirmed incidents."))
                        if let warn = report.insufficientBaselineWarning {
                            Text(warn).isprFont(.caption).foregroundStyle(.orange)
                        }
                        if report.evaluationTruncated {
                            Text("Only the 500 most recent matching flows were evaluated. Frequency comparison was skipped.")
                                .isprFont(.caption).foregroundStyle(.orange)
                        }
                        if report.candidates.isEmpty {
                            Text("基準から逸脱する異常候補は検出されませんでした。").foregroundStyle(.secondary)
                        } else {
                            ForEach(report.candidates) { c in
                                VStack(alignment: .leading, spacing: 3) {
                                    HStack {
                                        Text(c.severity.rawValue.uppercased()).isprFont(.caption2, weight: .bold).foregroundStyle(.orange)
                                        Button("Flow ID: \(c.flowID)") { Task { await model.inspectEvidence(c) } }
                                            .buttonStyle(.link).isprFont(.caption, design: .monospaced)
                                    }
                                    Text("観測事実: \(c.observedFact)").isprFont(.caption)
                                    Text(c.baselineReference).isprFont(.caption)
                                    CandidateExplanation(model: model, candidate: c)
                                    Text("推測候補: \(c.hypothesisNote)").isprFont(.caption2).foregroundStyle(.secondary)
                                }
                                .padding(8)
                                .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 6))
                            }
                        }
                    }.padding(8)
                }
            }
        }
    }

    // MARK: - AI Assistant & Report (G10 / G11 / G12)
    private var aiAssistantSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            GroupBox("AIプロバイダ設定（Cloud 4系統 / Local 4系統）") {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Picker("Provider", selection: $model.aiConfig.kind) {
                            ForEach(AIProviderKind.allCases) { kind in
                                Text("\(kind.rawValue) (\(kind.isLocal ? "Local" : "Cloud"))").tag(kind)
                            }
                        }
                        .onChange(of: model.aiConfig.kind) { _, newKind in
                            localModels = []
                            model.aiConfig.baseURL = newKind.defaultBaseURL
                            model.aiConfig.model = newKind.defaultModel
                        }
                        TextField("Model", text: $model.aiConfig.model).textFieldStyle(.roundedBorder)
                    }
                    HStack {
                        TextField("Base URL", text: $model.aiConfig.baseURL).textFieldStyle(.roundedBorder)
                            .onChange(of: model.aiConfig.baseURL) { _, _ in localModels = [] }
                        if model.aiConfig.kind.isLocal {
                            Button("ローカルモデル検出") {
                                Task { await detectLocalModels() }
                            }
                        }
                    }
                    if !localModels.isEmpty {
                        Picker("検出済みモデル", selection: $model.aiConfig.model) {
                            ForEach(localModels, id: \.self) { m in Text(m).tag(m) }
                        }
                    }
                    if !model.aiConfig.kind.isLocal {
                        HStack {
                            SecureField("APIキー（macOS Keychainに安全保存）", text: $apiKeyInput)
                                .textFieldStyle(.roundedBorder)
                            Button("Keychainへ保存") {
                                do {
                                    try KeychainSecretStore().save(secret: apiKeyInput, account: model.aiConfig.kind.rawValue)
                                    apiKeyInput = ""
                                } catch {
                                    model.errorMessage = error.localizedDescription
                                }
                            }
                            .disabled(apiKeyInput.isEmpty)
                        }
                        Toggle("機密マスク後の通信データを外部クラウドAIへ送信することを明示的に承認する", isOn: $model.aiConfig.explicitSendApproved)
                            .foregroundStyle(.orange)
                    }
                    Toggle("送信前に認証ヘッダー・トークン・APIキーを自動マスキングする", isOn: $model.aiConfig.maskSensitiveBeforeSend)
                }.padding(8)
            }

            HStack(spacing: 12) {
                Button("オフライン根拠レポート生成（外部送信なし）") {
                    isGeneratingOfflineReport = true
                    let baselineReport = evaluationReport
                    Task {
                        defer { isGeneratingOfflineReport = false }
                        do {
                            reportText = try await model.generateOfflineFlowReport(baselineReport: baselineReport)
                            lastUsage = nil
                            aiWasCancelled = false
                        } catch {
                            model.errorMessage = error.localizedDescription
                        }
                    }
                }
                .isprProminentButton()
                .disabled(aiTask != nil || isGeneratingOfflineReport)

                if aiTask != nil {
                    Button(role: .cancel) {
                        aiIsStopping = true
                        aiTask?.cancel()
                    } label: {
                        Label(LocalizedStringKey(aiIsStopping ? "AI解析を停止中" : "AI解析を停止"), systemImage: "stop.circle")
                    }
                    .disabled(aiIsStopping)
                } else {
                    Button(action: startAIAnalysis) {
                        Label("AIで深掘り解析を実行", systemImage: "sparkles")
                    }
                    .disabled(isGeneratingOfflineReport || (!model.aiConfig.kind.isLocal && !model.aiConfig.explicitSendApproved))
                }

                Spacer()

                if !reportText.isEmpty && aiDraft.isEmpty {
                    Button("レポートをコピー") {
                        let report = reportText
                        Task { await model.copyTrafficReport(report) }
                    }
                }
            }

            TextField("AIへの追加質問（任意。例：不審な外部送信の優先確認順を教えて）", text: $customQuestion)
                .textFieldStyle(.roundedBorder)

            if aiWasCancelled {
                Text("AI解析を停止しました。")
                    .foregroundStyle(.secondary)
                    .accessibilityAddTraits(.updatesFrequently)
            }

            if let usage = lastUsage, aiDraft.isEmpty {
                Text(String(format: "推定使用量: 入力 %d tok / 出力 %d tok · 概算料金: $%.5f", usage.promptTokens, usage.completionTokens, usage.estimatedUSD))
                    .isprFont(.caption).foregroundStyle(.secondary)
            }

            let visibleReport = aiDraft.isEmpty ? reportText : aiDraft
            if !visibleReport.isEmpty {
                TextEditor(text: .constant(visibleReport))
                    .isprFont(.caption, design: .monospaced)
                    .frame(minHeight: 260)
                    .border(.quaternary)
            }
        }
    }

    private func detectLocalModels() async {
        let request = model.aiConfig
        localModels = []
        do {
            let found = try await model.listLocalAIModels()
            guard model.aiConfig == request else { return }
            localModels = found
            if let first = found.first, !found.contains(request.model) {
                model.aiConfig.model = first
            }
        } catch {
            guard model.aiConfig == request else { return }
            model.errorMessage = error.localizedDescription
        }
    }

    private func startAIAnalysis() {
        guard aiTask == nil else { return }
        aiWasCancelled = false
        let question = customQuestion
        let baselineReport = evaluationReport
        aiTask = Task {
            defer {
                aiTask = nil
                aiIsStopping = false
                aiDraft = ""
            }
            do {
                let result = try await model.runAIAnalysis(question: question, baselineReport: baselineReport) { chunk in
                    guard !Task.isCancelled else { return }
                    aiDraft.append(chunk)
                }
                try Task.checkCancellation()
                reportText = result.text
                lastUsage = result.usage
            } catch {
                if Task.isCancelled || error is CancellationError {
                    aiWasCancelled = true
                } else {
                    model.errorMessage = error.localizedDescription
                }
            }
        }
    }
}

private struct BaselineVersionView: View {
    let profile: DeviceBaselineProfile
    let profiles: [DeviceBaselineProfile]
    let localization: Localization

    var body: some View {
        VStack(alignment: .leading) {
            Text("\(profile.id.prefix(8)) • \(profile.conditionsNote)")
            if let start = profile.trainingStartedAt, let end = profile.trainingEndedAt {
                Text("\(start.formatted()) → \(end.formatted())")
            }
            if let change = BaselineChange(current: profile, profiles: profiles) {
                let old = change.previous
                DisclosureGroup("\(localization.text("Compare versions")) • \(old.id.prefix(8)) → \(profile.id.prefix(8))") {
                    VStack(alignment: .leading) {
                        Text("Host + \(change.addedHosts.joined(separator: ", "))")
                        Text("Host − \(change.removedHosts.joined(separator: ", "))")
                        Text("Protocol + \(change.addedProtocols.joined(separator: ", "))")
                        Text("Protocol − \(change.removedProtocols.joined(separator: ", "))")
                        Text("HTTP \(old.knownMethods.joined(separator: ", ")) → \(profile.knownMethods.joined(separator: ", "))")
                        Text("Flows/min \(old.flowsPerMinute.formatted()) → \(profile.flowsPerMinute.formatted())")
                        Text("B/flow \(old.averageBytesPerFlow.formatted()) → \(profile.averageBytesPerFlow.formatted())")
                        Text("Max B \(old.maxObservedBytes) → \(profile.maxObservedBytes)")
                    }.textSelection(.enabled)
                }
            }
        }.isprFont(.caption)
    }
}

private struct CandidateExplanation: View {
    let model: AppModel
    let candidate: AnomalyCandidate
    @State private var answer = ""
    @State private var failure = ""
    @State private var task: Task<Void, Never>?

    var body: some View {
        VStack(alignment: .leading) {
            Button(model.localization.text("Explain with local AI")) {
                answer = ""
                failure = ""
                task = Task {
                    defer { task = nil }
                    do {
                        let text = try await model.explainCandidate(candidate)
                        try Task.checkCancellation()
                        answer = text
                    } catch {
                        if !Task.isCancelled { failure = error.localizedDescription }
                    }
                }
            }.disabled(task != nil)
            if task != nil { ProgressView().controlSize(.small) }
            if !failure.isEmpty { Text(failure).foregroundStyle(.orange) }
            if !answer.isEmpty {
                Text("\(model.localization.text("AI interpretation")) • Flow ID: \(candidate.flowID)").bold()
                Text(answer).textSelection(.enabled)
            }
        }.isprFont(.caption).onDisappear { task?.cancel() }
            .onChange(of: model.emergencyGeneration) { task?.cancel() }
    }
}

private struct EvidencePanel: View {
    let model: AppModel
    @State private var profile: DeviceBaselineProfile?
    @State private var start = Date()
    @State private var end = Date()
    @State private var japanese = true
    @State private var report: DeviceEvidenceReport?
    @State private var status = ""
    @State private var limit = 0
    @State private var work: Task<Void, Never>?

    private func label(_ ja: String, _ en: String) -> String {
        model.localization.resolvedLanguage == .japanese ? ja : en
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Menu(profile.map { "\($0.deviceIdentifier) · \($0.id.prefix(8))" } ?? label("機器と基準を選択", "Select device and baseline")) {
                    ForEach(model.baselineProfiles) { item in
                        Button("\(item.deviceIdentifier) · \(item.id.prefix(8))") {
                            profile = item
                            start = item.trainingEndedAt ?? item.createdAt
                            end = Date()
                            report = nil
                        }
                    }
                }
                Picker(label("出力言語", "Output language"), selection: $japanese) {
                    Text("日本語").tag(true)
                    Text("English").tag(false)
                }.pickerStyle(.segmented)
            }
            HStack {
                DatePicker(label("開始後", "After"), selection: $start)
                DatePicker(label("終了まで", "Through"), selection: $end)
                Button(label("解析・生成", "Generate")) {
                    guard let profile else { return }
                    run { report = try await model.deviceReport(profile, after: start, through: end, japanese: japanese) }
                }.disabled(profile == nil || start >= end)
                Button(label("再読込", "Reload")) {
                    run {
                        let saved = try await model.loadDeviceReport()
                        profile = saved.evaluation.profile
                        start = saved.after
                        end = saved.through
                        japanese = saved.japanese
                        report = saved
                    }
                }
            }
            if let report, report.japanese == japanese, report.after == max(start, profile?.trainingEndedAt ?? profile?.createdAt ?? start), report.through == end {
                HStack {
                    Button(label("ローカルAI解析", "Local AI analysis")) {
                        run { self.report = try await model.explainReport(report, limit: limit) }
                    }.disabled(report.evaluation.candidates.isEmpty)
                    TextField("Tokens", value: $limit, format: .number).frame(width: 65)
                    Text(label("上限（0で既定）", "Limit (0 default)"))
                    Button(label("最新1件を保存", "Save latest (replace)")) {
                        run { try await model.saveDeviceReport(report); status = label("保存済み", "Saved") }
                    }
                    Button(label("Markdownをコピー", "Copy Markdown")) {
                        Task { await model.copyTrafficReport(report.markdown) }
                    }
                }
                ScrollView(.horizontal) {
                    HStack {
                        ForEach(report.evaluation.candidates) { c in
                            Button("Flow ID: \(c.flowID)") { Task { await model.inspectEvidence(c) } }.buttonStyle(.link)
                        }
                    }
                }
                Text(report.markdown).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .disabled(work != nil)
        .onAppear { japanese = model.localization.resolvedLanguage == .japanese }
        .onDisappear { work?.cancel() }
            .onChange(of: model.emergencyGeneration) { work?.cancel() }
        .safeAreaInset(edge: .top) {
            HStack {
                if work != nil { Button(label("停止", "Stop")) { work?.cancel() } }
                Text(status)
            }
        }
    }

    private func run(_ action: @escaping @MainActor () async throws -> Void) {
        guard work == nil else { return }
        status = ""
        work = Task { @MainActor in
            defer { work = nil }
            do { try await action() }
            catch { status = Task.isCancelled ? label("停止・未完了", "Stopped — incomplete") : error.localizedDescription }
        }
    }
}

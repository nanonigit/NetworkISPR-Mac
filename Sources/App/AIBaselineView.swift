import SwiftUI
import AppKit
import NetworkISPRCore

struct AIBaselineView: View {
    @Bindable var model: AppModel
    @State private var tab: SectionTab = .baseline

    // Baseline form
    @State private var deviceIdentifier = "ALL"
    @State private var targetMinutes = 30
    @State private var conditionsNote = "通常待機・基本操作"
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
        var id: String { rawValue }
    }

    var body: some View {
        VStack(spacing: 0) {
            Picker("機能切替", selection: $tab) {
                ForEach(SectionTab.allCases) { item in
                    Text(item.rawValue).tag(item)
                }
            }
            .labelsHidden()
            .pickerStyle(.segmented)
            .padding(14)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    switch tab {
                    case .baseline: baselineSection
                    case .aiAssistant:
                        aiAssistantSection.onDisappear { aiTask?.cancel() }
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
                        TextField("機器識別子（IPまたはALL）", text: $deviceIdentifier)
                        LabeledContent("目標学習時間 (分)") {
                            TextField("分", value: $targetMinutes, format: .number).frame(width: 64)
                        }
                    }
                    HStack {
                        TextField("観測条件メモ（待機・操作・再起動など）", text: $conditionsNote)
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
                        .buttonStyle(.borderedProminent)
                        .disabled(model.baselineLearning)
                    }
                    Text("監視中の通信は自動で正常プロファイルへ取り込みません。再学習は明示的に実行してください。")
                        .font(.caption).foregroundStyle(.secondary)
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
                                        Text(profile.deviceIdentifier).font(.headline)
                                        if profile.isInsufficientData {
                                            Text("学習不足")
                                                .font(.caption2.bold())
                                                .padding(.horizontal, 6).padding(.vertical, 2)
                                                .background(Color.orange.opacity(0.2), in: Capsule())
                                                .foregroundStyle(.orange)
                                        }
                                    }
                                    Text("サンプル: \(profile.sampleFlowCount)件 / ホスト: \(profile.knownHosts.count)件 / 観測幅: \(Int(profile.observedSpanSeconds))秒")
                                        .font(.caption).foregroundStyle(.secondary)
                                    if let reason = profile.insufficiencyReason {
                                        Text(reason).font(.caption2).foregroundStyle(.orange)
                                    }
                                }
                                Spacer()
                                Button("異常候補を検出") {
                                    Task { evaluationReport = await model.evaluateStoredBaseline(profile) }
                                }
                                .buttonStyle(.borderedProminent)
                                Button(role: .destructive) {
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
                        if let warn = report.insufficientBaselineWarning {
                            Text(warn).font(.caption).foregroundStyle(.orange)
                        }
                        if report.evaluationTruncated {
                            Text("Only the 500 most recent matching flows were evaluated. Frequency comparison was skipped.")
                                .font(.caption).foregroundStyle(.orange)
                        }
                        if report.candidates.isEmpty {
                            Text("基準から逸脱する異常候補は検出されませんでした。").foregroundStyle(.secondary)
                        } else {
                            ForEach(report.candidates) { c in
                                VStack(alignment: .leading, spacing: 3) {
                                    HStack {
                                        Text(c.severity.rawValue.uppercased()).font(.caption2.bold()).foregroundStyle(.orange)
                                        Text("Flow ID: \(c.flowID)").font(.caption.monospaced())
                                    }
                                    Text("観測事実: \(c.observedFact)").font(.caption)
                                    Text("推測候補: \(c.hypothesisNote)").font(.caption2).foregroundStyle(.secondary)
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
                            model.aiConfig.baseURL = newKind.defaultBaseURL
                            model.aiConfig.model = newKind.defaultModel
                        }
                        TextField("Model", text: $model.aiConfig.model).textFieldStyle(.roundedBorder)
                    }
                    HStack {
                        TextField("Base URL", text: $model.aiConfig.baseURL).textFieldStyle(.roundedBorder)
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
                .buttonStyle(.borderedProminent)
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
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(reportText, forType: .string)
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
                    .font(.caption).foregroundStyle(.secondary)
            }

            let visibleReport = aiDraft.isEmpty ? reportText : aiDraft
            if !visibleReport.isEmpty {
                TextEditor(text: .constant(visibleReport))
                    .font(.caption.monospaced())
                    .frame(minHeight: 260)
                    .border(.quaternary)
            }
        }
    }

    private func detectLocalModels() async {
        do {
            localModels = try await model.listLocalAIModels()
            if let first = localModels.first {
                model.aiConfig.model = first
            }
        } catch {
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

import SwiftUI
import NetworkISPRCore

/// Beginner-friendly "Easy Check Mode" dashboard shown when `model.uiMode == .simple`.
/// Preserves all safety guardrails: explicit permission consent, never auto-modifying host network settings,
/// Cloud AI send approval gate, and emergency fault kill-switch banner.
struct SimpleDashboardView: View {
    @Bindable var model: AppModel
    let metricsSnapshot: DashboardMetricsSnapshot

    @State private var selectedGoal: SimpleAuditGoal = .thisMac
    @State private var showAdvancedOptions = false

    private var ja: Bool { model.localization.resolvedLanguage == .japanese }
    private func t(_ j: String, _ e: String) -> String { ja ? j : e }

    private var auditSummary: SimpleAuditSummary {
        SimpleAuditSummaryBuilder.build(
            flows: model.allFlows,
            packets: model.rows.map(\.packet),
            baselines: model.baselineProfiles
        )
    }

    private var recommendedInterface: String? {
        SimpleAuditSummaryBuilder.recommendedCaptureInterface(
            from: model.snapshot,
            observedBridge: model.observedBridge
        )
    }

    var body: some View {
        let summary = auditSummary
        VStack(alignment: .leading, spacing: 18) {
            goalPickerSection
            actionStepSection.environment(\.boardControls, false)
            Text(t("簡易判定は最新の取得分のみ", "Quick assessment uses the loaded preview only") + " · HTTP \(model.allFlows.count) / PCAP \(model.rows.count)").isprFont(.caption)
            trafficLightResultSection(summary).environment(\.boardControls, false)
        }
        .onAppear {
            if model.mode == .capture { selectedGoal = .externalDevice }
        }
    }

    // MARK: - Step 1: 3-Choice Goal Picker

    private var goalPickerSection: some View {
        ISPRCard(
            title: t("① やりたいことを選ぶ", "1. Choose What You Want to Check"),
            subtitle: t("専門設定はおすすめ値を自動入力します。あとからいつでも Advanced モードに切り替えられます。", "Recommended settings are filled automatically. You can switch to Advanced mode anytime."),
            actionTitle: t("Advanced へ切替", "Switch to Advanced"),
            action: { model.uiMode = .advanced }
        ) {
            LazyVGrid(columns: [
                GridItem(.adaptive(minimum: 190 * model.fontScale), spacing: 12, alignment: .top)
            ], spacing: 12) {
                goalCard(
                    goal: .thisMac,
                    icon: "laptopcomputer",
                    title: t("このMacの通信をチェック", "Check This Mac"),
                    detail: t("ローカルプロキシ（推奨設定）でアプリやブラウザの通信を確認します。", "Inspect HTTP/HTTPS traffic using the recommended local proxy.")
                )
                goalCard(
                    goal: .externalDevice,
                    icon: "iphone.and.arrow.forward",
                    title: t("スマホ・別端末をチェック", "Check Phone / IoT Device"),
                    detail: t("おすすめの共有回線を自動選択し、別端末の通信を観測します。", "Auto-selects the recommended interface to inspect another device.")
                )
                goalCard(
                    goal: .inspectFile,
                    icon: "doc.text.magnifyingglass",
                    title: t("通信ファイルを診断", "Inspect PCAP / HAR File"),
                    detail: t("保存済みの PCAP や HAR ファイルを1クリックで読み込んで診断します。", "Open an existing PCAP or HAR file for instant offline analysis.")
                )
            }
        }
    }

    private func goalCard(goal: SimpleAuditGoal, icon: String, title: String, detail: String) -> some View {
        let isSelected = (selectedGoal == goal)
        return Button {
            selectedGoal = goal
            applyRecommendedDefaults(for: goal)
        } label: {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Image(systemName: icon)
                        .isprFont(.title2)
                        .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                    Spacer()
                    Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                        .foregroundStyle(isSelected ? Color.accentColor : Color.secondary.opacity(0.45))
                }
                Text(title)
                    .isprFont(.headline)
                    .foregroundStyle(.primary)
                    .multilineTextAlignment(.leading)
                Text(detail)
                    .isprFont(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.leading)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(14)
            .frame(maxWidth: .infinity, minHeight: 112, alignment: .topLeading)
            .background(
                isSelected ? Color.accentColor.opacity(0.10) : Color(nsColor: .windowBackgroundColor).opacity(0.65),
                in: RoundedRectangle(cornerRadius: 10)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10)
                    .strokeBorder(isSelected ? Color.accentColor : Color.secondary.opacity(0.25), lineWidth: isSelected ? 1.6 : 1)
            )
        }
        .buttonStyle(.plain)
    }

    // MARK: - Step 2: Minimal Guided Action

    private var actionStepSection: some View {
        ISPRCard(
            title: t("② チェックを開始する", "2. Start Your Check"),
            subtitle: t("ネットワーク設定を自動で書き換えることはありません。", "Host network settings are never modified automatically.")
        ) {
            VStack(alignment: .leading, spacing: 14) {
                switch selectedGoal {
                case .thisMac:
                    thisMacActionBody
                case .externalDevice:
                    externalDeviceActionBody
                case .inspectFile:
                    inspectFileActionBody
                }
            }
        }
    }

    private var thisMacActionBody: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                ISPRStatusBadge(
                    label: model.proxyStatus.isRunning ? t("チェック中（プロキシ稼働）", "Checking (Proxy Active)") : t("待機中", "Ready"),
                    status: model.proxyStatus.isRunning ? .active : .standby
                )
                Text(t(
                    "推奨プロキシ: \(model.proxyListenHost):\(model.proxyListenPort)",
                    "Recommended proxy: \(model.proxyListenHost):\(model.proxyListenPort)"
                ))
                .isprFont(.caption, design: .monospaced)
                .foregroundStyle(.secondary)
            }

            HStack(spacing: 12) {
                ProxyLifecycleButton(model: model) {
                    model.mode = .intercept
                    Task { await model.start() }
                }
                .controlSize(.large)

                Button(t("通信一覧を見る", "Open HTTP Flows")) {
                    model.destination = .flows
                }
            }

            DisclosureGroup(t("詳細設定（任意）", "Advanced Options (Optional)"), isExpanded: $showAdvancedOptions) {
                HStack(spacing: 12) {
                    TextField("Host", text: $model.proxyListenHost)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 130)
                        .disabled(model.proxyStatus.isRunning)
                    TextField("Port", value: $model.proxyListenPort, format: .number)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 80)
                        .disabled(model.proxyStatus.isRunning)
                    Picker("", selection: $model.proxyMode) {
                        Text("Regular").tag(ProxyMode.regular)
                        Text("Transparent").tag(ProxyMode.transparent)
                    }
                    .labelsHidden()
                    .pickerStyle(.segmented)
                    .frame(width: 190)
                    .disabled(model.proxyStatus.isRunning)
                }
                .padding(.top, 8)
            }
            .isprFont(.caption)
        }
    }

    private var externalDeviceActionBody: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                if let iface = model.selectedInterface.isEmpty ? recommendedInterface : model.selectedInterface {
                    ISPRStatusBadge(
                        label: t("自動選択回線: \(iface)", "Auto-selected: \(iface)"),
                        status: .primary,
                        icon: "wifi"
                    )
                } else {
                    ISPRStatusBadge(
                        label: t("回線を検出中", "Detecting interface"),
                        status: .unverified
                    )
                }
                Spacer()
                Button(t("接続ガイドを開く（初回セットアップ）", "Open Setup Guide")) {
                    model.destination = .setup
                }
                .buttonStyle(.link)
                .isprFont(.caption)
            }

            Toggle(
                t("選択した回線の対象機器を管理しているか、検証許可を得ています", "I manage this device or have permission to inspect its traffic"),
                isOn: $model.authorized
            )
            .disabled(model.capture.isRunning || model.isBusy)

            HStack(spacing: 12) {
                if model.capture.isRunning {
                    Button(role: .destructive) {
                        Task { await model.stop() }
                    } label: {
                        Label(t("チェックを停止", "Stop Check"), systemImage: "stop.fill")
                    }
                    .isprProminentButton(destructive: true)
                    .controlSize(.large)
                } else {
                    Button {
                        if model.selectedInterface.isEmpty, let rec = recommendedInterface {
                            model.selectedInterface = rec
                        }
                        model.mode = .capture
                        Task { await model.start() }
                    } label: {
                        Label(t("チェックを開始", "Start Check"), systemImage: "play.fill")
                    }
                    .isprProminentButton()
                    .controlSize(.large)
                    .disabled((model.selectedInterface.isEmpty && recommendedInterface == nil) || !model.authorized || model.isBusy)
                }

                Button(t("パケット一覧を見る", "Open Packets")) {
                    model.destination = .packets
                }
            }

            DisclosureGroup(t("詳細設定（任意）", "Advanced Options (Optional)"), isExpanded: $showAdvancedOptions) {
                VStack(alignment: .leading, spacing: 10) {
                    Picker(t("取得インターフェース", "Interface"), selection: $model.selectedInterface) {
                        Text(t("選択してください", "Select interface")).tag("")
                        ForEach(model.snapshot?.interfaces ?? []) { item in
                            Text("\(item.displayName) (\(item.name))").tag(item.name)
                        }
                    }
                    .disabled(model.capture.isRunning || model.isBusy)
                    .onChange(of: model.selectedInterface) { model.authorized = false }

                    TextField(t("対象端末のIPv4（空欄なら全端末）", "Client IPv4 (blank for all devices)"), text: $model.captureClientIPv4)
                        .textFieldStyle(.roundedBorder)
                        .disabled(model.capture.isRunning || model.isBusy)

                    Picker(t("256 MiB保存上限の動作", "256 MiB Storage Limit Behavior"), selection: $model.pcapLimitMode) {
                        Text(t("上限停止（証跡保全）", "Stop at Limit (Preserve Evidence)")).tag(PCAPStorageLimitMode.stopAtLimit)
                        Text(t("リングバッファ上書き（常時監視）", "Ring Buffer Overwrite (Continuous)")).tag(PCAPStorageLimitMode.ringBufferOverwrite)
                    }
                    .disabled(model.capture.isRunning || model.isBusy)
                }
                .padding(.top, 8)
            }
            .isprFont(.caption)
        }
    }

    private var inspectFileActionBody: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(t(
                "手元の HAR（ブラウザやプロキシの通信記録）または classic PCAP ファイルを読み込むと、下の診断結果が自動で更新されます。",
                "Load a HAR or classic PCAP file to immediately update the diagnosis below."
            ))
            .isprFont(.callout)
            .foregroundStyle(.secondary)

            HStack(spacing: 12) {
                Button {
                    model.importHAR()
                } label: {
                    Label(t("HARファイルを読み込んで診断", "Open HAR File"), systemImage: "globe")
                }
                .isprProminentButton()
                .controlSize(.large)

                Button {
                    model.choosePCAP()
                } label: {
                    Label(t("PCAPファイルを読み込んで診断", "Open PCAP File"), systemImage: "waveform.path")
                }
                .buttonStyle(.bordered)
                .controlSize(.large)
                .disabled(model.isBusy || model.capture.isRunning)
            }
        }
    }

    // MARK: - Step 3: Traffic-Light Diagnosis & Friendly 3-Line Summary

    private func trafficLightResultSection(_ summary: SimpleAuditSummary) -> some View {
        let status = trafficLightSemanticStatus(summary.level)
        return ISPRCard(
            title: t("③ かんたん診断結果", "3. Easy Diagnosis Summary"),
            badgeText: trafficLightBadge(summary.level),
            badgeStatus: status,
            actionTitle: t("詳細を Advanced で見る", "Inspect in Advanced"),
            action: { model.uiMode = .advanced }
        ) {
            VStack(alignment: .leading, spacing: 14) {
                // Big Traffic-Light Status Banner
                HStack(spacing: 14) {
                    Image(systemName: trafficLightIcon(summary.level))
                        .isprFont(.heroIcon)
                        .foregroundStyle(status.color)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(summary.headline(japanese: ja))
                            .isprFont(.title3, weight: .bold)
                            .foregroundStyle(.primary)
                        Text(summary.subheadline(japanese: ja))
                            .isprFont(.callout)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer()
                }
                .padding(14)
                .background(status.color.opacity(0.10), in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(status.color.opacity(0.30), lineWidth: 1))

                // Friendly 3-Line Summary
                VStack(alignment: .leading, spacing: 10) {
                    summaryLine(
                        icon: "server.rack",
                        color: .blue,
                        label: t("主な通信先", "Top Destinations"),
                        value: summary.topDestinations.isEmpty
                            ? t("まだ観測されていません", "None observed yet")
                            : summary.topDestinations.map { "\($0.host) (\($0.count))" }.joined(separator: t("、", ", "))
                    )
                    Divider()
                    summaryLine(
                        icon: "checkmark.shield",
                        color: summary.level == .alert ? .red : (summary.level == .caution ? .orange : .green),
                        label: t("安全性チェック", "Safety Check"),
                        value: summary.safetySummary(japanese: ja)
                    )
                    Divider()
                    summaryLine(
                        icon: "waveform.and.magnifyingglass",
                        color: .purple,
                        label: t("いつもとの違い", "Compared to Normal"),
                        value: summary.baselineSummary(japanese: ja)
                    )
                }
                .padding(12)
                .background(Color(nsColor: .windowBackgroundColor).opacity(0.55), in: RoundedRectangle(cornerRadius: 8))

                // 1-Click AI Explanation & Escape Hatch
                HStack(spacing: 12) {
                    Button {
                        model.destination = .aiBaseline
                    } label: {
                        Label(t("AIにわかりやすく説明してもらう", "Ask AI to Explain Simply"), systemImage: "sparkles")
                    }
                    .isprProminentButton()

                    Button {
                        model.destination = .flows
                    } label: {
                        Label(t("通信の詳細を見る (\(summary.flowCount))", "View Flows (\(summary.flowCount))"), systemImage: "globe")
                    }
                    .buttonStyle(.bordered)

                    Spacer()

                    Button(t("Advanced（詳細モード）へ", "Open Advanced Mode")) {
                        model.uiMode = .advanced
                    }
                    .buttonStyle(.link)
                    .isprFont(.caption)
                }
            }
        }
    }

    private func summaryLine(icon: String, color: Color, label: String, value: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Label(label, systemImage: icon)
                .isprFont(.caption, weight: .semibold)
                .foregroundStyle(color)
                .frame(width: 130, alignment: .leading)
            Text(value)
                .isprFont(.callout)
                .foregroundStyle(.primary)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
    }

    private func applyRecommendedDefaults(for goal: SimpleAuditGoal) {
        guard !model.capture.isRunning, !model.proxyStatus.isRunning, !model.isBusy else { return }
        switch goal {
        case .thisMac:
            model.mode = .intercept
            if model.proxyListenHost.isEmpty { model.proxyListenHost = "127.0.0.1" }
            model.proxyMode = .regular
        case .externalDevice:
            model.mode = .capture
            if model.selectedInterface.isEmpty, let rec = recommendedInterface {
                model.selectedInterface = rec
            }
        case .inspectFile:
            break
        }
    }

    private func trafficLightSemanticStatus(_ level: SimpleTrafficLightLevel) -> ISPRSemanticStatus {
        switch level {
        case .idle: return .standby
        case .good: return .active
        case .caution: return .warning
        case .alert: return .error
        }
    }

    private func trafficLightIcon(_ level: SimpleTrafficLightLevel) -> String {
        switch level {
        case .idle: return "circle.dashed"
        case .good: return "checkmark.seal.fill"
        case .caution: return "exclamationmark.triangle.fill"
        case .alert: return "exclamationmark.octagon.fill"
        }
    }

    private func trafficLightBadge(_ level: SimpleTrafficLightLevel) -> String {
        switch level {
        case .idle: return t("待機中", "Idle")
        case .good: return t("良好", "OK")
        case .caution: return t("要確認", "Caution")
        case .alert: return t("要注意", "Alert")
        }
    }
}

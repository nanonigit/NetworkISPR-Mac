import SwiftUI
import NetworkISPRCore

struct RootView: View {
    @State private var columnVisibility: NavigationSplitViewVisibility = .all
    @Bindable var model: AppModel

    var body: some View {
        NavigationSplitView(columnVisibility: $columnVisibility) {
            List(model.visibleDestinations, selection: $model.destination) { item in
                Label(LocalizedStringKey(item.rawValue), systemImage: item.symbol)
                    .isprFont(.body)
                    .tag(item)
            }
            // The two modes have different row sets and ordering.
            .id(model.uiMode)
            .listStyle(.sidebar)
            .navigationTitle("NetworkISPR Mac")
            .safeAreaInset(edge: .top, spacing: 0) {
                ProductIdentityHeader(product: .ispr, japanese: model.localization.resolvedLanguage == .japanese).frame(maxWidth: .infinity, alignment: .leading)
            }
            .safeAreaInset(edge: .bottom) {
                VStack(alignment: .leading, spacing: 4) {
                    Label(LocalizedStringKey(model.capture.isRunning ? "キャプチャ中" : "解析停止中"),
                          systemImage: model.capture.isRunning ? "record.circle" : "pause.circle")
                        .foregroundStyle(model.capture.isRunning ? .green : .primary)
                    HStack(spacing: 6) {
                        Text(LocalizedStringKey("Phase 1–7 コア実装済み"))
                            .isprFont(.caption).foregroundStyle(.secondary)
                        Text(model.uiMode.rawValue)
                            .isprFont(.caption2, weight: .bold)
                            .padding(.horizontal, 5).padding(.vertical, 1)
                            .background(Color.accentColor.opacity(0.18), in: Capsule())
                    }
                }.frame(maxWidth: .infinity, alignment: .leading).padding()
            }
            .navigationSplitViewColumnWidth(min: 190, ideal: 215)
        } detail: {
            Group {
                switch model.destination ?? .dashboard {
                case .dashboard: DashboardView(model: model)
                case .setup: SetupWizardView(model: model)
                case .interfaces: InterfaceListView(model: model)
                case .packets: PacketListView(model: model)
                case .flows: HTTPFlowsView(model: model)
                case .rules: TrafficRulesView(model: model)
                case .securityTools: SecurityToolsView(model: model)
                case .security: SecuritySettingsView(model: model)
                case .aiBaseline: AIBaselineView(model: model)
                case .mcpAgent: MCPAgentView(model: model)
                case .development: DevelopmentView()
                }
            }
            .navigationTitle(model.localization.text((model.destination ?? .dashboard).rawValue))
            .toolbar {
                if columnVisibility == .detailOnly { ToolbarItem(placement: .navigation) { ProductIdentityHeader(product: .ispr, japanese: model.localization.resolvedLanguage == .japanese, compact: true) } }
                ToolbarItemGroup {
                    Picker("表示モード", selection: $model.uiMode) {
                        Text(LocalizedStringKey("Simple")).tag(UIComplexityMode.simple)
                        Text(LocalizedStringKey("Advanced")).tag(UIComplexityMode.advanced)
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 155)
                    .help(model.localization.text("Simple/Advanced表示切替"))

                    Menu {
                        Picker("外観", selection: $model.appearanceMode) {
                            Text(LocalizedStringKey("システム外観")).tag(AppAppearanceMode.system)
                            Text(LocalizedStringKey("ライトモード")).tag(AppAppearanceMode.light)
                            Text(LocalizedStringKey("ダークモード")).tag(AppAppearanceMode.dark)
                        }
                        .pickerStyle(.inline)
                        .labelsHidden()

                        Divider()

                        Section(model.localization.text("フォントサイズ") + " (\(model.fontScalePercentage)%)") {
                            ForEach(FontScalePreset.allCases) { preset in
                                Button {
                                    model.fontScale = preset.scale
                                } label: {
                                    if abs(model.fontScale - preset.scale) < 0.005 {
                                        Label(LocalizedStringKey(presetLabelKey(preset)), systemImage: "checkmark")
                                    } else {
                                        Text(LocalizedStringKey(presetLabelKey(preset)))
                                    }
                                }
                            }
                        }

                        Divider()

                        SettingsLink {
                            Label(LocalizedStringKey("フォント設定…"), systemImage: "textformat.size")
                        }
                    } label: { Text(model.localization.text("外観")) }

                    Menu {
                        Picker("言語", selection: $model.language) {
                            ForEach(InterfaceLanguage.allCases) { language in
                                Text(verbatim: language.menuName(using: model.localization)).tag(language)
                            }
                        }
                        .pickerStyle(.inline)
                        .labelsHidden()
                    } label: { Text(model.localization.text("言語")) }
                    DiscoveryControls(model: model)
                    Button { model.choosePCAP() } label: { Label("PCAPを開く", systemImage: "folder") }
                        .disabled(model.isBusy || model.capture.isRunning)
                    if model.capture.isRunning {
                        Button(role: .destructive) { Task { await model.stop() } } label: {
                            Label("解析を停止", systemImage: "stop.fill")
                        }
                    }
                }
            }
        }
        .font(.system(size: 13 * model.fontScale))
        .environment(\.isprFontScale, model.fontScale)
        .preferredColorScheme(model.preferredColorScheme)
        .onAppear { model.applyWindowAppearance() }
        .alert("操作を完了できません", isPresented: Binding(get: { model.errorMessage != nil }, set: { if !$0 { model.clearActionableError() } })) {
            if model.pendingApprovalShortcut != nil {
                Button(model.localization.text("承認画面を開く")) {
                    model.openApprovalPrefill()
                }
            }
            if let suggested = model.suggestedRetryPort {
                Button(
                    model.localization.resolvedLanguage == .japanese
                        ? "ポート \(suggested) に変更して再試行"
                        : "Switch to port \(suggested) & Retry"
                ) {
                    model.retryProxyWithSuggestedPort()
                }
            }
            Button("閉じる", role: .cancel) { model.clearActionableError() }
        } message: { Text(model.errorMessage ?? "") }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.didWakeNotification)) { _ in
            model.invalidatePathEvidence()
            Task { await model.refresh() }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task { await model.resumeSharingCheck() }
        }
        .task {
            await model.refresh()
            var ticks = 0
            while !Task.isCancelled {
                do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
                await model.poll()
                ticks += 1
                if ticks % 10 == 0 { await model.refresh() }
            }
        }
    }
    private func presetLabelKey(_ preset: FontScalePreset) -> String {
        switch preset {
        case .small: return "小 (85%)"
        case .standard: return "標準 (100%)"
        case .large: return "大 (115%)"
        case .extraLarge: return "特大 (130%)"
        }
    }
}

struct StatusRow: View {
    let title: String
    let value: String
    let symbol: String
    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Label(LocalizedStringKey(title), systemImage: symbol).frame(minWidth: 150, alignment: .leading)
            Spacer(minLength: 16)
            Text(verbatim: Localization.current.text(value.isEmpty ? "未検出" : value)).foregroundStyle(.secondary).textSelection(.enabled)
        }.padding(10)
    }
}

struct InterfaceListView: View {
    @Bindable var model: AppModel
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("このMacで観測したインターフェース").isprFont(.title2, weight: .bold)
            Text("アドレスや回線の存在は、対象機器からのインターネット疎通を証明しません。")
                .foregroundStyle(.secondary)
            Table(model.snapshot?.interfaces ?? []) {
                TableColumn("名前", value: \.name).width(min: 60, ideal: 80)
                TableColumn("サービス", value: \.displayName)
                TableColumn("種別") { Text(LocalizedStringKey($0.kind.rawValue)) }.width(80)
                TableColumn("リンク") { Text(LocalizedStringKey($0.isUp ? "稼働" : "停止")) }.width(60)
                TableColumn("IPアドレス") { Text($0.addresses.joined(separator: ", ")).textSelection(.enabled) }
            }
            if let date = model.networkObservedAt {
                Text(model.localization.format("最終観測: %@", date.formatted(.dateTime.locale(model.localization.locale))))
                    .isprFont(.caption).foregroundStyle(.secondary)
            }
        }.padding(24)
    }
}

struct DevelopmentView: View {
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text("完成版まで段階的に開発").isprFont(.title2, weight: .bold)
                Text("Phase 1〜7 のコア機能・UI・単体テストを実装済みです。実機受入・署名公証が残件です。")
                GroupBox("このビルドで使える機能") {
                    Text("回線検出、4ステップ設定案内、PCAP保存/読込/リングバッファ切替、SQLite・mitmproxy統合（HTTP/HTTPS/WS/HAR/CA）、TLS Pinning疑い抽出、PCAP↔HTTP相互リンク、Structure/Sequence・Rewrite・Map・Breakpoint・Throttling・プロキシ層障害シミュレーション、Repeater・Intruder・Decoder・Comparer・Site Map・Passive/Active Scanner、Cloud/Local AI・機器ベースライン異常候補・根拠レポート、stdio MCP Server/Client・監査ログ、Simple/Advanced・ダークモード・日英切替。")
                        .frame(maxWidth: .infinity, alignment: .leading).padding(8)
                }
                GroupBox("実装・実機検証が残る機能") {
                    Text("Developer ID署名による特権ヘルパー登録・pf anchor適用（BLK-01）、対象端末→Mac AP→iPhone USB実機E2EとIPv6/DoH・DoT確認（BLK-02）、公証済み配布（BLK-03）、外部端末CA導入でのHTTPS/WS実疎通（BLK-04）、M2長時間負荷実測（TD-04）。")
                        .frame(maxWidth: .infinity, alignment: .leading).padding(8)
                }
                Text("ホストのネットワーク設定・OSキーチェーン・特権ヘルパー登録は自動変更しません。")
                    .foregroundStyle(.secondary)
            }.padding(28)
        }
    }
}

// Keep automatic discovery progress independent of the navigation and dashboard trees.
private struct DiscoveryControls: View {
    let model: AppModel

    var body: some View {
        HStack {
            ZStack {
                if model.isBusy || model.isRefreshing {
                    ProgressView().controlSize(.small)
                        .accessibilityLabel(Text(model.localization.text(model.isBusy ? "処理中" : "再検出中")))
                }
            }.frame(width: 18, height: 18)
            Button { Task { await model.refresh() } } label: { Label("再検出", systemImage: "arrow.clockwise") }
                .disabled(model.isRefreshing)
        }
    }
}

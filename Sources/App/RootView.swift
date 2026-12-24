import SwiftUI
import NetworkISPRCore

struct RootView: View {
    @Bindable var model: AppModel

    var body: some View {
        NavigationSplitView {
            List(model.visibleDestinations, selection: $model.destination) { item in
                Label(LocalizedStringKey(item.rawValue), systemImage: item.symbol).tag(item)
            }
            .navigationTitle("NetworkISPR Mac")
            .safeAreaInset(edge: .bottom) {
                VStack(alignment: .leading, spacing: 4) {
                    Label(LocalizedStringKey(model.capture.isRunning ? "キャプチャ中" : "解析停止中"),
                          systemImage: model.capture.isRunning ? "record.circle" : "pause.circle")
                        .foregroundStyle(model.capture.isRunning ? .green : .primary)
                    HStack(spacing: 6) {
                        Text(LocalizedStringKey("Phase 1–7 コア実装済み"))
                            .font(.caption).foregroundStyle(.secondary)
                        Text(model.uiMode.rawValue)
                            .font(.caption2.bold())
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
                    } label: { Text(model.localization.text("外観")) }

                    Menu {
                        Picker("言語", selection: $model.language) {
                            Text("システムに合わせる").tag(InterfaceLanguage.system)
                            Text("日本語").tag(InterfaceLanguage.japanese)
                            Text("English").tag(InterfaceLanguage.english)
                        }
                    } label: { Text(model.localization.text("言語")) }
                    if model.isBusy || model.isRefreshing {
                        ProgressView().controlSize(.small)
                            .accessibilityLabel(Text(model.localization.text(model.isBusy ? "処理中" : "再検出中")))
                    }
                    Button { Task { await model.refresh() } } label: { Label("再検出", systemImage: "arrow.clockwise") }
                        .disabled(model.isRefreshing)
                    Button { model.choosePCAP() } label: { Label("PCAPを開く", systemImage: "folder") }
                        .disabled(model.isBusy || model.capture.isRunning)
                    if model.capture.isRunning {
                        Button(role: .destructive) { Task { await model.stop() } } label: {
                            Label("解析を停止", systemImage: "stop.fill")
                        }.keyboardShortcut(".", modifiers: [.command])
                    }
                }
            }
        }
        .preferredColorScheme(model.preferredColorScheme)
        .alert("操作を完了できません", isPresented: Binding(get: { model.errorMessage != nil }, set: { if !$0 { model.errorMessage = nil } })) {
            Button("閉じる", role: .cancel) { model.errorMessage = nil }
        } message: { Text(model.errorMessage ?? "") }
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
}

struct DashboardView: View {
    @Bindable var model: AppModel
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                VStack(alignment: .leading, spacing: 8) {
                    Text("機器の通信を、このMacで確認").font(.title2.bold())
                    Text("iPhone USBを上流に、MacのWi-Fiへ検証機器を接続します。")
                        .foregroundStyle(.secondary)
                }
                HStack(spacing: 12) {
                    topology("検証機器", symbol: "sensor", detail: model.clientUserConfirmed ? "Client confirmed" : "接続未検証")
                    Image(systemName: "chevron.right").foregroundStyle(.secondary)
                    topology("MacBook", symbol: "laptopcomputer", detail: model.sharingDetected ? "AP and bridge detected" : "Wi-Fi共有 未確認")
                    Image(systemName: "chevron.right").foregroundStyle(.secondary)
                    topology("iPhone", symbol: "iphone", detail: usbStatus)
                }
                .padding(20).frame(maxWidth: .infinity)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12))

                GroupBox("準備状況") {
                    VStack(spacing: 0) {
                        StatusRow(title: "iPhone USB", value: usbStatus, symbol: "cable.connector")
                        Divider()
                        StatusRow(title: "Wi-Fi", value: model.snapshot?.wifiInterfaces.map(\.name).joined(separator: ", ") ?? "検出中", symbol: "wifi")
                        Divider()
                        StatusRow(title: "共有・DHCP・NAT", value: "実機での疎通確認が必要", symbol: "point.3.connected.trianglepath.dotted")
                        Divider()
                        StatusRow(title: "現在のIPv4経路", value: model.snapshot?.primaryIPv4Interface ?? "未検出", symbol: "arrow.triangle.branch")
                    }
                }
                HStack {
                    Button("初回セットアップを確認") { model.destination = .setup }.buttonStyle(.borderedProminent)
                    Text("ネットワーク設定は自動変更しません。").font(.callout).foregroundStyle(.secondary)
                }
                if model.sharingObservation != nil {
                    SharedPathStatus(model: model)
                }
                ForEach(model.snapshot?.warnings ?? [], id: \.self) { warning in
                    Text(warning).font(.callout).foregroundStyle(.orange)
                }

                GroupBox("動作モード") {
                    VStack(alignment: .leading, spacing: 14) {
                        Picker("動作モード", selection: $model.mode) {
                            ForEach(OperatingMode.allCases) { Text(LocalizedStringKey($0.rawValue)).tag($0) }
                        }.pickerStyle(.segmented).disabled(model.capture.isRunning || model.isBusy)
                        if model.mode == .capture {
                            Picker("取得インターフェース", selection: $model.selectedInterface) {
                                Text("選択してください").tag("")
                                ForEach(model.snapshot?.interfaces ?? []) { item in
                                    Text("\(item.displayName) (\(item.name))").tag(item.name)
                                }
                            }.disabled(model.capture.isRunning || model.isBusy)
                                .onChange(of: model.selectedInterface) { model.authorized = false }
                            TextField("Client IPv4 (blank for all devices)", text: $model.captureClientIPv4)
                                .disabled(model.capture.isRunning || model.isBusy)
                                .onChange(of: model.captureClientIPv4) { model.authorized = false }
                            Toggle("選択した回線の対象機器を管理しているか、検証許可を得ています", isOn: $model.authorized)
                                .disabled(model.capture.isRunning || model.isBusy)
                            Picker("256 MiB保存上限の動作", selection: $model.pcapLimitMode) {
                                Text("上限停止（証跡保全）").tag(PCAPStorageLimitMode.stopAtLimit)
                                Text("リングバッファ上書き（常時監視）").tag(PCAPStorageLimitMode.ringBufferOverwrite)
                            }
                            .disabled(model.capture.isRunning || model.isBusy)
                            HStack {
                                Button(LocalizedStringKey(model.capture.isRunning ? "キャプチャ中" : "Start Capture")) { Task { await model.start() } }
                                    .buttonStyle(.borderedProminent)
                                    .disabled(model.selectedInterface.isEmpty || !model.authorized || model.capture.isRunning || model.isBusy)
                                if model.capture.isRunning { Button("解析を停止") { Task { await model.stop() } } }
                            }
                            Text("OS登録が有効なヘルパーは署名を検証して使用し、それ以外は現在の利用者の取得権限で動作します。共有の構築は別途確認が必要です。")
                                .font(.caption).foregroundStyle(.secondary)
                        } else if model.mode == .gateway {
                            gatewayControls
                        } else {
                            interceptControls
                        }
                    }.padding(8)
                }
                if model.capture.packetCount > 0 {
                    StatusRow(title: "取得パケット", value: model.localization.format("%@ / 保存 %@ファイル", String(model.capture.packetCount), String(model.capture.files.count)), symbol: "waveform.path")
                }
                Text("開発版です。USB共有の自動検証・特権ヘルパー・透過プロキシ・AI・MCPは実装中です。")
                    .font(.caption).foregroundStyle(.secondary)
            }.padding(28)
        }
    }

    private var interceptControls: some View {
        let mode = model.proxyStatus.isRunning ? model.proxyStatus.mode : model.proxyMode
        let configuredPort = max(1024, min(model.proxyListenPort, 65535))
        let address = model.proxyStatus.isRunning ? model.proxyStatus.listenAddress : "\(model.proxyListenHost):\(configuredPort)"
        return VStack(alignment: .leading, spacing: 12) {
            StatusRow(title: "HTTP/HTTPSプロキシ", value: model.proxyStatusTitle,
                      symbol: "dot.radiowaves.left.and.right")
            StatusRow(title: "待受アドレス", value: address, symbol: "network")
            Text(LocalizedStringKey(mode == .transparent
                ? "透過モードには構成済みの転送経路が必要です。"
                : "通常モードでは、許可した検証機器にプロキシを設定します。"))
                .font(.callout)
                .foregroundStyle(.secondary)
            HStack {
                ProxyLifecycleButton(model: model) { Task { await model.start() } }
                Button("HTTPフローとプロキシ設定を開く") { model.destination = .flows }
            }
            if model.proxyStatus.binaryPath == nil {
                Text("mitmdumpが見つかりません。")
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var gatewayControls: some View {
        let readiness = model.gatewayReadiness
        return VStack(alignment: .leading, spacing: 12) {
            UplinkProbeControls(model: model, actionTitle: "ゲートウェイを確認") {
                Task { await model.start() }
            }
            Divider()
            StatusRow(title: "Wi-Fi共有の確認", value: readiness.sharingConfirmedByOperator ? "利用者が確認済み" : "利用者の確認が必要",
                      symbol: "wifi")
            StatusRow(title: "対象機器からの疎通", value: readiness.clientConfirmedByOperator ? "利用者が確認済み" : "利用者の確認が必要",
                      symbol: "sensor")
            Button("共有・対象機器の確認手順を開く") {
                model.wizardStep = readiness.sharingConfirmedByOperator ? 3 : 1
                model.destination = .setup
            }
        }
    }

    private var usbStatus: String {
        if let evidence = model.currentUplinkEvidence {
            return model.localization.format("IPv4 HTTPS確認済み: %@", evidence.interface.name)
        }
        guard let snapshot = model.snapshot else { return model.localization.text("検出中") }
        return snapshot.iPhoneCandidates.isEmpty ? model.localization.text("未検出")
            : model.localization.format("候補: %@", snapshot.iPhoneCandidates.map(\.name).joined(separator: ", "))
    }

    private func topology(_ title: String, symbol: String, detail: String) -> some View {
        VStack(spacing: 8) {
            Image(systemName: symbol).font(.system(size: 28)).foregroundStyle(.secondary)
            Text(LocalizedStringKey(title)).font(.headline)
            Text(LocalizedStringKey(detail)).font(.caption).foregroundStyle(.secondary)
        }.frame(maxWidth: .infinity)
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
            Text("このMacで観測したインターフェース").font(.title2.bold())
            Text("アドレスや回線の存在は、対象機器からのインターネット疎通を証明しません。")
                .foregroundStyle(.secondary)
            Table(model.snapshot?.interfaces ?? []) {
                TableColumn("名前", value: \.name).width(min: 60, ideal: 80)
                TableColumn("サービス", value: \.displayName)
                TableColumn("種別") { Text(LocalizedStringKey($0.kind.rawValue)) }.width(80)
                TableColumn("リンク") { Text(LocalizedStringKey($0.isUp ? "稼働" : "停止")) }.width(60)
                TableColumn("IPアドレス") { Text($0.addresses.joined(separator: ", ")).textSelection(.enabled) }
            }
            if let date = model.snapshot?.observedAt {
                Text(model.localization.format("最終観測: %@", date.formatted(.dateTime.locale(model.localization.locale))))
                    .font(.caption).foregroundStyle(.secondary)
            }
        }.padding(24)
    }
}

struct DevelopmentView: View {
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text("完成版まで段階的に開発").font(.title2.bold())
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

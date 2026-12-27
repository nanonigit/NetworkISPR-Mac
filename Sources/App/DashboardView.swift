import SwiftUI
import Charts
import NetworkISPRCore

struct DashboardView: View {
    @Bindable var model: AppModel
    @FocusState private var rangeFocused: Bool
    @State private var detailsVisible = false
    @State private var filtersVisible = false
    private var timeRange: DashboardTimeRange {
        get { model.dashboardRange }
        nonmutating set { model.dashboardRange = newValue }
    }
    private var selectedDevice: String {
        get { model.dashboardClient }
        nonmutating set { model.dashboardClient = newValue }
    }
    @State private var showOperatingControls = true
    @State private var history: DashboardHistory?
    @State private var loadFailed = false
    @AppStorage("NetworkISPR.dashboardInterval") private var interval = 1
    @State private var appHidden = NSApp.isHidden
    private var monitoring: Bool { !appHidden && phase != .background }
    @State private var showLast = false
    @Environment(\.scenePhase) private var phase

    private var ja: Bool { model.localization.resolvedLanguage == .japanese }
    private func flowLabel(_ count: Int) -> String {
        let value = count.formatted(.number.locale(model.localization.locale))
        return ja ? "\(value)フロー" : "\(value) " + (count == 1 ? "flow" : "flows")
    }
    private func t(_ j: String, _ e: String) -> String { ja ? j : e }

    private var query: Query {
        Query(range: timeRange, device: selectedDevice, start: model.dashboardFrom, end: model.dashboardThrough,
              refresh: model.dashboardRefresh, active: monitoring, mode: model.uiMode)
    }

    private struct Query: Equatable {
        let range: DashboardTimeRange
        let device: String
        let start, end: Date
        let refresh: Int
        let active: Bool
        let mode: UIComplexityMode
    }

    private var link: String {
        model.selectedInterface.isEmpty ? model.snapshot?.primaryIPv4Interface ?? "" : model.selectedInterface
    }

    private func update(_ request: Query) async {
        guard request.active else { return }
        history = nil
        loadFailed = false
        while !Task.isCancelled {
            do {
                let custom = request.range == .custom
                let next = try await model.dashboardHistory(range: request.range, client: request.device,
                    start: custom ? request.start : nil, end: custom ? request.end : nil)
                guard !Task.isCancelled, request == query else { return }
                history = next
                #if NETWORKISPR_VERIFICATION
                if ProcessInfo.processInfo.environment["NETWORKISPR_DASH_TIMING"] == "1" {
                    NSLog("Dashboard publish total %ld filtered %ld hit %d", next.total,
                          next.snapshot.filteredFlowCount, next.reusedAggregate ? 1 : 0)
                }
                #endif
                loadFailed = false
            } catch {
                guard !Task.isCancelled else { return }
                history = nil
                #if NETWORKISPR_VERIFICATION
                if ProcessInfo.processInfo.environment["NETWORKISPR_DASH_TIMING"] == "1" {
                    NSLog("Dashboard query failed")
                }
                #endif
                loadFailed = true
            }
            do { try await Task.sleep(for: .seconds(5)) } catch { return }
        }
    }

    var body: some View {
        let snap = history?.snapshot
        let isSimple = (model.uiMode == .simple)
        ScrollViewReader { reader in
        ScrollView {
            VStack(alignment: .leading, spacing: 8) {

                if model.trafficRules.faultSimulation.enabled {
                    ISPREmergencyBanner(
                        title: t("障害シミュレーションが稼働中です", "Fault Simulation Active"),
                        detail: t(
                            "モード: \(model.trafficRules.faultSimulation.mode.rawValue)（発生率 \(model.trafficRules.faultSimulation.probabilityPercent)%）。不要になったら即時解除してください。",
                            "Mode: \(model.trafficRules.faultSimulation.mode.rawValue) (\(model.trafficRules.faultSimulation.probabilityPercent)%). Disable immediately when done."
                        ),
                        buttonTitle: t("障害を即時全解除", "Disable All Faults"),
                        action: { model.disableAllFaultSimulations() }
                    )
                }

                if filtersVisible || !isSimple || timeRange != .all || !selectedDevice.isEmpty {
                    filterBar(snap).id("filterBar")
                }
                if let snap {
                    DashboardBoardView(monitor: monitoring, sample: { await model.sampleDashboardLink() }, mode:model.uiMode,scale:model.fontScale,ja:ja,title:blockTitle) { id in
                        block(id,snap)
                    }.id(model.uiMode)
                } else {
                    if loadFailed {
                        Label(t("保存済みHTTPの集計失敗。DBと鍵の設定を確認してください。", "HTTP aggregation failed. Check database and key settings."), systemImage: "exclamationmark.triangle")
                    } else { ProgressView() }
                    speedChart
                    operatingModeCard
                }
            }
            .padding(.horizontal,16).padding(.vertical,8)
        }
        .task(id: model.requestFilters) {
            guard model.requestFilters else { return }
            filtersVisible = true
            await Task.yield()
            reader.scrollTo("filterBar", anchor: .top)
            rangeFocused = true
            model.requestFilters = false
        }
        }
        .safeAreaInset(edge: .top, spacing: 0) {
            VStack(alignment: .leading, spacing: 0) {
                controls
                if model.trafficRules.faultSimulation.enabled || model.proxyStatus.lastError != nil || model.capture.failure != nil {
                    Label(model.capture.failure ?? model.proxyStatus.lastError ?? t("障害設定が有効","Fault simulation enabled"),systemImage:"exclamationmark.triangle.fill").foregroundStyle(.red).padding(.horizontal)
                }
                if let notice = model.stopNotice {
                    Label(notice, systemImage: "stop.circle").isprFont(.caption).padding(.horizontal)
                }
            }.background(.bar)
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .task(id: model.uiMode) {
            if model.uiMode == .simple { await model.refreshFlows() }
        }
        .task(id: monitoring) {
            guard monitoring else { return }
            while !Task.isCancelled {
                await model.refreshDashboardRuntime()
                do { try await Task.sleep(for: .seconds(15)) } catch { return }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didHideNotification)) { _ in appHidden = true }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didUnhideNotification)) { _ in appHidden = false }
        .task(id: query) { await update(query) }
        .onChange(of: interval, initial:true) { _, value in
            model.dashboardInterval = [1,2,5,10].contains(value) ? value : 1
        }
    }

    // MARK: - Filter Bar

    @ViewBuilder private func filterBar(_ snap: DashboardMetricsSnapshot?) -> some View {
        if timeRange == .custom {
            ViewThatFits {
                HStack { dates }
                VStack { dates }
            }
        }
        ISPRFilterBar {
            Label(t("期間", "Range"), systemImage: "clock")
                .isprFont(.caption, weight: .semibold)
                .foregroundStyle(.secondary)
            Picker("", selection: $model.dashboardRange) {
                ForEach(DashboardTimeRange.allCases) { r in
                    Text(timeRangeLabel(r)).tag(r)
                }
            }
            .labelsHidden()
            .pickerStyle(.menu)
            .focused($rangeFocused)
            .accessibilityLabel(t("期間","Range"))
            .frame(maxWidth: 185)

            Divider().frame(height: 18)

            Label(t("端末", "Client"), systemImage: "desktopcomputer")
                .isprFont(.caption, weight: .semibold)
                .foregroundStyle(.secondary)
            Picker("", selection: $model.dashboardClient) {
                Text(t("すべての端末", "All Clients")).tag("")
                ForEach(snap?.availableDevices ?? [], id: \.self) { dev in
                    Text(dev).tag(dev)
                }
            }
            .labelsHidden()
            .frame(maxWidth: 170)

            Spacer(minLength:0)
            if let snap {
                Button { detailsVisible.toggle() } label: {
                    Label("HTTP \(snap.filteredFlowCount)/\(snap.totalLoadedFlowCount)",systemImage:"info.circle")
                        .isprFont(.caption,monospacedDigit:true)
                }
                .buttonStyle(.plain)
                .help(t("集計範囲・最終確認","Scope and last check"))
                .popover(isPresented:$detailsVisible) {
                    VStack(alignment:.leading,spacing:8) {
                        scope(snap)
                        Text(t("更新 ","Updated ") + snap.generatedAt.formatted())
                    }.frame(width:360).padding()
                }
            }
            Button { timeRange = .all; selectedDevice = "" } label: { Image(systemName: "arrow.counterclockwise") }
                .accessibilityLabel(t("絞り込み解除","Clear filters"))
        }
    }

    // MARK: - Topology Card

    private var topologyCard: some View {
        let uplinkVerified = model.currentUplinkEvidence != nil
        let uplinkHasCandidate = !(model.snapshot?.iPhoneCandidates.isEmpty ?? true)
        let usbBadgeStatus: ISPRSemanticStatus = uplinkVerified ? .active : (uplinkHasCandidate ? .warning : .unverified)

        let macBadgeStatus: ISPRSemanticStatus = model.sharingDetected ? .active : (model.sharingUserConfirmed ? .warning : .unverified)
        let clientBadgeStatus: ISPRSemanticStatus = model.clientUserConfirmed ? .warning : .unverified

        return ISPRCard(
            title: t("検証ネットワーク経路", "Test Network Topology"),
            subtitle: t("観測・実測・利用者確認・未確認を区別して表示します（ネットワーク設定は自動変更しません）", "Distinguishes observed, verified, user-confirmed, and unverified states (host settings are never auto-modified)."),
            actionTitle: t("回線一覧を見る", "Interfaces"),
            action: { model.destination = .interfaces }
        ) {
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 160 * model.fontScale), spacing: 10)]) {
                topologyNode(
                    title: t("検証機器", "Target Device"),
                    symbol: "sensor",
                    badge: model.clientUserConfirmed ? t("利用者確認", "User Confirmed") : t("接続未検証", "Unverified"),
                    status: clientBadgeStatus,
                    detail: model.captureClientIPv4.isEmpty ? t("対象IP未指定", "All devices") : model.captureClientIPv4
                )
                topologyNode(
                    title: "Wi-Fi AP", symbol: "wifi",
                    badge: model.sharingDetected ? t("観測中","Observed") : t("未確認","Unverified"),
                    status: model.sharingDetected ? .primary : .unverified,
                    detail: model.snapshot?.wifiInterfaces.map(\.name).joined(separator: ", ") ?? "—"
                )
                topologyNode(
                    title: "MacBook",
                    symbol: "laptopcomputer",
                    badge: model.sharingDetected ? t("AP・ブリッジ観測", "AP/Bridge Observed") : (model.sharingUserConfirmed ? t("利用者確認", "User Confirmed") : t("共有未確認", "Unverified")),
                    status: macBadgeStatus,
                    detail: model.observedBridge ?? (model.snapshot?.wifiInterfaces.map(\.name).joined(separator: ", ") ?? t("検出中", "Scanning"))
                )
                topologyNode(
                    title: "iPhone USB",
                    symbol: "iphone",
                    badge: uplinkVerified ? t("HTTPS疎通確認済", "HTTPS Verified") : (uplinkHasCandidate ? t("候補検出", "Candidate") : t("未検出", "Not Found")),
                    status: usbBadgeStatus,
                    detail: usbStatus
                )
                topologyNode(
                    title: "Internet",
                    symbol: "globe",
                    badge: model.snapshot?.primaryIPv4Interface != nil ? t("IPv4経路あり", "IPv4 Route") : t("経路未検出", "No Route"),
                    status: model.snapshot?.primaryIPv4Interface != nil ? .primary : .unverified,
                    detail: model.snapshot?.primaryIPv4Interface ?? "—"
                )
            }
            if let net = model.snapshot {
                ForEach(net.interfaces.filter { $0.name == link || $0.name == model.observedBridge || $0.kind == .wifi || $0.name == model.selectedUplink }) { item in
                    Label(item.name + " · " + (item.addresses.isEmpty ? "—" : item.addresses.joined(separator: " · ")), systemImage: item.isUp ? "network" : "pause.circle").isprFont(.caption).textSelection(.enabled)
                }
                NetworkCheckTime(model: model, title: t("DNS・NAT・DHCPの個別疎通は未確認", "DNS, NAT and DHCP not independently verified"))
            }
            if model.sharingObservation != nil {
                Divider()
                SharedPathStatus(model: model)
            }
        }
    }

    private func topologyNode(title: String, symbol: String, badge: String, status: ISPRSemanticStatus, detail: String) -> some View {
        VStack(spacing: 6) {
            Image(systemName: symbol)
                .isprFont(.title2)
                .foregroundStyle(status.color)
            Text(title)
                .isprFont(.caption, weight: .semibold)
                .lineLimit(1)
            ISPRStatusBadge(label: badge, status: status)
            Text(detail)
                .isprFont(.caption2, design: .monospaced)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .padding(.vertical, 10)
        .padding(.horizontal, 8)
        .frame(maxWidth: .infinity)
        .background(Color(nsColor: .windowBackgroundColor).opacity(0.6), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(.separator.opacity(0.35), lineWidth: 1))
    }

    // MARK: - KPI Summary Grid

    @ViewBuilder private func kpi(_ name:String, _ snap: DashboardMetricsSnapshot) -> some View {
        let dbBytes = model.flowDBStats.map { ByteCountFormatter.string(fromByteCount: $0.databaseBytes, countStyle: .file) }
        let pktCount = snap.packetBreakdown.totalPackets
        let pktDetail = model.capture.isRunning
            ? t("ライブ取得中 · \(model.capture.files.count)ファイル", "Live capture · \(model.capture.files.count) files")
            : (model.rows.isEmpty ? t("未取得（PCAP読込または開始）", "Idle (open PCAP or start)") : t("読込済みプレビュー \(model.rows.count)件", "Loaded preview: \(model.rows.count)"))
        switch name {
        case "packets":
            ISPRSummaryKPICard(
                title: t("パケット・プレビュー", "Packet preview"),
                value: model.rows.isEmpty && model.importedFile == nil && !model.capture.isRunning ? "—" : "\(pktCount)",
                detail: pktDetail,
                icon: "waveform.path",
                color: .blue,
                action: { model.destination = .packets }
            )
        case "http":
            ISPRSummaryKPICard(
                title: t("HTTPフロー", "HTTP Flows"),
                value: "\(snap.filteredFlowCount)",
                detail: t(
                    "表示母数: \(snap.filteredFlowCount)件 · 合計 \(ByteCountFormatter.string(fromByteCount: Int64(snap.totalObservedBytes), countStyle: .file))",
                    "In scope: \(snap.filteredFlowCount) · \(ByteCountFormatter.string(fromByteCount: Int64(snap.totalObservedBytes), countStyle: .file))"
                ),
                icon: "globe",
                color: .teal,
                action: { model.destination = .flows }
            )
        case "tls":
            ISPRSummaryKPICard(
                title: t("TLS失敗 / Pinning疑い", "TLS Issues / Pinning"),
                value: "\(snap.tlsFailureCount)",
                detail: t(
                    "Pinning疑いホスト: \(snap.pinningSuspectCount)件 · ベースライン: \(model.baselineProfiles.count)件",
                    "Pinning suspects: \(snap.pinningSuspectCount) · Baselines: \(model.baselineProfiles.count)"
                ),
                icon: "exclamationmark.shield",
                color: snap.tlsFailureCount > 0 ? .orange : .green,
                action: { model.destination = snap.tlsFailureCount > 0 ? .flows : .aiBaseline }
            )
        case "rules":
                ISPRSummaryKPICard(
                    title: t("有効ルール・障害", "Active Rules & Faults"),
                    value: "\(snap.activeRuleCount)",
                    detail: snap.faultSimulationActive
                        ? t("障害シミュレーション稼働中", "Fault simulation active")
                        : t("Rewrite / Map / BP / Throttle", "Rewrite / Map / BP / Throttle"),
                    icon: "slider.horizontal.3",
                    color: snap.faultSimulationActive ? .red : .purple,
                    action: { model.destination = .rules }
                )
        case "storage":
                ISPRSummaryKPICard(
                    title: t("SQLite ストレージ", "SQLite Storage"),
                    value: dbBytes ?? "—",
                    detail: model.flowDBStats != nil
                        ? t("WSフレーム: \(model.flowDBStats?.webSocketFrameCount ?? 0)件", "WS frames: \(model.flowDBStats?.webSocketFrameCount ?? 0)")
                        : t("未取得（HTTP Flows表示で読込）", "Not loaded yet"),
                    icon: "externaldrive",
                    color: .indigo,
                    action: { model.destination = .security }
                )
        case "audit":
            ISPRSummaryKPICard(
                title: "AI & MCP",
                value: "\(model.mcpAuditEntries.count)",
                detail: t(
                    "AI: \(model.aiConfig.kind.rawValue) · MCP監査記録",
                    "AI: \(model.aiConfig.kind.rawValue) · MCP audit entries"
                ),
                icon: "sparkles",
                color: .cyan,
                action: { model.destination = .aiBaseline }
            )
        case "wifi":
            metric(t("Wi-Fi接続中の端末","Currently associated Wi-Fi clients"), "—", .interfaces)
        case "tcp":
            metric(t("プロキシ受入接続","Inbound proxy TCP"), model.dashboardRuntime.connections.map(String.init) ?? "—", .flows)
        case "clients":
            metric(t("観測端末 / 通信先","Clients / hosts"),"\(snap.devices.filter { $0.deviceID != "unknown" }.count) / \(history?.destinations ?? 0)",.flows)
        case "bytes":
            metric(t("HTTP本文 ↑ / ↓","HTTP bodies ↑ / ↓"), units(Double(history?.sent ?? 0)) + " / " + units(Double(history?.received ?? 0)),.flows)
        case "requests":
            metric(t("HTTPリクエスト（TLS失敗除外）","HTTP requests excluding TLS failures"),String(snap.filteredFlowCount-snap.tlsFailureCount),.flows)
        case "faults":
            metric(t("障害設定","Active faults"),snap.faultSimulationActive ? "1" : "0",.rules)
        case "errors":
            metric("HTTP 4xx / 5xx",String(history?.errors ?? 0),.flows)
        case "dns":
            metric(t("QUIC / DNS 候補","QUIC / DNS candidates"), model.rows.isEmpty ? "—" : "\(snap.packetBreakdown.quicCandidateCount) / \(snap.packetBreakdown.dnsCandidateCount)",.packets)
        case "pcap":
            metric("PCAP",model.capture.files.isEmpty ? "—" : units(Double(model.capture.storedBytes)),.packets)
        case "warnings":
            metric(t("回線警告","Link warnings"),model.snapshot.map { String($0.warnings.count) } ?? "—",.setup)
        case "pending":
            metric(t("承認待ち","Pending approvals"),model.pendingApprovalShortcut == nil ? "—" : "1",.security)
        case "reports":
            metric(t("AI解析 / 端末レポート","AI analyses / device reports"),"\(model.dashboardUsage.count) / \(model.dashboardReports)",.aiBaseline)
        case "tokens":
            metric(t("推定トークン","Estimated tokens"),model.dashboardUsage.isEmpty ? "—" : String(model.dashboardUsage.reduce(0){$0+$1.usage.promptTokens+$1.usage.completionTokens}),.aiBaseline)
        case "cost":
            metric(t("推定費用","Estimated cost"),model.dashboardUsage.isEmpty ? "—" : String(format:"$%.5f",model.dashboardUsage.reduce(0){$0+$1.usage.estimatedUSD}),.aiBaseline)
        case "anomalies":
            metric(blockTitle("metric.anomalies"),model.dashboardEvaluation == nil ? "—" : String(candidates.count),.aiBaseline)
        case "rate":
            metric(blockTitle("metric.rate"), (model.dashboardLink.previous == nil ? nil : model.dashboardLink.points.last).map { units($0.total,speed:true) } ?? "—",.interfaces)
        case "pps":
            metric(blockTitle("metric.pps"), (model.dashboardLink.previous == nil ? nil : model.dashboardLink.points.last).map { String(Int($0.receivedPPS+$0.sentPPS)) } ?? "—",.interfaces)
        default:
            if let slice = snap.httpProtocolSlices.first(where: { $0.kind.rawValue == name }) {
                metric(name,String(slice.count),.flows)
            }
        }
    }

    private func blockTitle(_ id:String) -> String {
        if id.hasPrefix("chart."), let chart = DashboardChartID(rawValue:String(id.dropFirst(6))) { return chartTitle(chart) }
        switch id {
        case "metric.packets": return t("パケット・プレビュー", "Packet preview")
        case "metric.http": return t("HTTPフロー", "HTTP Flows")
        case "metric.tls": return t("TLS失敗 / Pinning疑い", "TLS Issues / Pinning")
        case "metric.rules": return t("有効ルール・障害", "Active Rules & Faults")
        case "metric.storage": return t("SQLite ストレージ", "SQLite Storage")
        case "metric.audit": return "AI & MCP"
        case "metric.wifi": return t("Wi-Fi接続中の端末","Currently associated Wi-Fi clients")
        case "metric.tcp": return t("プロキシ受入接続","Inbound proxy TCP")
        case "metric.clients": return t("観測端末 / 通信先","Clients / hosts")
        case "metric.bytes": return t("HTTP本文 ↑ / ↓","HTTP bodies ↑ / ↓")
        case "metric.requests": return t("HTTPリクエスト（TLS失敗除外）","HTTP requests excluding TLS failures")
        case "metric.faults": return t("障害設定","Active faults")
        case "metric.errors": return "HTTP 4xx / 5xx"
        case "metric.dns": return t("QUIC / DNS 候補","QUIC / DNS candidates")
        case "metric.pcap": return "PCAP"
        case "metric.warnings": return t("回線警告","Link warnings")
        case "metric.pending": return t("承認待ち","Pending approvals")
        case "metric.reports": return t("AI解析 / 端末レポート","AI analyses / device reports")
        case "metric.tokens": return t("推定トークン","Estimated tokens")
        case "metric.cost": return t("推定費用","Estimated cost")
        case "metric.rate": return t("Mac回線速度","Mac link speed")
        case "metric.pps": return "Mac PPS"
        case "metric.anomalies": return t("異常候補数","Candidate count")
        case "connection": return t("接続状態","Connection")
        case "topology": return t("検証ネットワーク経路","Network topology")
        case "operating": return t("動作モード","Operating mode")
        case "guide": return t("簡易チェック","Quick check")
        case "devices": return t("観測端末","Observed devices")
        case "events": return t("アクティビティ","Activity")
        case "operations": return t("MCP操作履歴","MCP operations")
        case "analysis": return t("AI解析結果","AI analysis")
        case "evidence": return t("異常候補","Candidates")
        case "coverage": return t("解析状況","Coverage")
        case "services": return t("サービス状態","Services")
        default: return String(id.dropFirst(7))
        }
    }

    @ViewBuilder private func block(_ id: String, _ snap: DashboardMetricsSnapshot) -> some View {
        if id.hasPrefix("metric.") { kpi(String(id.dropFirst(7)),snap) }
        else if id.hasPrefix("chart."), let chart = DashboardChartID(rawValue:String(id.dropFirst(6))) {
            chartContent(chart,snap:snap).contentShape(Rectangle()).onTapGesture {
                switch chart {
                case .httpProtocol,.httpStatus,.topHosts: model.destination = .flows
                case .packetBreakdown: model.destination = .packets
                case .speed: model.destination = model.uiMode == .simple ? .setup : .interfaces
                default: break
                }
            }
        } else {
            switch id {
            case "topology": topologyCard
            case "operating": operatingModeCard
            case "guide": SimpleDashboardView(model:model,metricsSnapshot:snap)
            case "devices": deviceCard(snap)
            case "events": eventCard(snap)
            case "coverage": analysisStatusCard(snap)
            case "services": servicesRuntimeCard
            case "evidence": evidencePanel
            case "connection":
                ISPRCard(title:blockTitle(id)) {
                    Text(model.snapshot?.primaryIPv4Interface ?? t("経路未確認","Route unknown"))
                    Text(t("Wi-Fi接続台数は未取得。観測IP数 ","Wi-Fi associations unknown. Observed IPs ") + String(snap.devices.filter { $0.deviceID != "unknown" }.count))
                }
            case "analysis":
                ISPRCard(title:blockTitle(id),subtitle:t("AIによる推測","AI interpretation")) {
                    Text(model.dashboardLastAnalysis ?? t("未解析","Not analysed"))
                }
            case "operations":
                ISPRCard(title:blockTitle(id)) {
                    if model.mcpAuditEntries.isEmpty { Text(t("履歴なし","No history")) }
                    ForEach(model.mcpAuditEntries.prefix(6)) { entry in
                        Text(entry.timestamp.formatted() + " · " + entry.toolName + " · " + entry.decision.rawValue)
                    }
                }
            default: EmptyView()
            }
        }
    }


    private func chartTitle(_ chart: DashboardChartID) -> String {
        switch chart {
        case .speed: return t("回線速度","Link speed")
        case .volume: return t("HTTP通信量の推移","HTTP body volume")
        case .clientBytes: return t("端末別通信量","Bytes by client")
        case .protocolBytes: return t("プロトコル別通信量","Bytes by protocol")
        case .hostBytes: return t("通信先別通信量","Bytes by host")
        case .errors: return t("HTTPエラー推移","HTTP errors")
        case .anomalies: return t("異常候補の通信","Candidate flows")
        case .tokens: return t("推定トークン","Estimated tokens")
        case .cost: return t("推定費用（USD）","Estimated cost (USD)")
        case .httpProtocol: return model.localization.text("HTTPプロトコル構成")
        case .httpStatus: return model.localization.text("HTTPステータス分布")
        case .topHosts: return model.localization.text("通信先ホスト上位")
        case .packetBreakdown: return model.localization.text("パケットプロトコル内訳")
        }
    }

    @ViewBuilder
    private func chartContent(_ chartID: DashboardChartID, snap: DashboardMetricsSnapshot) -> some View {
        switch chartID {
        case .httpProtocol:
            httpProtocolDonutCard(snap)
        case .httpStatus:
            httpStatusBarCard(snap)
        case .topHosts:
            topHostsBarCard(snap)
        case .packetBreakdown:
            packetBreakdownCard(snap)
        case .speed: speedChart
        default: additionalChart(chartID, snap)
        }
    }

    private func httpProtocolDonutCard(_ snap: DashboardMetricsSnapshot) -> some View {
        let nonZero = snap.httpProtocolSlices.filter { $0.count > 0 }
        return ISPRCard(
            title: t("HTTPプロトコル構成", "HTTP Protocol Breakdown"),
            subtitle: t("Flow ID単位の排他分類（WS → HTTP/2 → HTTPS → HTTP）", "Exclusive per-Flow-ID classification (WS → HTTP/2 → HTTPS → HTTP)"),
            badgeText: "\(snap.filteredFlowCount)",
            badgeStatus: snap.filteredFlowCount > 0 ? .primary : .standby,
            actionTitle: t("フロー一覧", "Open Flows"),
            action: { model.destination = .flows }
        ) {
            if nonZero.isEmpty {
                emptyChartState(
                    icon: "chart.pie",
                    text: t("集計対象のHTTPフローがありません。プロキシを開始するかHARを読み込んでください。", "No HTTP flows in scope. Start the proxy or import a HAR file.")
                )
            } else {
                HStack(alignment: .center, spacing: 18) {
                    ZStack {
                        Chart(nonZero) { slice in
                            SectorMark(
                                angle: .value("Count", slice.count),
                                innerRadius: .ratio(0.62),
                                angularInset: 1.5
                            )
                            .cornerRadius(3)
                            .foregroundStyle(httpProtocolColor(slice.kind))
                        }
                        .frame(width: 136, height: 136)

                        VStack(spacing: 1) {
                            Text("\(snap.filteredFlowCount)")
                                .isprFont(.title3, weight: .bold)
                                .monospacedDigit()
                            Text(t("件", "flows"))
                                .isprFont(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(snap.httpProtocolSlices) { slice in
                            Button {
                                model.flowWebSocketOnly = (slice.kind == .webSocket)
                                model.flowDecryptedOnly = (slice.kind == .otherHTTPS || slice.kind == .http2)
                                model.destination = .flows
                            } label: {
                                HStack(spacing: 8) {
                                    Circle()
                                        .fill(httpProtocolColor(slice.kind))
                                        .frame(width: 8, height: 8)
                                    Text(slice.kind.rawValue)
                                        .isprFont(.caption)
                                        .foregroundStyle(.primary)
                                    Spacer()
                                    Text("\(slice.count)")
                                        .isprFont(.caption, weight: .semibold, monospacedDigit: true)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .frame(maxWidth: .infinity)
                }
            }
        }
    }

    private func httpStatusBarCard(_ snap: DashboardMetricsSnapshot) -> some View {
        let hasData = snap.httpStatusBuckets.contains { $0.count > 0 }
        return ISPRCard(
            title: t("HTTPステータス分布", "HTTP Status Distribution"),
            subtitle: t("2xx〜5xxおよびTLS復号失敗の内訳", "Breakdown of 2xx–5xx responses and TLS failures"),
            actionTitle: t("詳細を見る", "Inspect"),
            action: { model.destination = .flows }
        ) {
            if !hasData {
                emptyChartState(
                    icon: "chart.bar",
                    text: t("ステータスデータはまだありません。", "No status metrics yet.")
                )
            } else {
                Chart(snap.httpStatusBuckets) { bucket in
                    BarMark(
                        x: .value("Status", bucket.group.rawValue),
                        y: .value("Count", bucket.count)
                    )
                    .foregroundStyle(statusGroupColor(bucket.group))
                    .cornerRadius(4)
                }
                .chartYAxis { AxisMarks(position: .leading) }
                .frame(height: 140)
            }
        }
    }

    private func topHostsBarCard(_ snap: DashboardMetricsSnapshot) -> some View {
        ISPRCard(
            title: t("通信先ホスト上位", "Top Destination Hosts"),
            subtitle: t("ホストをクリックするとHTTP Flowsをそのホストで絞り込みます", "Click a host row to filter HTTP Flows by that host"),
            actionTitle: "Site Map",
            action: { model.destination = .securityTools }
        ) {
            if snap.topHosts.isEmpty {
                emptyChartState(
                    icon: "server.rack",
                    text: t("観測済みホストはありません。", "No destination hosts observed yet.")
                )
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    let maxCount = max(1, snap.topHosts.first?.flowCount ?? 1)
                    ForEach(snap.topHosts) { item in
                        Button {
                            model.flowSearchText = item.host
                            model.destination = .flows
                        } label: {
                            VStack(alignment: .leading, spacing: 3) {
                                HStack {
                                    Text(item.host)
                                        .isprFont(.caption, design: .monospaced)
                                        .lineLimit(1)
                                    Spacer()
                                    Text("\(item.flowCount) · \(ByteCountFormatter.string(fromByteCount: Int64(item.totalBytes), countStyle: .file))")
                                        .isprFont(.caption2, monospacedDigit: true)
                                        .foregroundStyle(.secondary)
                                }
                                GeometryReader { geo in
                                    let ratio = CGFloat(item.flowCount) / CGFloat(maxCount)
                                    RoundedRectangle(cornerRadius: 3)
                                        .fill(Color.accentColor.opacity(0.75))
                                        .frame(width: max(6, geo.size.width * ratio), height: 6)
                                }
                                .frame(height: 6)
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
    }

    private func packetBreakdownCard(_ snap: DashboardMetricsSnapshot) -> some View {
        let pb = snap.packetBreakdown
        return ISPRCard(
            title: t("パケットプロトコル内訳", "Packet Protocol Breakdown"),
            subtitle: t("排他分類（TCP/UDP/ICMP/Other）とQUIC・DNS候補の別枠集計", "Exclusive L4 split plus separate QUIC/DNS candidate counts"),
            badgeText: model.rows.isEmpty ? "—" : "\(pb.totalPackets)",
            badgeStatus: pb.totalPackets > 0 ? .primary : .standby,
            actionTitle: t("パケット一覧", "Packets"),
            action: { model.destination = .packets }
        ) {
            if pb.totalPackets == 0 {
                emptyChartState(
                    icon: "waveform.path.ecg",
                    text: model.rows.isEmpty ? t("パケット未取得", "No packets loaded") : t("該当なし", "No matching packets")
                )
            } else {
                VStack(alignment: .leading, spacing: 10) {
                    Chart(pb.exclusiveSlices) { slice in
                        BarMark(
                            x: .value("Protocol", slice.label),
                            y: .value("Count", slice.count)
                        )
                        .foregroundStyle(Color.blue.gradient)
                        .cornerRadius(4)
                    }
                    .frame(height: 112)

                    HStack(spacing: 10) {
                        ISPRStatusBadge(
                            label: "QUIC (UDP/443): \(pb.quicCandidateCount)",
                            status: pb.quicCandidateCount > 0 ? .primary : .standby,
                            icon: "bolt.horizontal"
                        )
                        ISPRStatusBadge(
                            label: "DNS (UDP/53): \(pb.dnsCandidateCount)",
                            status: pb.dnsCandidateCount > 0 ? .primary : .standby,
                            icon: "magnifyingglass"
                        )
                    }
                }
            }
        }
    }

    // MARK: - Operating Mode & Direct Controls (Preserves all existing start/stop & policy gates)

    private var operatingModeCard: some View {
        ISPRCard(
            title: t("動作モード・キャプチャ / プロキシ操作", "Operating Mode & Capture / Proxy Controls"),
            subtitle: t("Gateway Only / Capture / Intercept の開始・停止をここから実行します（停止対象はアプリ所有プロセスのみ）", "Start or stop Gateway Only, Capture, or Intercept (stop only terminates app-owned processes)."),
            actionTitle: showOperatingControls ? t("折りたたむ", "Hide") : t("開く", "Show"),
            action: { showOperatingControls.toggle() }
        ) {
            if showOperatingControls {
                VStack(alignment: .leading, spacing: 14) {
                    Picker("動作モード", selection: $model.mode) {
                        ForEach(OperatingMode.allCases) { Text(LocalizedStringKey($0.rawValue)).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .disabled(model.analysisRunning || model.isBusy || model.stoppingAll || model.isStoppingProxy)

                    if model.mode == .capture {
                        Picker("取得インターフェース", selection: $model.selectedInterface) {
                            Text("選択してください").tag("")
                            ForEach(model.snapshot?.interfaces ?? []) { item in
                                Text("\(item.displayName) (\(item.name))").tag(item.name)
                            }
                        }
                        .disabled(model.capture.isRunning || model.isBusy)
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
                                .isprProminentButton()
                                .disabled(model.selectedInterface.isEmpty || !model.authorized || model.capture.isRunning || model.isBusy)
                            if model.capture.isRunning {
                                Button(role: .destructive) { Task { await model.stop() } } label: {
                                    Text("解析を停止")
                                }
                            }
                        }
                    } else if model.mode == .gateway {
                        gatewayControls
                    } else {
                        interceptControls
                    }
                }
            }
        }
    }

    // MARK: - Operational Panels (Analysis Matrix + Services/Runtime)

    private func analysisStatusCard(_ snap: DashboardMetricsSnapshot) -> some View {
        ISPRCard(
            title: t("解析状況（対応 / 稼働 / 検証）", "Analysis Status (Capability / Runtime)"),
            subtitle: t("稼働状態と実機受入を混同せず、機能ごとに表示します", "Shows runtime state separately from hardware verification."),
            actionTitle: t("開発状況", "Status"),
            action: { model.destination = .development }
        ) {
            VStack(spacing: 8) {
                capabilityRow(
                    t("パケット取得 / PCAP保存", "Packet Capture / PCAP"),
                    status: model.capture.isRunning ? .active : .standby,
                    label: model.capture.isRunning ? t("稼働中", "Running") : t("停止中", "Stopped")
                )
                Divider()
                capabilityRow(
                    t("HTTP / HTTPS / WS プロキシ", "HTTP / HTTPS / WS Proxy"),
                    status: model.proxyStatus.isRunning ? .primary : (model.proxyStatus.lastError != nil ? .error : .standby),
                    label: model.proxyStatus.isRunning ? t("稼働中", "Running") : (model.proxyStatus.binaryPath != nil ? t("待機中", "Ready") : t("mitmdump未導入", "No mitmdump"))
                )
                Divider()
                capabilityRow(
                    t("TLS 復号 / CA証明書", "TLS Decryption / CA"),
                    status: model.proxyStatus.caStatus.state == .generated ? .active : .unverified,
                    label: model.proxyStatus.caStatus.state == .generated ? t("CA生成済み", "CA Ready") : t("未生成", "Not Generated")
                )
                Divider()
                capabilityRow(
                    t("QUIC v1/v2 ヘッダー識別", "QUIC v1/v2 Header Inspection"),
                    status: .active,
                    label: t("メタデータ対応（本文暗号化）", "Headers Only (Encrypted)")
                )
                Divider()
                capabilityRow(
                    t("機器別ベースライン異常候補", "Device Baseline Anomalies"),
                    status: model.baselineProfiles.isEmpty ? .unverified : .active,
                    label: model.baselineProfiles.isEmpty ? t("プロファイル未作成", "No Profiles") : t("\(model.baselineProfiles.count)件保存済", "\(model.baselineProfiles.count) Saved")
                )
            }
        }
    }

    private var servicesRuntimeCard: some View {
        ISPRCard(
            title: t("サービス・エンジン状態", "Services & Runtime Health"),
            subtitle: t("各コンポーネントの稼働状況と設定先へ遷移", "Component readiness with quick links to configuration."),
            actionTitle: t("セキュリティ設定", "Security"),
            action: { model.destination = .security }
        ) {
            VStack(spacing: 8) {
                serviceRow(
                    "Capture Engine (libpcap)",
                    detail: (model.capture.isRunning ? t("取得中","Running") : t("停止中","Stopped")) + " · \(model.capture.packetCount) pkts · " + units(Double(model.capture.storedBytes)),
                    status: model.capture.isRunning ? .active : .standby,
                    destination: .packets
                )
                Divider()
                serviceRow(
                    "mitmproxy (mitmdump)",
                    detail: model.proxyStatus.isRunning ? model.proxyStatus.listenAddress + " · \(flowLabel(Int(model.proxyStatus.capturedFlowCount))) · " + listenerText : (model.proxyStatus.lastError ?? (model.proxyStatus.binaryPath == nil ? t("未検出", "Not found") : t("停止中","Stopped"))),
                    status: model.proxyStatus.isRunning ? .primary : (model.proxyStatus.lastError != nil ? .error : .standby),
                    destination: .flows
                )
                Divider()
                serviceRow(t("XPC · 最終取得応答","XPC · Last capture reply"),detail:model.dashboardRuntime.xpc?.formatted() ?? t("応答未確認","No reply observed"),
                           status:.unverified,destination:.security)
                serviceRow(
                    t("特権ヘルパー (SMAppService)", "Privileged Helper"),
                    detail: (model.helperRegistrationStatus?.localizedDescription ?? "—") + " · " + jobText,
                    status: jobStatus,
                    destination: .security
                )
                Divider()
                serviceRow(
                    "SQLite Flow Store",
                    detail: model.flowDBStats.map { "\(flowLabel(Int($0.flowCount))) · \(ByteCountFormatter.string(fromByteCount: $0.databaseBytes, countStyle: .file))" + (history?.encrypted == true ? t(" · 本文暗号化"," · Encrypted bodies") : t(" · 平文"," · Plain")) } ?? t("未取得", "Not loaded"),
                    status: model.flowDBStats != nil ? .active : .standby,
                    destination: .flows
                )
                Divider()
                ForEach(AIProviderKind.allCases.filter(\.isLocal)) { kind in
                    let last = model.dashboardProviderContact[kind]
                    let failed = model.providerFailure[kind]
                    let busy = model.generatingProvider == kind
                    let state = busy ? t("生成中","Generating") : failed != nil ? t("通信エラー","Request failed") :
                        last == nil ? t("応答未確認","No reply observed") : t("前回応答","Last reply")
                    let detail = [state, failed?.formatted(), last?.0, last?.1.formatted()].compactMap { $0 }.joined(separator: " · ")
                    serviceRow(kind.rawValue, detail: detail,
                               status: busy ? .primary : failed != nil ? .error : .unverified, destination: .aiBaseline)
                }
                serviceRow(
                    "AI Provider (\(model.aiConfig.kind.rawValue))",
                    detail: t("設定モデル・読込未確認 ","Configured · residency unknown ") + model.aiConfig.model,
                    status: model.generatingProvider == model.aiConfig.kind ? .primary : .unverified,
                    destination: .aiBaseline
                )
                Divider()
                serviceRow(
                    "MCP · " + t("サーバー未確認・接続 ","Server unknown · clients ") + String(model.dashboardConnections),
                    detail: model.mcpPolicy.allowActiveTools ? t("Active許可中", "Active Allowed") : t("Read-Only保護", "Read-Only"),
                    status: model.dashboardConnections > 0 ? .primary : .unverified,
                    destination: .mcpAgent
                )
            }
        }
    }

    // MARK: - Observed Devices & Recent Events

    private func deviceCard(_ snap:DashboardMetricsSnapshot) -> some View {
            ISPRCard(
                title: t("観測されたクライアント端末", "Observed Client Devices"),
                subtitle: t("選択するとダッシュボードを該当端末で絞り込みます", "Select a device to scope dashboard metrics"),
                badgeText: "\(snap.devices.count)",
                badgeStatus: snap.devices.isEmpty ? .standby : .primary,
                actionTitle: t("ベースライン", "Baselines"),
                action: { model.destination = .aiBaseline }
            ) {
                if snap.devices.isEmpty {
                    emptyChartState(
                        icon: "ipad.and.iphone",
                        text: t("観測済みのクライアントIPはまだありません。", "No client IPs observed in current flows.")
                    )
                } else {
                    VStack(spacing: 6) {
                        ForEach(snap.devices.prefix(6)) { dev in
                            deviceRow(dev)
                        }
                    }
                }
            }
    }
    private func eventCard(_ snap:DashboardMetricsSnapshot) -> some View {
            ISPRCard(
                title: t("最近のイベント・監査", "Recent Events & Audit"),
                subtitle: t("MCP監査・TLS失敗・ネットワーク警告を時系列表示", "Chronological feed of MCP audit, TLS failures, and warnings"),
                badgeText: "\(snap.recentEvents.count)",
                badgeStatus: snap.recentEvents.contains { $0.severity == .error } ? .error : (snap.recentEvents.isEmpty ? .standby : .primary),
                actionTitle: t("監査ログ", "Audit Log"),
                action: { model.destination = .mcpAgent }
            ) {
                if snap.recentEvents.isEmpty {
                    emptyChartState(
                        icon: "bell.badge",
                        text: t("記録されたイベントはまだありません。", "No recent events recorded yet.")
                    )
                } else {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(snap.recentEvents.prefix(6)) { ev in
                            Button {
                                if let flowID = ev.targetFlowID {
                                    model.inspectedFlowID = flowID
                                    model.destination = .flows
                                } else {
                                    model.destination = ev.source == .mcpAudit ? .mcpAgent : .interfaces
                                }
                            } label: {
                                HStack(alignment: .top, spacing: 8) {
                                    ISPRStatusBadge(
                                        label: ev.source.rawValue,
                                        status: ev.severity == .error ? .error : (ev.severity == .warning ? .warning : .primary)
                                    )
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(ev.title).isprFont(.caption, weight: .semibold).lineLimit(1)
                                        Text(ev.detail).isprFont(.caption2).foregroundStyle(.secondary).lineLimit(1)
                                    }
                                    Spacer()
                                    Text(ev.timestamp.formatted(date: .omitted, time: .shortened))
                                        .isprFont(.caption2, monospacedDigit: true)
                                        .foregroundStyle(.tertiary)
                                }
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
    }

    // MARK: - Sub-controls & Helpers

    private var interceptControls: some View {
        let mode = model.proxyStatus.isRunning ? model.proxyStatus.mode : model.proxyMode
        let configuredPort = max(1024, min(model.proxyListenPort, 65535))
        let address = model.proxyStatus.isRunning ? model.proxyStatus.listenAddress + " · \(flowLabel(Int(model.proxyStatus.capturedFlowCount))) · " + listenerText : "\(model.proxyListenHost):\(configuredPort)"
        return VStack(alignment: .leading, spacing: 10) {
            StatusRow(title: "HTTP/HTTPSプロキシ", value: model.proxyStatusTitle, symbol: "dot.radiowaves.left.and.right")
            StatusRow(title: "待受アドレス", value: address, symbol: "network")
            Text(LocalizedStringKey(mode == .transparent
                ? "透過モードには構成済みの転送経路が必要です。"
                : "通常モードでは、許可した検証機器にプロキシを設定します。"))
                .isprFont(.caption).foregroundStyle(.secondary)
            HStack {
                ProxyLifecycleButton(model: model) { Task { await model.start() } }
                Button("HTTPフローとプロキシ設定を開く") { model.destination = .flows }
            }
        }
    }

    private var gatewayControls: some View {
        let readiness = model.gatewayReadiness
        return VStack(alignment: .leading, spacing: 10) {
            UplinkProbeControls(model: model, actionTitle: "ゲートウェイを確認") {
                Task { await model.start() }
            }
            Divider()
            StatusRow(title: "Wi-Fi共有の確認", value: readiness.sharingConfirmedByOperator ? "利用者が確認済み" : "利用者の確認が必要", symbol: "wifi")
            StatusRow(title: "対象機器からの疎通", value: readiness.clientConfirmedByOperator ? "利用者が確認済み" : "利用者の確認が必要", symbol: "sensor")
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

    private func deviceRow(_ dev: DashboardDeviceSummary) -> some View {
        let isSelected = (selectedDevice == dev.deviceID)
        let bytesText = ByteCountFormatter.string(fromByteCount: Int64(dev.totalBytes), countStyle: .file)
        return Button {
            selectedDevice = isSelected ? "" : dev.deviceID
        } label: {
            HStack {
                Image(systemName: isSelected ? "checkmark.circle.fill" : "desktopcomputer")
                    .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                Text(dev.deviceID).isprFont(.caption, weight: .bold, design: .monospaced)
                if dev.hasBaseline {
                    ISPRStatusBadge(label: t("基準あり", "Baseline"), status: .active)
                }
                if dev.tlsFailureCount > 0 {
                    ISPRStatusBadge(label: "TLS: \(dev.tlsFailureCount)", status: .warning)
                }
                Spacer()
                Text("\(flowLabel(Int(dev.flowCount))) · \(bytesText)")
                    .isprFont(.caption2, monospacedDigit: true)
                    .foregroundStyle(.secondary)
            }
            .padding(.vertical, 5)
            .padding(.horizontal, 8)
            .background(isSelected ? Color.accentColor.opacity(0.12) : Color.clear, in: RoundedRectangle(cornerRadius: 6))
        }
        .buttonStyle(.plain)
    }

    private func capabilityRow(_ title: String, status: ISPRSemanticStatus, label: String) -> some View {
        HStack {
            Text(title).isprFont(.caption, weight: .medium)
            Spacer()
            ISPRStatusBadge(label: label, status: status)
        }
    }

    private func serviceRow(_ title: String, detail: String, status: ISPRSemanticStatus, destination: Destination) -> some View {
        Button {
            model.destination = destination
        } label: {
            HStack(spacing: 8) {
                Circle().fill(status.color).frame(width: 8, height: 8)
                Text(title).isprFont(.caption, weight: .semibold)
                Spacer()
                Text(detail).isprFont(.caption2, design: .monospaced).foregroundStyle(.secondary).lineLimit(1)
                Image(systemName: "chevron.right").isprFont(.caption2).foregroundStyle(.tertiary)
            }
        }
        .buttonStyle(.plain)
    }

    private func emptyChartState(icon: String, text: String) -> some View {
        HStack(spacing: 10) {
            Image(systemName: icon).isprFont(.title3).foregroundStyle(.tertiary)
            Text(text).isprFont(.caption).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, minHeight: 84, alignment: .center)
        .padding(8)
    }

    private func timeRangeLabel(_ range: DashboardTimeRange) -> String {
        switch range {
        case .live: return t("リアルタイム（60秒）","Live (60s)")
        case .last1m: return t("1分","1m")
        case .last5m: return t("5分","5m")
        case .last7d: return t("7日間","7d")
        case .custom: return t("任意期間","Custom")
        case .all: return t("全期間", "All")
        case .last15m: return t("15分", "15m")
        case .last1h: return t("1時間", "1h")
        case .last24h: return t("24時間", "24h")
        }
    }

    private func httpProtocolColor(_ kind: DashboardHTTPProtocolKind) -> Color {
        switch kind {
        case .webSocket: return .purple
        case .http2: return .blue
        case .otherHTTPS: return .green
        case .otherHTTP: return .orange
        }
    }

    private func statusGroupColor(_ group: DashboardHTTPStatusGroup) -> Color {
        switch group {
        case .success2xx: return .green
        case .redirect3xx: return .blue
        case .clientError4xx: return .orange
        case .serverError5xx: return .red
        case .tlsFailed: return .purple
        case .pendingOrOther: return .secondary
        }
    }
}

private extension DashboardView {
    var jobStatus: ISPRSemanticStatus {
        switch model.dashboardRuntime.helper {
        case .running: .primary
        case .idle: .standby
        case .failed: .error
        case .unknown: .unverified
        }
    }
    var jobText: String {
        switch model.dashboardRuntime.helper {
        case .running: t("実行中","Running")
        case .idle: t("オンデマンド待機","On-demand idle")
        case .failed: t("異常停止","Abnormal exit")
        case .unknown: t("プロセス未確認","Process unknown")
        }
    }
    var listenerText: String {
        switch model.dashboardRuntime.listener {
        case true: t("待受確認","Listening")
        case false: t("対象ポートなし","Port absent")
        default: t("待受未確認","Listener unverified")
        }
    }

    @ViewBuilder var dates: some View {
        DatePicker(t("開始","From"), selection: $model.dashboardFrom, in: ...model.dashboardThrough)
        DatePicker(t("終了","To"), selection: $model.dashboardThrough, in: model.dashboardFrom...)
    }

    var controls: some View {
        ViewThatFits(in: .horizontal) {
            HStack { target; Spacer(); actions }
            VStack(alignment: .leading) { target; actions }
        }
        .padding(.horizontal,16).padding(.vertical,9)
        .background(.bar)
    }

    var target: some View {
        HStack {
            Text(model.mode.rawValue).isprFont(.headline)
            ISPRStatusBadge(label: model.capture.isRunning ? t("取得中","Capturing") :
                model.proxyStatus.isRunning ? t("プロキシ稼働中","Proxy running") :
                model.analysisRunning ? t("処理中","Working") : t("待機中","Standby"),
                status:model.analysisRunning ? .primary : .standby)
            Text(model.mode == .intercept ? (model.proxyStatus.isRunning ? model.proxyStatus.listenAddress : "\(model.proxyListenHost):\(model.proxyListenPort)") :
                 (model.mode == .gateway ? model.selectedUplink : model.selectedInterface + " " + model.captureClientIPv4))
                .isprFont(.caption).lineLimit(1)
            if let warnings = model.snapshot?.warnings, !warnings.isEmpty {
                Button { model.destination = .setup } label: {
                    Label(String(warnings.count), systemImage:"exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                }.buttonStyle(.plain).help(warnings.joined(separator:"\n"))
                .accessibilityLabel(t("回線警告","Network warnings") + " " + String(warnings.count))
            }
            if let date = model.dashboardStarted { Text(date, style:.timer).monospacedDigit() }
        }
    }

    var actions: some View {
        HStack(spacing: 8) {
            Button(t("開始","Start")) { Task { await model.start() } }
                .buttonStyle(.borderedProminent)
                .disabled(!model.canStartAnalysis)
                .help(t("解析開始","Start analysis") + " ⌥⌘R")
            Button(t("停止","Stop")) { Task { await model.stopAnalysis() } }
                .disabled(!model.analysisRunning || model.stoppingAll)
                .help(t("解析停止","Stop analysis") + " ⌘.")
            Button {
                Task { await model.emergencyStop() }
            } label: { Label(t("緊急停止","Emergency stop"),systemImage:"stop.circle.fill") }.buttonStyle(.plain)
                .padding(.horizontal,8).padding(.vertical,3)
                .foregroundStyle(.white).background(Color(red:0.77,green:0.12,blue:0.13),in:Capsule())
                .disabled(model.stoppingAll)
                .help(t("取得・プロキシ・検証・障害・AIを停止。共有は維持","Stop capture, proxy, tests, faults and AI. Keep sharing.") + " ⇧⌘.")
            Button(t("障害解除","Clear faults")) { model.disableAllFaultSimulations() }
                .disabled(!model.trafficRules.faultSimulation.enabled)
            Menu {
                Button(t("更新","Refresh")) { Task { await model.refresh(); await model.refreshFlows(); model.dashboardRefresh += 1 } }
                Button(t("セットアップ","Setup")) { model.destination = .setup }
                Picker(t("回線の更新間隔","Link interval"),selection:$interval) {
                    ForEach([1,2,5,10],id: \.self) { Text("\($0) s").tag($0) }
                }
            } label: { Image(systemName:"ellipsis.circle") }.fixedSize()
        }.controlSize(.small)
    }

    func scope(_ snap: DashboardMetricsSnapshot) -> some View {
        VStack(alignment:.leading,spacing:4) {
            Text(t("保存HTTP本文","Saved HTTP bodies") + " · \(snap.filteredFlowCount) / \(snap.totalLoadedFlowCount) · " + timeRangeLabel(snap.timeRange) + " · " + (snap.selectedDevice ?? t("全端末","All clients")))
            if let first = history?.first, let last = history?.last {
                Text(t("保存範囲","Available") + "  " + first.formatted() + " – " + last.formatted())
            }
            if !model.rows.isEmpty || model.importedFile != nil || model.capture.isRunning || model.capture.packetCount > 0 {
                Text(t("パケット部分集計","Partial packet preview") + " · \(snap.packetBreakdown.totalPackets) / \(model.rows.count)   ·   " + t("取得全体","Capture total") + "  \(model.capture.packetCount)")
            } else { Text(t("パケット未取得","Packets not observed")) }
        }.isprFont(.caption).foregroundStyle(.secondary).frame(maxWidth:.infinity,alignment:.leading)
    }

    func units(_ value: Double, speed: Bool = false) -> String {
        let labels = speed ? ["bps","Kbps","Mbps","Gbps"] : ["B","KB","MB","GB"]
        var n = value, i = 0
        while n >= 1000 && i < 3 { i += 1; n /= 1000 }
        return n.formatted(.number.precision(.fractionLength(0...2))) + " " + labels[i]
    }

    var speedChart: some View {
        let frozen = showLast && model.dashboardStarted == nil ? model.dashboardFrozen : nil
        let series = frozen ?? model.dashboardLink
        let interface = frozen?.previous?.name ?? link
        return ISPRCard(title: chartTitle(.speed) + " · Mac / " + (interface.isEmpty ? "—" : interface),
                        subtitle: t("単一回線全体・表示中の計測（端末フィルター外）","One interface while visible · independent of client filters"),
                        actionTitle: t("詳細","Details"), action: { model.destination = model.uiMode == .simple ? .setup : .interfaces }) {
            if model.dashboardFrozen != nil && model.dashboardStarted == nil {
                Toggle(t("前回停止時の回線履歴","Show link history at last stop"),isOn:$showLast)
            }
            if series.previous?.name == interface, let last = series.points.last {
                HStack {
                    Label(units(last.down,speed:true),systemImage:"arrow.down").foregroundStyle(.blue)
                    Label(units(last.up,speed:true),systemImage:"arrow.up").foregroundStyle(.orange)
                }.isprFont(.headline)
                Chart(series.points) { item in
                    LineMark(x:.value("Time",item.id),y:.value("bps",item.down),series:.value("Direction","RX")).foregroundStyle(.blue)
                    LineMark(x:.value("Time",item.id),y:.value("bps",item.up),series:.value("Direction","TX")).foregroundStyle(.orange)
                }.frame(height:135 * model.fontScale).onTapGesture { model.destination = model.uiMode == .simple ? .setup : .interfaces }
                Text(t("合計 / 平均 / 最大  ","Total / mean / peak  ") + [last.total,series.average ?? 0,series.peak].map { units($0,speed:true) }.joined(separator:" · ")).isprFont(.caption)
                Text("↓ \(Int(last.receivedPPS)) ↑ \(Int(last.sentPPS)) packets/sec · ↓ \(units(Double(series.rx))) ↑ \(units(Double(series.tx)))").isprFont(.caption)
            } else {
                Text(series.previous == nil ? t("未取得","Unavailable") : t("次の観測を待機中","Waiting for second sample")).foregroundStyle(.secondary)
            }
        }
    }

    func metric(_ title: String, _ value: String, _ destination: Destination) -> some View {
        ISPRSummaryKPICard(title:title,value:value,detail: value == "—" ? t("未取得","Unavailable") : model.localization.text(destination.rawValue),
                           icon:destination.symbol,color:.teal,action:{model.destination = model.uiMode == .simple && !model.visibleDestinations.contains(destination) ? .setup : destination})
    }

    var candidates: [AnomalyCandidate] {
        guard let history else { return [] }
        return model.dashboardEvaluation?.candidates.filter { history.matches.contains($0.flowID) } ?? []
    }

    var evidencePanel: some View {
        ISPRCard(title:t("異常候補・最新の評価","Candidates · last evaluation"),
                 subtitle:t("ルール判定。攻撃の確定ではありません。","Rule findings, not confirmed attacks."),
                 actionTitle:t("AI解析","AI analysis"),action:{model.destination = .aiBaseline}) {
            if let latest = model.dashboardEvaluation?.profile ?? model.baselineProfiles.max(by: { $0.createdAt < $1.createdAt }) {
                Text(latest.deviceIdentifier + " · " + latest.createdAt.formatted(.dateTime.locale(model.localization.locale)) + " · \(flowLabel(Int(latest.sampleFlowCount)))")
            } else { Text(t("未学習","No baseline")) }
            if let evaluation = model.dashboardEvaluation {
                Text("\(candidates.count) " + t("候補","candidates") + " · \(flowLabel(Int(evaluation.evaluatedFlowCount)))")
                if let warning = evaluation.insufficientBaselineWarning { Text(warning) }
                if evaluation.evaluationTruncated { Text(t("部分評価","Partial evaluation")) }
                ForEach(candidates.prefix(6)) { item in
                    Button { Task { await model.inspectEvidence(item) } } label: {
                        Text(item.displayEvidence(using: model.localization).fact + " · Flow " + item.flowID).fixedSize(horizontal:false,vertical:true)
                    }.buttonStyle(.link)
                }
            } else { Text(t("未評価","Not evaluated")) }
            if let analysis = model.dashboardLastAnalysis {
                Text(t("AI推測・最新の解析（今回のセッション）","AI interpretation · last analysis this session")).isprFont(.headline)
                Text(analysis).isprFont(.caption).lineLimit(4)
            }
        }
    }

    func additionalChart(_ id: DashboardChartID,_ snap: DashboardMetricsSnapshot) -> some View {
        let ai = id == .tokens || id == .cost
        let target: Destination = ai || id == .anomalies ? .aiBaseline : .flows
        return ISPRCard(title:chartTitle(id),subtitle: ai ? t("今回のAI解析・直近200回まで","Session · last 200 analyses") : nil,
                        actionTitle:t("詳細","Details"),action:{model.destination = target}) {
            if let history {
                if ai && !model.dashboardUsage.isEmpty {
                    Chart(model.dashboardUsage, id:\.date) { item in
                        if id == .tokens {
                            BarMark(x:.value("Time",item.date),y:.value("Tokens",item.usage.promptTokens+item.usage.completionTokens))
                        } else {
                            LineMark(x:.value("Time",item.date),y:.value("USD",item.usage.estimatedUSD)).symbol(.circle)
                        }
                    }.frame(height:150 * model.fontScale)
                } else if ai || snap.filteredFlowCount == 0 || (id == .anomalies && history.anomalies.isEmpty) {
                    Text(ai || (id == .anomalies && model.dashboardEvaluation == nil) ? t("未取得","Unavailable") : t("対象なし","No matches"))
                } else if id == .protocolBytes {
                    if snap.totalObservedBytes == 0 { Text("0 B") }
                    else {
                        Chart(history.protocolBytes.sorted(by: { $0.key < $1.key }),id:\.key) { pair in
                            SectorMark(angle:.value("B",pair.value),innerRadius:.ratio(0.62)).foregroundStyle(by:.value("Protocol",pair.key))
                        }.frame(height:160 * model.fontScale)
                    }
                } else if id == .clientBytes || id == .hostBytes {
                    let bars = id == .hostBytes ? history.topBytes : snap.devices.sorted { $0.totalBytes > $1.totalBytes }.prefix(8).map { DashboardHostRank(host:$0.deviceID,flowCount:$0.flowCount,totalBytes:$0.totalBytes) }
                    Chart(bars) { bar in
                        BarMark(x:.value("B",bar.totalBytes),y:.value("Host",bar.host)).foregroundStyle(.teal)
                    }.frame(height:CGFloat(bars.count)*30*model.fontScale+40)
                } else {
                    let series = id == .volume ? history.volume : id == .errors ? history.failures : history.anomalies
                    Chart(series.sorted(by: { $0.key < $1.key }),id:\.key) { pair in
                        if id == .errors {
                            LineMark(x:.value("Time",pair.key),y:.value("Errors",pair.value)).symbol(.circle).foregroundStyle(.orange)
                        } else {
                            BarMark(x:.value("Time",pair.key),y:.value("Value",pair.value)).foregroundStyle(.teal)
                        }
                    }.frame(height:150 * model.fontScale)
                }
            }
        }.contentShape(Rectangle()).onTapGesture { model.destination = target }
    }
}

private struct NetworkCheckTime: View {
    let model: AppModel
    let title: String

    var body: some View {
        if let date = model.networkObservedAt {
            Text(title + " · " + date.formatted(.dateTime.locale(model.localization.locale))).isprFont(.caption)
        }
    }
}

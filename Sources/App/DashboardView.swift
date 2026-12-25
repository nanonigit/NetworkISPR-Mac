import SwiftUI
import Charts
import NetworkISPRCore

private struct DashboardInputSignature: Equatable {
    let flowCount: Int
    let firstFlowID: String?
    let lastFlowID: String?
    let packetCount: Int
    let firstPacketNumber: Int?
    let lastPacketNumber: Int?
    let rules: TrafficRuleSet
    let baselineCount: Int
    let mcpAuditCount: Int
    let firstAuditID: String?
    let warnings: [String]
    let warningsObservedAt: Date?
    let timeRange: DashboardTimeRange
    let selectedDevice: String
}

struct DashboardView: View {
    @Bindable var model: AppModel
    @State private var timeRange: DashboardTimeRange = .all
    @State private var selectedDevice: String = ""
    @State private var showOperatingControls = true
    @State private var cachedSnapshot: DashboardMetricsSnapshot?

    private var ja: Bool { model.localization.resolvedLanguage == .japanese }
    private func t(_ j: String, _ e: String) -> String { ja ? j : e }

    private var twoColumnGrid: [GridItem] {
        [
            GridItem(.flexible(minimum: 300), spacing: 14, alignment: .top),
            GridItem(.flexible(minimum: 300), spacing: 14, alignment: .top)
        ]
    }

    private var inputSignature: DashboardInputSignature {
        DashboardInputSignature(
            flowCount: model.flows.count,
            firstFlowID: model.flows.first?.id,
            lastFlowID: model.flows.last?.id,
            packetCount: model.rows.count,
            firstPacketNumber: model.rows.first?.id,
            lastPacketNumber: model.rows.last?.id,
            rules: model.trafficRules,
            baselineCount: model.baselineProfiles.count,
            mcpAuditCount: model.mcpAuditEntries.count,
            firstAuditID: model.mcpAuditEntries.first?.id,
            warnings: model.snapshot?.warnings ?? [],
            warningsObservedAt: model.snapshot?.observedAt,
            timeRange: timeRange,
            selectedDevice: selectedDevice
        )
    }

    private func computeSnapshot() -> DashboardMetricsSnapshot {
        DashboardMetricsAggregator.build(
            flows: model.flows,
            packets: model.rows.map(\.packet),
            rules: model.trafficRules,
            baselines: model.baselineProfiles,
            mcpAudit: model.mcpAuditEntries,
            warnings: model.snapshot?.warnings ?? [],
            warningsObservedAt: model.snapshot?.observedAt,
            timeRange: timeRange,
            selectedDevice: selectedDevice.isEmpty ? nil : selectedDevice
        )
    }

    var body: some View {
        let snap = cachedSnapshot ?? computeSnapshot()
        let isSimple = (model.uiMode == .simple)
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                headerRow(snap)

                if snap.faultSimulationActive {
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

                if !isSimple {
                    filterBar(snap)
                }
                topologyCard
                kpiGrid(snap, isSimple: isSimple)

                if isSimple {
                    operatingModeCard
                    ISPRCard(
                        title: t("Simple モード表示中", "Simple Mode Active"),
                        subtitle: t("詳細なSwift Chartsグラフ・サービス稼働状態・観測端末・監査イベントは Advanced モードで確認できます。", "Switch to Advanced mode to view detailed charts, service runtime status, observed devices, and audit events."),
                        actionTitle: t("Advanced へ切替", "Switch to Advanced"),
                        action: { model.uiMode = .advanced }
                    ) {
                        EmptyView()
                    }
                } else {
                    chartsSection(snap)
                    operatingModeCard
                    operationalPanelsGrid(snap)
                    devicesAndEventsGrid(snap)
                }
            }
            .padding(24)
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .task(id: inputSignature) {
            cachedSnapshot = computeSnapshot()
        }
    }

    // MARK: - Header & Status Strip

    private func headerRow(_ snap: DashboardMetricsSnapshot) -> some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 10) {
                    Text(t("ネットワーク解析ダッシュボード", "Network Inspection Dashboard"))
                        .font(.title2.bold())
                    ISPRStatusBadge(
                        label: model.capture.isRunning
                            ? t("キャプチャ中", "Capturing")
                            : (model.proxyStatus.isRunning ? t("プロキシ稼働中", "Proxy Running") : t("待機中", "Standby")),
                        status: (model.capture.isRunning || model.proxyStatus.isRunning) ? .active : .standby
                    )
                }
                Text(t(
                    "iPhone USB上流・Mac Wi-Fi AP・パケット/HTTP/AI/MCP の状態を一目で把握し、詳細画面へ直接遷移できます。",
                    "Monitor iPhone USB uplink, Mac Wi-Fi AP, packet/HTTP inspection, AI, and MCP status with one-click drilldowns."
                ))
                .font(.caption)
                .foregroundStyle(.secondary)
            }
            Spacer(minLength: 12)
            VStack(alignment: .trailing, spacing: 4) {
                HStack(spacing: 8) {
                    Button {
                        Task {
                            await model.refresh()
                            await model.refreshFlows()
                        }
                    } label: {
                        Label(t("更新", "Refresh"), systemImage: "arrow.clockwise")
                    }
                    .disabled(model.isRefreshing)
                    .keyboardShortcut("r", modifiers: [.command])

                    Button {
                        model.destination = .setup
                    } label: {
                        Label(t("セットアップ", "Setup"), systemImage: "checklist")
                    }
                    .buttonStyle(.borderedProminent)
                }
                if let observed = model.snapshot?.observedAt {
                    Text(t("最終観測: ", "Last observed: ") + observed.formatted(Date.FormatStyle(date: .omitted, time: .standard).locale(model.localization.locale)))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    // MARK: - Filter Bar

    private func filterBar(_ snap: DashboardMetricsSnapshot) -> some View {
        ISPRFilterBar {
            Label(t("期間", "Range"), systemImage: "clock")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            Picker("", selection: $timeRange) {
                ForEach(DashboardTimeRange.allCases) { r in
                    Text(timeRangeLabel(r)).tag(r)
                }
            }
            .labelsHidden()
            .pickerStyle(.segmented)
            .frame(width: 220)

            Divider().frame(height: 18)

            Label(t("端末", "Client"), systemImage: "desktopcomputer")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            Picker("", selection: $selectedDevice) {
                Text(t("すべての端末", "All Clients")).tag("")
                ForEach(snap.availableDevices, id: \.self) { dev in
                    Text(dev).tag(dev)
                }
            }
            .labelsHidden()
            .frame(width: 170)

            Spacer()

            Text(t(
                "表示母数: フロー \(snap.filteredFlowCount)件 / パケット \(snap.packetBreakdown.totalPackets)件",
                "Scope: \(snap.filteredFlowCount) flows / \(snap.packetBreakdown.totalPackets) packets"
            ))
            .font(.caption)
            .foregroundStyle(.secondary)
            .monospacedDigit()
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
            HStack(spacing: 10) {
                topologyNode(
                    title: t("検証機器", "Target Device"),
                    symbol: "sensor",
                    badge: model.clientUserConfirmed ? t("利用者確認", "User Confirmed") : t("接続未検証", "Unverified"),
                    status: clientBadgeStatus,
                    detail: model.captureClientIPv4.isEmpty ? t("対象IP未指定", "All devices") : model.captureClientIPv4
                )
                Image(systemName: "arrow.left.arrow.right").foregroundStyle(.tertiary)
                topologyNode(
                    title: "MacBook (AP / Bridge)",
                    symbol: "laptopcomputer",
                    badge: model.sharingDetected ? t("AP・ブリッジ観測", "AP/Bridge Observed") : (model.sharingUserConfirmed ? t("利用者確認", "User Confirmed") : t("共有未確認", "Unverified")),
                    status: macBadgeStatus,
                    detail: model.observedBridge ?? (model.snapshot?.wifiInterfaces.map(\.name).joined(separator: ", ") ?? t("検出中", "Scanning"))
                )
                Image(systemName: "arrow.left.arrow.right").foregroundStyle(.tertiary)
                topologyNode(
                    title: "iPhone USB",
                    symbol: "iphone",
                    badge: uplinkVerified ? t("HTTPS疎通確認済", "HTTPS Verified") : (uplinkHasCandidate ? t("候補検出", "Candidate") : t("未検出", "Not Found")),
                    status: usbBadgeStatus,
                    detail: usbStatus
                )
                Image(systemName: "arrow.left.arrow.right").foregroundStyle(.tertiary)
                topologyNode(
                    title: "Internet",
                    symbol: "globe",
                    badge: model.snapshot?.primaryIPv4Interface != nil ? t("IPv4経路あり", "IPv4 Route") : t("経路未検出", "No Route"),
                    status: model.snapshot?.primaryIPv4Interface != nil ? .primary : .unverified,
                    detail: model.snapshot?.primaryIPv4Interface ?? "—"
                )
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
                .font(.title2)
                .foregroundStyle(status.color)
            Text(title)
                .font(.caption.weight(.semibold))
                .lineLimit(1)
            ISPRStatusBadge(label: badge, status: status)
            Text(detail)
                .font(.caption2.monospaced())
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

    private func kpiGrid(_ snap: DashboardMetricsSnapshot, isSimple: Bool) -> some View {
        let dbTotal = model.flowDBStats?.flowCount
        let dbBytes = model.flowDBStats.map { ByteCountFormatter.string(fromByteCount: $0.databaseBytes, countStyle: .file) }
        let pktCount = model.capture.packetCount > 0 ? model.capture.packetCount : model.rows.count
        let pktDetail = model.capture.isRunning
            ? t("ライブ取得中 · \(model.capture.files.count)ファイル", "Live capture · \(model.capture.files.count) files")
            : (model.rows.isEmpty ? t("未取得（PCAP読込または開始）", "Idle (open PCAP or start)") : t("読込済みプレビュー \(model.rows.count)件", "Loaded preview: \(model.rows.count)"))

        return LazyVGrid(columns: [GridItem(.adaptive(minimum: 175), spacing: 12, alignment: .top)], spacing: 12) {
            ISPRSummaryKPICard(
                title: t("パケット", "Packets"),
                value: "\(pktCount)",
                detail: pktDetail,
                icon: "waveform.path",
                color: .blue,
                action: { model.destination = .packets }
            )

            ISPRSummaryKPICard(
                title: t("HTTPフロー", "HTTP Flows"),
                value: dbTotal.map(String.init) ?? "\(snap.filteredFlowCount)",
                detail: t(
                    "表示母数: \(snap.filteredFlowCount)件 · 合計 \(ByteCountFormatter.string(fromByteCount: Int64(snap.totalObservedBytes), countStyle: .file))",
                    "In scope: \(snap.filteredFlowCount) · \(ByteCountFormatter.string(fromByteCount: Int64(snap.totalObservedBytes), countStyle: .file))"
                ),
                icon: "globe",
                color: .teal,
                action: { model.destination = .flows }
            )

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

            if !isSimple {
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
            }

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
        }
    }

    // MARK: - Swift Charts Visual Analytics

    private func chartsSection(_ snap: DashboardMetricsSnapshot) -> some View {
        LazyVGrid(columns: twoColumnGrid, spacing: 14) {
            httpProtocolDonutCard(snap)
            httpStatusBarCard(snap)
            topHostsBarCard(snap)
            packetBreakdownCard(snap)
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
                                .font(.title3.bold())
                                .monospacedDigit()
                            Text(t("件", "flows"))
                                .font(.caption2)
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
                                        .font(.caption)
                                        .foregroundStyle(.primary)
                                    Spacer()
                                    Text("\(slice.count)")
                                        .font(.caption.monospacedDigit().weight(.semibold))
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
                                        .font(.caption.monospaced())
                                        .lineLimit(1)
                                    Spacer()
                                    Text("\(item.flowCount) · \(ByteCountFormatter.string(fromByteCount: Int64(item.totalBytes), countStyle: .file))")
                                        .font(.caption2.monospacedDigit())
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
            badgeText: "\(pb.totalPackets)",
            badgeStatus: pb.totalPackets > 0 ? .primary : .standby,
            actionTitle: t("パケット一覧", "Packets"),
            action: { model.destination = .packets }
        ) {
            if pb.totalPackets == 0 {
                emptyChartState(
                    icon: "waveform.path.ecg",
                    text: t("パケットはまだ取得・読込されていません。", "No packets captured or loaded yet.")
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
                    .disabled(model.capture.isRunning || model.isBusy)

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
                                .buttonStyle(.borderedProminent)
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

    private func operationalPanelsGrid(_ snap: DashboardMetricsSnapshot) -> some View {
        LazyVGrid(columns: twoColumnGrid, spacing: 14) {
            analysisStatusCard(snap)
            servicesRuntimeCard
        }
    }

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
                    status: model.proxyStatus.isRunning ? .active : (model.proxyStatus.binaryPath != nil ? .standby : .warning),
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
                    detail: model.capture.isRunning ? "\(model.capture.packetCount) pkts" : t("待機中", "Idle"),
                    status: model.capture.isRunning ? .active : .standby,
                    destination: .packets
                )
                Divider()
                serviceRow(
                    "mitmproxy (mitmdump)",
                    detail: model.proxyStatus.isRunning ? model.proxyStatus.listenAddress : (model.proxyStatus.binaryPath ?? t("未検出", "Not found")),
                    status: model.proxyStatus.isRunning ? .active : (model.proxyStatus.binaryPath != nil ? .standby : .warning),
                    destination: .flows
                )
                Divider()
                serviceRow(
                    t("特権ヘルパー (SMAppService)", "Privileged Helper"),
                    detail: model.helperRegistrationStatus?.localizedDescription ?? t("未確認", "Unknown"),
                    status: model.helperRegistrationStatus == .enabled ? .active : .standby,
                    destination: .security
                )
                Divider()
                serviceRow(
                    "SQLite Flow Store",
                    detail: model.flowDBStats.map { "\($0.flowCount) flows · \(ByteCountFormatter.string(fromByteCount: $0.databaseBytes, countStyle: .file))" } ?? t("未取得", "Not loaded"),
                    status: model.flowDBStats != nil ? .active : .standby,
                    destination: .flows
                )
                Divider()
                serviceRow(
                    "AI Provider (\(model.aiConfig.kind.rawValue))",
                    detail: model.aiConfig.model,
                    status: model.aiConfig.kind.isLocal || model.aiConfig.explicitSendApproved ? .primary : .warning,
                    destination: .aiBaseline
                )
                Divider()
                serviceRow(
                    "MCP Server / Client",
                    detail: model.mcpPolicy.allowActiveTools ? t("Active許可中", "Active Allowed") : t("Read-Only保護", "Read-Only"),
                    status: model.mcpPolicy.allowActiveTools ? .warning : .active,
                    destination: .mcpAgent
                )
            }
        }
    }

    // MARK: - Observed Devices & Recent Events

    private func devicesAndEventsGrid(_ snap: DashboardMetricsSnapshot) -> some View {
        LazyVGrid(columns: twoColumnGrid, spacing: 14) {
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
                                        Text(ev.title).font(.caption.weight(.semibold)).lineLimit(1)
                                        Text(ev.detail).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                                    }
                                    Spacer()
                                    Text(ev.timestamp.formatted(date: .omitted, time: .shortened))
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(.tertiary)
                                }
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
        }
    }

    // MARK: - Sub-controls & Helpers

    private var interceptControls: some View {
        let mode = model.proxyStatus.isRunning ? model.proxyStatus.mode : model.proxyMode
        let configuredPort = max(1024, min(model.proxyListenPort, 65535))
        let address = model.proxyStatus.isRunning ? model.proxyStatus.listenAddress : "\(model.proxyListenHost):\(configuredPort)"
        return VStack(alignment: .leading, spacing: 10) {
            StatusRow(title: "HTTP/HTTPSプロキシ", value: model.proxyStatusTitle, symbol: "dot.radiowaves.left.and.right")
            StatusRow(title: "待受アドレス", value: address, symbol: "network")
            Text(LocalizedStringKey(mode == .transparent
                ? "透過モードには構成済みの転送経路が必要です。"
                : "通常モードでは、許可した検証機器にプロキシを設定します。"))
                .font(.caption).foregroundStyle(.secondary)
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
                Text(dev.deviceID).font(.caption.monospaced().bold())
                if dev.hasBaseline {
                    ISPRStatusBadge(label: t("基準あり", "Baseline"), status: .active)
                }
                if dev.tlsFailureCount > 0 {
                    ISPRStatusBadge(label: "TLS: \(dev.tlsFailureCount)", status: .warning)
                }
                Spacer()
                Text("\(dev.flowCount) flows · \(bytesText)")
                    .font(.caption2.monospacedDigit())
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
            Text(title).font(.caption.weight(.medium))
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
                Text(title).font(.caption.weight(.semibold))
                Spacer()
                Text(detail).font(.caption2.monospaced()).foregroundStyle(.secondary).lineLimit(1)
                Image(systemName: "chevron.right").font(.caption2).foregroundStyle(.tertiary)
            }
        }
        .buttonStyle(.plain)
    }

    private func emptyChartState(icon: String, text: String) -> some View {
        HStack(spacing: 10) {
            Image(systemName: icon).font(.title3).foregroundStyle(.tertiary)
            Text(text).font(.caption).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, minHeight: 84, alignment: .center)
        .padding(8)
    }

    private func timeRangeLabel(_ range: DashboardTimeRange) -> String {
        switch range {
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

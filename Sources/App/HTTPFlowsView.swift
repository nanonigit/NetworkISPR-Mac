import SwiftUI
import NetworkISPRCore

struct HTTPFlowsView: View {
    @Bindable var model: AppModel
    @FocusState private var searchFocused: Bool
    private var selectedFlowID: String? {
        get { model.inspectedFlowID }
        nonmutating set { model.inspectedFlowID = newValue }
    }
    @State private var detailTab: FlowDetailTab = .overview
    @State private var viewMode: FlowViewMode = .sequence
    @State private var showCASheet = false
    @State private var confirmCAArchive = false
    @State private var isManagingCA = false
    @State private var caActionMessage: String?
    @State private var showPinningSheet = false
    @State private var showRetentionSheet = false
    @State private var headerHeight: CGFloat = 112

    enum FlowViewMode: String, CaseIterable, Identifiable {
        case sequence = "Sequence"
        case structure = "Structure"
        var id: String { rawValue }
    }

    enum FlowDetailTab: String, CaseIterable, Identifiable {
        case overview = "概要"
        case request = "リクエスト"
        case response = "レスポンス"
        case websocket = "WebSocket"
        var id: String { rawValue }
    }

    private var selectedFlow: HTTPFlow? {
        guard let id = selectedFlowID else { return nil }
        return model.flows.first { $0.id == id } ?? (model.baselineEvidence?.id == id ? model.baselineEvidence : nil)
    }

    var body: some View {
        GeometryReader { geo in
            VStack(spacing: 0) {
                VStack(spacing: 0) {
                    proxyControlBar
                        .onDisappear { model.baselineEvidence = nil }
                    Divider()
                    filterBar
                    Divider()
                }
                .background(
                    GeometryReader { headerGeo in
                        Color.clear.preference(key: HTTPFlowsHeaderHeightKey.self, value: headerGeo.size.height)
                    }
                )

                HSplitView {
                    flowTable
                        .frame(minWidth: 420, maxWidth: .infinity, maxHeight: .infinity)
                    flowInspector
                        .frame(minWidth: 340, idealWidth: 420, maxHeight: .infinity)
                }
                .frame(width: geo.size.width, height: max(200, geo.size.height - headerHeight))
            }
            .frame(width: geo.size.width, height: geo.size.height, alignment: .top)
        }
        .onPreferenceChange(HTTPFlowsHeaderHeightKey.self) { height in
            if height > 0, abs(height - headerHeight) > 0.5 {
                headerHeight = height
            }
        }
        .sheet(isPresented: $showCASheet) {
            caSheet
        }
        .sheet(isPresented: $showPinningSheet) {
            pinningSheet
        }
        .sheet(isPresented: $showRetentionSheet) {
            FlowRetentionSheet(model: model, suggestedDays: model.flowDBStats?.retentionDays ?? FlowDatabase.defaultRetentionDays,
                               automaticCleanup: model.flowDBStats?.automaticRetentionCleanup ?? false)
        }
        .task {
            await model.refreshFlows()
        }
    }

    private var proxyControlBar: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 12) {
                Label(
                    LocalizedStringKey(model.proxyStatusTitle),
                    systemImage: model.proxyStatus.isRunning ? "dot.radiowaves.left.and.right" : "pause.circle"
                )
                .foregroundStyle(model.proxyStatus.isRunning ? .green : .secondary)
                .isprFont(.headline)

                Picker("プロキシモード", selection: $model.proxyMode) {
                    Text("Regular").tag(ProxyMode.regular)
                    Text("Transparent").tag(ProxyMode.transparent)
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .frame(width: 190)
                .disabled(model.proxyStatus.isRunning || model.isStartingProxy || model.isStoppingProxy)

                TextField("Host", text: $model.proxyListenHost)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 110)
                    .disabled(model.proxyStatus.isRunning || model.isStartingProxy || model.isStoppingProxy)

                TextField("Port", value: $model.proxyListenPort, format: .number)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 72)
                    .disabled(model.proxyStatus.isRunning || model.isStartingProxy || model.isStoppingProxy)

                ProxyLifecycleButton(model: model) {
                    Task { await model.startProxy() }
                }

                Spacer()

                if !model.tlsPinningSuspects.isEmpty {
                    Button {
                        showPinningSheet = true
                    } label: {
                        Label("TLS Pinning疑い (\(model.tlsPinningSuspects.count))", systemImage: "exclamationmark.shield.fill")
                    }
                    .foregroundStyle(.orange)
                }

                Button {
                    showCASheet = true
                } label: {
                    Label("CA証明書", systemImage: "checkmark.shield")
                }

                Button {
                    model.importHAR()
                } label: {
                    Label("HAR読込", systemImage: "square.and.arrow.down")
                }

                Button {
                    model.exportHAR()
                } label: {
                    Label("HAR出力", systemImage: "square.and.arrow.up")
                }
                .disabled(model.flows.isEmpty)

                Button(role: .destructive) {
                    Task {
                        selectedFlowID = nil
                        await model.clearFlows()
                    }
                } label: {
                    Label("全消去", systemImage: "trash")
                }
                .disabled(model.flows.isEmpty)
            }

            HStack(spacing: 16) {
                if let binary = model.proxyStatus.binaryPath {
                    Text("mitmdump: \(binary)")
                        .isprFont(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Text("mitmdumpが見つかりません。`brew install mitmproxy` で導入するとライブHTTP/HTTPS解析が利用できます（HAR読込とSQLite閲覧は現在も利用可能）。")
                        .isprFont(.caption)
                        .foregroundStyle(.orange)
                }
                Spacer()
                if let stats = model.flowDBStats {
                    Text(
                        model.localization.format(
                            "SQLite保存: %@件 / %@",
                            String(stats.flowCount),
                            ByteCountFormatter.string(fromByteCount: stats.databaseBytes, countStyle: .file)
                        )
                    )
                    .isprFont(.caption)
                    .foregroundStyle(.secondary)
                }
                Button("フローの保持期間…") { showRetentionSheet = true }
                    .disabled(model.flowDBStats == nil)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    private var filterBar: some View {
        HStack(spacing: 12) {
            Picker("表示形式", selection: $viewMode) {
                ForEach(FlowViewMode.allCases) { mode in
                    Text(model.localization.text(mode.rawValue)).tag(mode)
                }
            }
            .labelsHidden()
            .pickerStyle(.segmented)
            .frame(width: 170)

            TextField("ホスト・パス・メソッドで検索", text: $model.flowSearchText)
                .focused($searchFocused)
                .onChange(of: model.requestSearch, initial: true) {
                    if model.requestSearch {
                        searchFocused = true
                        model.requestSearch = false
                    }
                }
                .textFieldStyle(.roundedBorder)
                .onChange(of: model.flowSearchText) {
                    Task { await model.refreshFlows() }
                }
            Toggle("WebSocketのみ", isOn: $model.flowWebSocketOnly)
                .onChange(of: model.flowWebSocketOnly) {
                    Task { await model.refreshFlows() }
                }
            Toggle("復号済みのみ", isOn: $model.flowDecryptedOnly)
                .onChange(of: model.flowDecryptedOnly) {
                    Task { await model.refreshFlows() }
                }
            Toggle("HAR・cURL出力時に機密マスク", isOn: $model.maskSensitiveOnExport)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
    }

    private var flowTable: some View {
        Group {
            if model.flows.isEmpty {
                ContentUnavailableView(
                    "HTTPフローがありません",
                    systemImage: "globe",
                    description: Text("プロキシを開始するか、既存のHARファイルを読み込んでください。")
                )
            } else if viewMode == .structure {
                let nodes = FlowStructureBuilder.buildTree(from: model.flows)
                List {
                    OutlineGroup(nodes, children: \.children) { node in
                        if node.isHost {
                            Label("\(node.title) (\(node.totalFlowCount))", systemImage: "server.rack")
                                .isprFont(.headline)
                        } else {
                            DisclosureGroup("\(node.title) (\(node.flowIDs.count))") {
                                ForEach(model.flows.filter { node.flowIDs.contains($0.id) }) { flow in
                                    Button {
                                        selectedFlowID = flow.id
                                    } label: {
                                        HStack {
                                            Text(flow.method).isprFont(.caption, weight: .bold, design: .monospaced)
                                            Text(flow.statusCode.map(String.init) ?? "-")
                                                .isprFont(.caption, design: .monospaced)
                                                .foregroundStyle(statusColor(flow.statusCode))
                                            Text(flow.path).lineLimit(1)
                                            Spacer()
                                            Text(String(format: "%.0f ms", flow.durationMs))
                                                .isprFont(.caption2, design: .monospaced)
                                                .foregroundStyle(.secondary)
                                        }
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                        }
                    }
                }
            } else {
                Table(model.flows, selection: $model.inspectedFlowID) {
                    TableColumn("Method") { flow in
                        Text(flow.method)
                            .isprFont(.body, weight: .bold, design: .monospaced)
                    }.width(min: 55, ideal: 68)
                    TableColumn("Status") { flow in
                        Text(flow.statusCode.map(String.init) ?? "-")
                            .foregroundStyle(statusColor(flow.statusCode))
                            .isprFont(.body, design: .monospaced)
                    }.width(min: 48, ideal: 56)
                    TableColumn("Host") { flow in
                        Text(flow.host).lineLimit(1)
                    }.width(min: 120, ideal: 180)
                    TableColumn("Path") { flow in
                        Text(flow.path).lineLimit(1)
                    }.width(min: 140, ideal: 220)
                    TableColumn("TLS / Proto") { flow in
                        Text(flow.isWebSocket ? "WS (\(flow.webSocketFrames.count))" : flow.tlsState.label)
                            .isprFont(.caption)
                            .foregroundStyle(tlsColor(flow.tlsState))
                            .lineLimit(1)
                    }.width(min: 95, ideal: 125)
                    TableColumn("Time") { flow in
                        Text(String(format: "%.0f ms", flow.durationMs))
                            .isprFont(.caption, design: .monospaced)
                    }.width(min: 55, ideal: 68)
                }
            }
        }
    }

    private var flowInspector: some View {
        Group {
            if let flow = selectedFlow {
                VStack(alignment: .leading, spacing: 0) {
                    HStack {
                        Picker("", selection: $detailTab) {
                            ForEach(FlowDetailTab.allCases) { tab in
                                Text(LocalizedStringKey(tab.rawValue)).tag(tab)
                            }
                        }
                        .pickerStyle(.segmented)
                        Spacer()
                        Button("cURLコピー") {
                            Task { await model.copyCurlCommand(for: flow) }
                        }
                    }
                    .padding(10)
                    Divider()
                    ScrollView {
                        VStack(alignment: .leading, spacing: 12) {
                            switch detailTab {
                            case .overview:
                                overviewSection(flow)
                            case .request:
                                headersAndBodySection(headers: flow.requestHeaders, body: flow.requestBodyPreview, bytes: flow.requestBody)
                            case .response:
                                headersAndBodySection(headers: flow.responseHeaders, body: flow.responseBodyPreview, bytes: flow.responseBody)
                            case .websocket:
                                webSocketSection(flow.webSocketFrames)
                            }
                        }
                        .padding(14)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            } else {
                ContentUnavailableView(
                    "フローを選択してください",
                    systemImage: "sidebar.right",
                    description: Text("一覧からHTTP/HTTPSフローを選択すると詳細を表示します。")
                )
            }
        }
    }

    private func overviewSection(_ flow: HTTPFlow) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            LabeledContent("Flow ID") { Text(flow.id).isprFont(.caption, design: .monospaced).textSelection(.enabled) }
            LabeledContent("URL") { Text(flow.urlString).textSelection(.enabled) }
            LabeledContent("Protocol") { Text(flow.httpVersion) }
            LabeledContent("TLS") {
                Text(flow.tlsState.label)
                    .foregroundStyle(tlsColor(flow.tlsState))
            }
            let ja = model.localization.resolvedLanguage == .japanese
            let missing = ja ? "未取得" : "Not collected"
            Text(verbatim: ja ? "選択した保存フローの記録。現在の接続状態・証明書の信頼性は未確認です。" :
                 "Selected saved flow only. Current connectivity and certificate trust are unverified.")
                .isprFont(.caption).foregroundStyle(.secondary)
            if let code = flow.statusCode {
                Text(verbatim: "HTTP " + String(code))
            } else {
                let reason = switch flow.reasonPhrase {
                case "timeout": ja ? "タイムアウト" : "Timeout"
                case "disconnected": ja ? "接続切断" : "Disconnected"
                case "request_failed": ja ? "リクエスト失敗" : "Request failed"
                default: flow.reasonPhrase ?? missing
                }
                Text(verbatim: (ja ? "応答記録なし · " : "No recorded response · ") + reason)
            }
            if case .unverified = flow.tlsState {
                Text(verbatim: ja ? "TLSの復号は未確認です" : "TLS decryption unverified")
            }
            if case .decrypted(_, let version, let chain) = flow.tlsState {
                Text(verbatim: (ja ? "復号済み · TLSバージョン " : "Decrypted · TLS version ") + (version ?? missing))
                DisclosureGroup(ja ? "上流サーバーが提示した証明書" : "Certificates presented by upstream") {
                    if let chain, !chain.isEmpty {
                        ForEach(Array(chain.enumerated()), id: \.offset) { index, cert in
                            VStack(alignment: .leading) {
                                Text(verbatim: "#\(index + 1)  \((cert.subject.isEmpty ? missing : cert.subject))")
                                Text(verbatim: (ja ? "発行者 " : "Issuer ") + (cert.issuer.isEmpty ? missing : cert.issuer))
                                Text(verbatim: (ja ? "有効開始 " : "Valid from ") + (cert.validFrom ?? missing))
                                Text(verbatim: (ja ? "有効期限 " : "Expires ") + (cert.expires.isEmpty ? missing : cert.expires))
                                Text(verbatim: "SHA-256 " + (cert.sha256.isEmpty ? missing : cert.sha256))
                            }.textSelection(.enabled)
                        }
                    } else {
                        Text(verbatim: ja ? "未取得" : "Not collected")
                    }
                }
            }
            if case .failed(let reason) = flow.tlsState {
                Text(verbatim: (ja ? "TLS失敗 · " : "TLS failed · ") + reason)
                    .isprFont(.caption)
                    .foregroundStyle(.red)
            }
            if case .passthrough(let reason) = flow.tlsState {
                Text(verbatim: (ja ? "暗号化・未復号 · " : "Encrypted, not decrypted · ") + reason)
                    .isprFont(.caption)
                    .foregroundStyle(.orange)
            }
            LabeledContent("Duration") { Text(String(format: "%.1f ms", flow.durationMs)) }
            LabeledContent("Request Size") { Text("\(flow.requestBody.count) bytes") }
            LabeledContent("Response Size") { Text("\(flow.responseBody.count) bytes") }
            if let client = flow.clientAddress {
                LabeledContent("Client") { Text(client).isprFont(.body, design: .monospaced) }
            }
            if let server = flow.serverAddress {
                LabeledContent("Server") { Text(server).isprFont(.body, design: .monospaced) }
            }
            Divider()
            let corr = model.correlatedPackets(for: flow)
            VStack(alignment: .leading, spacing: 6) {
                Text("関連PCAP候補（アドレス・ポート・時刻）").isprFont(.headline)
                if corr.matchedPacketNumbers.isEmpty {
                    Text("一致するPCAPパケットはありません（Packets画面でPCAP読込または取得後に照合されます）。")
                        .isprFont(.caption).foregroundStyle(.secondary)
                } else {
                    Text("信頼度: \(corr.confidence.rawValue) · 一致 \(corr.matchedPacketNumbers.count)件")
                        .isprFont(.caption).foregroundStyle(.secondary)
                    HStack {
                        ForEach(corr.matchedPacketNumbers.prefix(6), id: \.self) { num in
                            Button("Packet #\(num)") {
                                model.jumpToPacket(number: num)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                }
            }
        }
    }

    private func headersAndBodySection(headers: [HTTPHeader], body: String, bytes: Data) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Headers (\(headers.count))").isprFont(.headline)
            if headers.isEmpty {
                Text("ヘッダーなし").isprFont(.caption).foregroundStyle(.secondary)
            } else {
                ForEach(headers) { header in
                    HStack(alignment: .top, spacing: 6) {
                        Text(header.name + ":")
                            .isprFont(.caption, weight: .bold, design: .monospaced)
                        Text(header.value)
                            .isprFont(.caption, design: .monospaced)
                            .textSelection(.enabled)
                    }
                }
            }
            Divider()
            Text("Body").isprFont(.headline)
            if body.isEmpty {
                Text("ボディなし").isprFont(.caption).foregroundStyle(.secondary)
            } else {
                if let formatted = HTTPFlow.formattedJSONPreview(bytes) {
                    DisclosureGroup(model.localization.resolvedLanguage == .japanese ? "JSON整形表示" : "Formatted JSON") {
                        Text(verbatim: formatted).isprFont(.caption, design: .monospaced).textSelection(.enabled)
                    }
                }
                Text(verbatim: body)
                    .isprFont(.caption, design: .monospaced)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
                    .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 6))
            }
        }
    }

    private func webSocketSection(_ frames: [WebSocketFrameRecord]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            if frames.isEmpty {
                Text("WebSocketフレームはありません。").isprFont(.caption).foregroundStyle(.secondary)
            } else {
                ForEach(frames) { frame in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(frame.direction == .clientToServer ? "↑ Client" : "↓ Server")
                                .isprFont(.caption, weight: .bold)
                                .foregroundStyle(frame.direction == .clientToServer ? .blue : .green)
                            Text(frame.opcode.rawValue.uppercased())
                                .isprFont(.caption2, design: .monospaced)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text("\(frame.byteCount) B")
                                .isprFont(.caption2, design: .monospaced)
                                .foregroundStyle(.secondary)
                        }
                        Text(frame.payloadPreview)
                            .isprFont(.caption, design: .monospaced)
                            .textSelection(.enabled)
                    }
                    .padding(8)
                    .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 6))
                }
            }
        }
    }

    private var caSheet: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("mitmproxy CA証明書管理").isprFont(.title3, weight: .bold)
            let ca = model.proxyStatus.caStatus
            LabeledContent("状態") {
                switch ca.state {
                case .generated: Text("生成済み")
                case .notGenerated: Text("未生成（プロキシ初回起動時に自動生成）")
                case .invalid: Text("公開CA証明書を読み込めません。mitmproxyの証明書ファイルを確認してください。")
                }
            }
            LabeledContent("格納先") {
                Text(ca.certificatePEMPath.path)
                    .isprFont(.caption, design: .monospaced)
                    .textSelection(.enabled)
            }
            if let fp = ca.sha256Fingerprint {
                LabeledContent("SHA-256") {
                    Text(fp).isprFont(.caption, design: .monospaced).textSelection(.enabled)
                }
            }
            Text("NetworkISPRはOSのシステムキーチェーンを自動変更しません。HTTPS復号を行う許可済み対象機器へ手動で証明書をインストールしてください。証明書ピンニングを行うアプリは復号できない場合があります。")
                .isprFont(.caption)
                .foregroundStyle(.secondary)
            HStack {
                Button("CA証明書を書き出す") {
                    model.exportCACertificate()
                }
                .disabled(ca.state != .generated)
                Button("Archive current CA…") { confirmCAArchive = true }
                    .disabled(!canManageCA)
                Button("Restore CA…") {
                    runCAAction {
                        guard try await model.restoreProxyCA() else { return nil }
                        return model.localization.text("The archived CA was restored.")
                    }
                }
                .disabled(!canManageCA || ca.state != .notGenerated)
                Spacer()
                Button("閉じる") { showCASheet = false }
                    .keyboardShortcut(.cancelAction)
            }
            if let caActionMessage {
                Text(caActionMessage).isprFont(.caption).textSelection(.enabled)
            }
        }
        .padding(20)
        .frame(width: 520)
        .confirmationDialog("Archive the current proxy CA?", isPresented: $confirmCAArchive, titleVisibility: .visible) {
            Button("Archive CA") {
                runCAAction {
                    let archive = try await model.archiveProxyCA()
                    return model.localization.format("CA archived at %@.", archive.path)
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The current CA is kept in a private archive. Before using a new CA, update trust on your test devices.")
        }
    }

    private var canManageCA: Bool {
        !isManagingCA && !model.proxyStatus.isRunning && !model.isStartingProxy && !model.isStoppingProxy
    }

    private func runCAAction(_ perform: @escaping @MainActor () async throws -> String?) {
        guard canManageCA else { return }
        isManagingCA = true
        caActionMessage = nil
        Task {
            defer { isManagingCA = false }
            do {
                caActionMessage = try await perform()
            } catch let error as SecurityPolicyError {
                caActionMessage = error.localizedErrorDescription(using: model.localization)
            } catch {
                caActionMessage = error.localizedDescription
            }
        }
    }

    private var pinningSheet: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("TLS Pinning 疑いホスト一覧（TD-08）").isprFont(.title3, weight: .bold)
            Text("TLSハンドシェイク失敗（bad_certificate / unknown_ca 等）から自動抽出したホストです。")
                .isprFont(.caption).foregroundStyle(.secondary)
            List(model.tlsPinningSuspects) { s in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(s.host).isprFont(.headline, design: .monospaced)
                        Spacer()
                        Text("\(s.failureCount)回失敗").isprFont(.caption, weight: .bold).foregroundStyle(.orange)
                    }
                    Text("検出指標: \(s.matchedIndicators.joined(separator: ", "))").isprFont(.caption)
                    Text("Flow ID: \(s.sampleFlowIDs.prefix(4).joined(separator: ", "))").isprFont(.caption2, design: .monospaced).foregroundStyle(.secondary)
                    Text(s.recommendedAction).isprFont(.caption2).foregroundStyle(.secondary)
                }
                .padding(.vertical, 4)
            }
            .frame(minHeight: 180)
            HStack {
                Spacer()
                Button("閉じる") { showPinningSheet = false }
                    .keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
        .frame(width: 540)
    }

    private func statusColor(_ code: Int?) -> Color {
        guard let code else { return .secondary }
        switch code {
        case 200..<300: return .green
        case 300..<400: return .blue
        case 400..<500: return .orange
        case 500..<600: return .red
        default: return .secondary
        }
    }

    private func tlsColor(_ state: TLSInspectionState) -> Color {
        switch state {
        case .plaintext: return .secondary
        case .decrypted: return .green
        case .passthrough, .unverified: return .orange
        case .failed: return .red
        }
    }
}

struct ProxyLifecycleButton: View {
    let model: AppModel
    let start: () -> Void

    var body: some View {
        if model.isStoppingProxy {
            ProgressView("プロキシ停止処理中")
                .controlSize(.small)
        } else if model.isStartingProxy || model.proxyStatus.isRunning {
            Button(role: .destructive) {
                Task { await model.stopProxy() }
            } label: {
                Label(LocalizedStringKey(model.isStartingProxy ? "プロキシ起動をキャンセル" : "プロキシ停止"),
                      systemImage: "stop.fill")
            }
            .isprProminentButton(destructive: true)
        } else {
            Button(action: start) {
                Label("プロキシ開始", systemImage: "play.fill")
            }
            .isprProminentButton()
            .disabled(model.proxyStatus.binaryPath == nil)
        }
    }
}

private struct FlowRetentionSheet: View {
    let model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var retentionDays: String
    @State private var automaticCleanup: Bool
    @State private var isConfirmingAutomaticCleanup = false
    @State private var preview: FlowRetentionPreview?
    @State private var isWorking = false
    @State private var isConfirming = false
    @State private var resultMessage: String?
    @State private var failureMessage: String?

    init(model: AppModel, suggestedDays: Int, automaticCleanup: Bool) {
        self.model = model
        _retentionDays = State(initialValue: String(suggestedDays))
        _automaticCleanup = State(initialValue: automaticCleanup)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("フローの保持期間").isprFont(.title2, weight: .bold)
            Text("指定した期間より古いHTTPフローの件数を確認してから削除できます。")
                .foregroundStyle(.secondary)
            TextField("保持日数（1〜3650）", text: $retentionDays)
                .textFieldStyle(.roundedBorder)
                .disabled(isWorking)
                .onChange(of: retentionDays) {
                    preview = nil
                    resultMessage = nil
                    failureMessage = nil
                }
            HStack {
                Toggle("期限切れフローを自動整理", isOn: $automaticCleanup)
                Spacer()
                Button("保持設定を保存") {
                    if automaticCleanup { isConfirmingAutomaticCleanup = true }
                    else { saveSettings() }
                }
                .disabled(validatedDays == nil || !settingsHaveChanged)
            }
            .disabled(isWorking)
            Text("自動整理は、新しいHTTPフローを受信したときに、削除ポリシーが許可していれば24時間に一度まで実行します。")
                .isprFont(.callout)
                .foregroundStyle(.secondary)
            Divider()
            if let preview {
                Text(verbatim: summary(for: preview))
            }
            if let resultMessage { Text(verbatim: resultMessage) }
            if let failureMessage { Text(verbatim: failureMessage).foregroundStyle(.red) }
            HStack {
                Button("閉じる") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(isWorking)
                Spacer()
                if isWorking { ProgressView().controlSize(.small) }
                Button("削除対象の件数を確認") { loadPreview() }
                    .disabled(isWorking || validatedDays == nil)
                Button("期限切れフローを削除…", role: .destructive) { isConfirming = true }
                    .disabled(isWorking || (preview?.count ?? 0) == 0)
            }
        }
        .padding(24)
        .frame(minWidth: 470)
        .confirmationDialog("自動整理の設定を保存しますか？", isPresented: $isConfirmingAutomaticCleanup, titleVisibility: .visible) {
            Button("自動整理の設定を保存", role: .destructive) { saveSettings() }
            Button("キャンセル", role: .cancel) {}
        } message: {
            Text(verbatim: model.localization.format("%@日より古いHTTPフローが自動整理の対象になります。", String(validatedDays ?? 0)))
        }
        .alert(model.localization.text("期限切れフローを削除しますか？"), isPresented: $isConfirming, presenting: preview) { selection in
            Button("期限切れフローを削除", role: .destructive) { prune(selection) }
            Button("キャンセル", role: .cancel) {}
        } message: { selection in
            Text(verbatim: summary(for: selection))
        }
    }

    private var validatedDays: Int? {
        guard let days = Int(retentionDays.trimmingCharacters(in: .whitespacesAndNewlines)),
              (1...3650).contains(days) else { return nil }
        return days
    }

    private func summary(for preview: FlowRetentionPreview) -> String {
        model.localization.format("%@より前のフロー：%@件",
                                  preview.cutoff.formatted(.dateTime.locale(model.localization.locale)),
                                  String(preview.count))
    }

    private var settingsHaveChanged: Bool {
        validatedDays != model.flowDBStats?.retentionDays || automaticCleanup != model.flowDBStats?.automaticRetentionCleanup
    }

    private func saveSettings() {
        guard let days = validatedDays, !isWorking else { return }
        let cleanup = automaticCleanup
        isWorking = true
        preview = nil
        resultMessage = nil
        failureMessage = nil
        Task {
            defer { isWorking = false }
            do {
                try await model.saveFlowRetention(days: days, automaticCleanup: cleanup)
                resultMessage = model.localization.text("保持設定を保存しました。")
            } catch {
                failureMessage = error.localizedDescription
            }
        }
    }

    private func loadPreview() {
        guard let days = validatedDays, !isWorking else { return }
        isWorking = true
        preview = nil
        resultMessage = nil
        failureMessage = nil
        Task {
            defer { isWorking = false }
            do { preview = try await model.previewExpiredFlows(retentionDays: days) }
            catch { failureMessage = error.localizedDescription }
        }
    }

    private func prune(_ selection: FlowRetentionPreview) {
        guard !isWorking else { return }
        isWorking = true
        preview = nil
        failureMessage = nil
        Task {
            defer { isWorking = false }
            do {
                let count = try await model.pruneExpiredFlows(matching: selection)
                resultMessage = model.localization.format("期限切れフローを%@件削除しました。", String(count))
            } catch {
                failureMessage = error.localizedDescription
            }
        }
    }
}

private struct HTTPFlowsHeaderHeightKey: PreferenceKey {
    static let defaultValue: CGFloat = 112
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) {
        let next = nextValue()
        if next > 0 { value = next }
    }
}

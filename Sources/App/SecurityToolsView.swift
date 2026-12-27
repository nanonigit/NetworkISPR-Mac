import SwiftUI
import NetworkISPRCore

struct SecurityToolsView: View {
    @Bindable var model: AppModel
    @State private var selectedTab: ToolTab = .repeater

    // Repeater state
    @State private var repMethod = "GET"
    @State private var repURL = "https://example.com/"
    @State private var repHeadersText = "User-Agent: NetworkISPR-Mac/0.2"
    @State private var repBodyText = ""
    @State private var repLatest: RepeaterHistoryEntry?
    @State private var repBusy = false

    // Intruder state
    @State private var intrAuthorizedHost = ""
    @State private var intrURL = "https://example.test/api/items/§PAYLOAD§"
    @State private var intrMethod = "GET"
    @State private var intrPayloadsText = "1\n2\n3"
    @State private var intrMaxRequests = 20
    @State private var intrRPS = 5.0
    @State private var intrRunning = false
    @State private var intrResults: [IntruderResultEntry] = []

    // Decoder state
    @State private var decInput = ""
    @State private var decOutput = ""
    @State private var decTransform: DecoderTransform = .base64Encode
    @State private var decError: String?

    // Comparer state
    @State private var cmpLeft = ""
    @State private var cmpRight = ""

    // Passive Scanner state
    @State private var findings: [PassiveFinding] = []

    // Active Scanner state (disabled by default - G09)
    @State private var activeEnabled = false
    @State private var activeApprovedHosts = ""
    @State private var activeTargetURL = ""
    @State private var activeMaxRequests = 10
    @State private var activeRPS = 2.0
    @State private var activeRunning = false
    @State private var activeSummary: ActiveScanSummary?

    enum ToolTab: String, CaseIterable, Identifiable {
        case repeater = "Repeater"
        case intruder = "Intruder"
        case decoder = "Decoder"
        case comparer = "Comparer"
        case siteMap = "Site Map"
        case passiveScanner = "Passive Scanner"
        case activeScanner = "Active Scanner"
        var id: String { rawValue }
    }

    var body: some View {
        VStack(spacing: 0) {
            Picker("検証ツール", selection: $selectedTab) {
                ForEach(ToolTab.allCases) { tab in
                    Text(model.localization.text(tab.rawValue)).tag(tab)
                }
            }
            .labelsHidden()
            .pickerStyle(.segmented)
            .padding(14)

            Divider()

            Group {
                switch selectedTab {
                case .repeater: repeaterTab
                case .intruder: intruderTab
                case .decoder: decoderTab
                case .comparer: comparerTab
                case .siteMap: siteMapTab
                case .passiveScanner: passiveScannerTab
                case .activeScanner: activeScannerTab
                }
            }
        }
        .task { await model.loadToolHistory() }
    }

    private func flowMenu(_ key: String, select: @escaping (HTTPFlow) -> Void) -> some View {
        Menu(model.localization.text(key)) {
            ForEach(model.flows) { flow in
                Button("\(flow.method) \(flow.urlString) • \(flow.id.prefix(8))") { select(flow) }
            }
        }.disabled(model.flows.isEmpty)
    }

    private func openFlow(_ id: String) {
        model.inspectedFlowID = id
        model.destination = .flows
    }

    private func comparison(_ flow: HTTPFlow) -> String {
        func render(_ headers: [HTTPHeader], _ data: Data) -> String {
            let text = String(data: data, encoding: .utf8) ?? data.base64EncodedString()
            return (headers.map { "\($0.name): \($0.value)" } + ["", text]).joined(separator: "\n")
        }
        return "\(flow.method) \(flow.urlString)\n" + render(flow.requestHeaders, flow.requestBody)
            + "\nHTTP \(flow.statusCode.map(String.init) ?? "—")\n" + render(flow.responseHeaders, flow.responseBody)
    }

    // MARK: - Repeater
    private var repeaterTab: some View {
        HSplitView {
            VStack(alignment: .leading, spacing: 10) {
                flowMenu("Load saved request") { flow in
                    let request = HTTPExecutionRequest.from(flow: flow)
                    guard let body = String(data: request.body, encoding: .utf8) else {
                        model.errorMessage = model.localization.text("This request has a binary body.")
                        return
                    }
                    repLatest = nil
                    repURL = request.urlString
                    repMethod = request.method
                    repHeadersText = request.headers.filter {
                        !["host", "connection", "proxy-connection", "content-length", "transfer-encoding"].contains($0.name.lowercased())
                    }.map { "\($0.name): \($0.value)" }.joined(separator: "\n")
                    repBodyText = body
                }
                HStack {
                    Picker("Method", selection: $repMethod) {
                        ForEach(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"], id: \.self) { m in
                            Text(m).tag(m)
                        }
                    }.labelsHidden().frame(width: 96)
                    TextField("URL", text: $repURL).textFieldStyle(.roundedBorder)
                    Button {
                        Task { await runRepeater() }
                    } label: {
                        Label("送信", systemImage: "paperplane.fill")
                    }
                    .isprProminentButton()
                    .disabled(repBusy || repURL.isEmpty)
                }
                Text("Headers (Name: Value / 1行1件)").isprFont(.caption).foregroundStyle(.secondary)
                TextEditor(text: $repHeadersText)
                    .isprFont(.caption, design: .monospaced)
                    .frame(minHeight: 80, maxHeight: 130)
                    .border(.quaternary)
                Text("Body").isprFont(.caption).foregroundStyle(.secondary)
                TextEditor(text: $repBodyText)
                    .isprFont(.caption, design: .monospaced)
                    .frame(minHeight: 120)
                    .border(.quaternary)
            }
            .padding(14)
            .frame(minWidth: 360)

            VStack(alignment: .leading, spacing: 10) {
                if let entry = repLatest {
                    if let res = entry.response {
                        HStack {
                            Text("HTTP \(res.statusCode)").isprFont(.headline, design: .monospaced)
                            Text(String(format: "%.1f ms · %d bytes", res.durationMs, res.body.count))
                                .isprFont(.caption).foregroundStyle(.secondary)
                        }
                        ScrollView {
                            Text(res.bodyPreview.isEmpty ? "(empty body)" : res.bodyPreview)
                                .isprFont(.caption, design: .monospaced)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .padding(8)
                        .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 6))
                    } else if let err = entry.errorMessage {
                        Text(err).foregroundStyle(.red)
                    }
                } else {
                    ContentUnavailableView("応答なし", systemImage: "arrow.left.arrow.right", description: Text("リクエストを送信すると結果と履歴を表示します。"))
                }

                Divider()
                Text("履歴 (\(model.repeaterHistory.count))").isprFont(.caption, weight: .bold)
                List(model.repeaterHistory) { item in
                    Button {
                        repLatest = item
                    } label: {
                        HStack {
                            Text(item.request.method).isprFont(.caption, weight: .bold, design: .monospaced)
                            Text(item.response.map { "\($0.statusCode)" } ?? "ERR").isprFont(.caption, design: .monospaced)
                            Text(item.request.urlString).lineLimit(1).isprFont(.caption)
                        }
                    }.buttonStyle(.plain)
                }
                .frame(minHeight: 100, maxHeight: 160)
                Menu(model.localization.text("Saved execution receipts")) {
                    ForEach(model.replayReceipts) { receipt in
                        Text("\(receipt.timestamp.formatted()) • \(receipt.method) • \(receipt.status.map(String.init) ?? "ERR")")
                    }
                }.disabled(model.replayReceipts.isEmpty)
            }
            .padding(14)
            .frame(minWidth: 340)
        }
    }

    // MARK: - Intruder
    private var intruderTab: some View {
        VStack(alignment: .leading, spacing: 12) {
            GroupBox("Intruder 設定（承認ホスト限定・レート制限・緊急停止付き）") {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        TextField("承認済みターゲットHost (必須)", text: $intrAuthorizedHost)
                        TextField("URLテンプレート（§PAYLOAD§）", text: $intrURL)
                    }
                    HStack {
                        LabeledContent("上限件数") {
                            TextField("max", value: $intrMaxRequests, format: .number).frame(width: 64)
                        }
                        LabeledContent("RPS") {
                            TextField("rps", value: $intrRPS, format: .number).frame(width: 64)
                        }
                        Spacer()
                        if intrRunning {
                            Button(role: .destructive) {
                                Task { await model.stopIntruder() }
                            } label: {
                                Label("緊急停止", systemImage: "hand.raised.fill")
                            }
                            .isprProminentButton(destructive: true)
                        } else {
                            Button {
                                Task { await runIntruder() }
                            } label: {
                                Label("実行", systemImage: "play.fill")
                            }
                            .isprProminentButton()
                            .disabled(intrAuthorizedHost.isEmpty || intrURL.isEmpty)
                        }
                    }
                    Text("ペイロード一覧（1行1件）").isprFont(.caption).foregroundStyle(.secondary)
                    TextEditor(text: $intrPayloadsText)
                        .isprFont(.caption, design: .monospaced)
                        .frame(height: 80)
                        .border(.quaternary)
                }.padding(8)
            }

            Table(intrResults) {
                TableColumn("#") { Text("\($0.index)").isprFont(.caption, design: .monospaced) }.width(40)
                TableColumn("Payload") { Text($0.payload).isprFont(.caption, design: .monospaced) }
                TableColumn("Status") { Text($0.statusCode.map(String.init) ?? "ERR").isprFont(.caption, design: .monospaced) }.width(65)
                TableColumn("Bytes") { Text("\($0.responseBytes)").isprFont(.caption, design: .monospaced) }.width(70)
                TableColumn("Time") { Text(String(format: "%.0f ms", $0.durationMs)).isprFont(.caption, design: .monospaced) }.width(70)
                TableColumn("Error") { Text($0.errorMessage ?? "").isprFont(.caption).foregroundStyle(.red) }
            }
        }
        .padding(14)
    }

    // MARK: - Decoder
    private var decoderTab: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Picker("変換", selection: $decTransform) {
                    ForEach(DecoderTransform.allCases) { t in
                        Text(t.rawValue).tag(t)
                    }
                }.frame(width: 220)
                Button("変換実行") {
                    do {
                        decOutput = try TransformCodec.apply(decTransform, to: decInput)
                        decError = nil
                    } catch {
                        decOutput = ""
                        decError = error.localizedDescription
                    }
                }
                .isprProminentButton()
                Button("出力を入力へ戻す") {
                    decInput = decOutput
                }
                .disabled(decOutput.isEmpty)
                Spacer()
            }
            if let decError {
                Text(decError).isprFont(.caption).foregroundStyle(.red)
            }
            HSplitView {
                VStack(alignment: .leading) {
                    Text("入力").isprFont(.caption, weight: .bold)
                    TextEditor(text: $decInput).isprFont(.body, design: .monospaced).border(.quaternary)
                }
                VStack(alignment: .leading) {
                    Text("出力").isprFont(.caption, weight: .bold)
                    TextEditor(text: .constant(decOutput)).isprFont(.body, design: .monospaced).border(.quaternary)
                }
            }
        }
        .padding(14)
    }

    // MARK: - Comparer
    private var comparerTab: some View {
        let diff = TextComparer.diff(left: cmpLeft, right: cmpRight)
        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 16) {
                Text("追加: +\(diff.addedCount)").foregroundStyle(.green).isprFont(.caption, weight: .bold)
                Text("削除: -\(diff.removedCount)").foregroundStyle(.red).isprFont(.caption, weight: .bold)
                Text("一致: \(diff.equalCount)").foregroundStyle(.secondary).isprFont(.caption)
                Text("バイト差分: \(diff.byteDelta >= 0 ? "+\(diff.byteDelta)" : "\(diff.byteDelta)") B")
                    .foregroundStyle(.secondary).isprFont(.caption)
            }
            HSplitView {
                VStack(alignment: .leading) {
                    flowMenu("Load left flow") { cmpLeft = comparison($0) }
                    Text("Left (基準)").isprFont(.caption, weight: .bold)
                    TextEditor(text: $cmpLeft).isprFont(.caption, design: .monospaced).border(.quaternary)
                }
                VStack(alignment: .leading) {
                    flowMenu("Load right flow") { cmpRight = comparison($0) }
                    Text("Right (比較対象)").isprFont(.caption, weight: .bold)
                    TextEditor(text: $cmpRight).isprFont(.caption, design: .monospaced).border(.quaternary)
                }
            }.frame(minHeight: 160, maxHeight: 220)

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 2) {
                    ForEach(diff.lines) { line in
                        Text((line.kind == .added ? "+ " : line.kind == .removed ? "- " : "  ") + line.text)
                            .isprFont(.caption, design: .monospaced)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(
                                line.kind == .added ? Color.green.opacity(0.15) :
                                    line.kind == .removed ? Color.red.opacity(0.15) : Color.clear
                            )
                    }
                }
            }
            .border(.quaternary)
        }
        .padding(14)
    }

    // MARK: - Site Map
    private var siteMapTab: some View {
        let hosts = SiteMapBuilder.build(from: model.flows)
        return Group {
            if hosts.isEmpty {
                ContentUnavailableView("Site Map が空です", systemImage: "map", description: Text("HTTP Flows にフローを取り込むと自動的にエンドポイント一覧を生成します。"))
            } else {
                List(hosts) { host in
                    Section("\(host.origin) (\(host.totalHits) hits)") {
                        ForEach(host.endpoints) { ep in
                            HStack {
                                Text(ep.methods.joined(separator: ","))
                                    .isprFont(.caption, weight: .bold, design: .monospaced)
                                    .frame(width: 90, alignment: .leading)
                                Button(ep.normalizedPath) { openFlow(ep.sampleFlowID) }
                                    .buttonStyle(.link).isprFont(.body, design: .monospaced)
                                Spacer()
                                Text(ep.statusCodes.map(String.init).joined(separator: ","))
                                    .isprFont(.caption, design: .monospaced)
                                    .foregroundStyle(.secondary)
                                Text("\(ep.hitCount)x")
                                    .isprFont(.caption, design: .monospaced)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - Passive Scanner
    private var passiveScannerTab: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Button {
                    Task {
                        do {
                            findings = try await model.runPassiveFlowAnalysis()
                        } catch {
                            model.errorMessage = error.localizedDescription
                        }
                    }
                } label: {
                    Label("収集フローをパッシブ診断 (\(model.flows.count)件)", systemImage: "shield.lefthalf.filled")
                }
                .isprProminentButton()
                Spacer()
                Button(model.localization.text("Load saved findings")) {
                    Task {
                        do { findings = try await model.runPassiveFlowAnalysis(restore: true) }
                        catch { model.errorMessage = error.localizedDescription }
                    }
                }
                Text("検出数: \(findings.count)").isprFont(.caption).foregroundStyle(.secondary)
            }
            if findings.isEmpty {
                ContentUnavailableView("検出結果なし", systemImage: "checkmark.shield", description: Text("「パッシブ診断」を実行すると収集済みフローから根拠ID付きで課題を抽出します。"))
            } else {
                List(findings) { f in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(f.severity.rawValue.uppercased())
                                .isprFont(.caption2, weight: .bold)
                                .padding(.horizontal, 6).padding(.vertical, 2)
                                .background(severityColor(f.severity).opacity(0.2), in: Capsule())
                                .foregroundStyle(severityColor(f.severity))
                            Text(f.title).isprFont(.headline)
                            Spacer()
                            Button("Flow: \(f.flowID)") { openFlow(f.flowID) }.buttonStyle(.link).isprFont(.caption2, design: .monospaced)
                        }
                        Text(f.detail).isprFont(.caption)
                        Text(f.evidence).isprFont(.caption2, design: .monospaced).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                    .padding(.vertical, 4)
                }
            }
        }
        .padding(14)
    }

    // MARK: - Active Scanner (Default OFF, Approved Scope Only, No Auto-Redirect - G09)
    private var activeScannerTab: some View {
        VStack(alignment: .leading, spacing: 12) {
            GroupBox("Active Scanner（初期無効・承認スコープ限定・リダイレクト自動追従禁止）") {
                VStack(alignment: .leading, spacing: 10) {
                    Toggle("非破壊Activeスキャンを有効にする（対象ホストの検証許可を取得済み）", isOn: $activeEnabled)
                        .foregroundStyle(.orange)
                    HStack {
                        TextField("承認済みHost（カンマ区切り、例: api.staging.local）", text: $activeApprovedHosts)
                        TextField("対象URL（例: https://api.staging.local/health）", text: $activeTargetURL)
                    }
                    HStack {
                        LabeledContent("上限件数") {
                            TextField("max", value: $activeMaxRequests, format: .number).frame(width: 60)
                        }
                        LabeledContent("RPS") {
                            TextField("rps", value: $activeRPS, format: .number).frame(width: 60)
                        }
                        Spacer()
                        if activeRunning {
                            Button(role: .destructive) {
                                Task { await model.stopActiveScan() }
                            } label: {
                                Label("緊急停止", systemImage: "hand.raised.fill")
                            }
                            .isprProminentButton(destructive: true)
                        } else {
                            Button {
                                Task { await runActiveScan() }
                            } label: {
                                Label("非破壊スキャン実行", systemImage: "bolt.shield")
                            }
                            .isprProminentButton()
                            .disabled(!activeEnabled || activeApprovedHosts.isEmpty || activeTargetURL.isEmpty)
                        }
                    }
                }.padding(8)
            }

            if let summary = activeSummary {
                HStack(spacing: 16) {
                    Text("実行数: \(summary.executedRequests)").isprFont(.caption, weight: .bold)
                    Text("検出: \(summary.findings.count)件").isprFont(.caption)
                    if summary.blockedRedirectCount > 0 {
                        Text("スコープ外リダイレクト遮断: \(summary.blockedRedirectCount)件")
                            .isprFont(.caption, weight: .bold)
                            .foregroundStyle(.orange)
                    }
                }
                List(summary.findings) { f in
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text(f.severity.rawValue.uppercased())
                                .isprFont(.caption2, weight: .bold)
                                .padding(.horizontal, 6).padding(.vertical, 2)
                                .background(severityColor(f.severity).opacity(0.2), in: Capsule())
                                .foregroundStyle(severityColor(f.severity))
                            Text(f.checkName).isprFont(.headline)
                            if f.redirectBlockedOutOfScope {
                                Text("REDIRECT BLOCKED").isprFont(.caption2, weight: .bold).foregroundStyle(.orange)
                            }
                        }
                        Text(f.detail).isprFont(.caption)
                        Text(f.evidence).isprFont(.caption2, design: .monospaced).foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 3)
                }
            } else {
                ContentUnavailableView("Activeスキャン未実行", systemImage: "bolt.shield", description: Text("承認済みスコープを設定し、明示的に有効化してから実行してください。"))
            }
        }
        .padding(14)
    }

    private func runActiveScan() async {
        activeRunning = true
        defer { activeRunning = false }
        let hosts = activeApprovedHosts
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let config = ActiveScanConfig(
            enabled: activeEnabled,
            approvedHosts: hosts,
            maxRequests: activeMaxRequests,
            requestsPerSecond: activeRPS
        )
        do {
            activeSummary = try await model.runActiveScan(targetURL: activeTargetURL, config: config)
        } catch {
            model.errorMessage = error.localizedDescription
        }
    }

    // MARK: - Helpers
    private func parseHeaders(_ text: String) -> [HTTPHeader] {
        text.components(separatedBy: .newlines).compactMap { line in
            let parts = line.split(separator: ":", maxSplits: 1)
            guard parts.count == 2 else { return nil }
            let name = parts[0].trimmingCharacters(in: .whitespaces)
            let value = parts[1].trimmingCharacters(in: .whitespaces)
            return name.isEmpty ? nil : HTTPHeader(name: name, value: value)
        }
    }

    private func runRepeater() async {
        repBusy = true
        defer { repBusy = false }
        let req = HTTPExecutionRequest(
            method: repMethod,
            urlString: repURL,
            headers: parseHeaders(repHeadersText),
            body: Data(repBodyText.utf8)
        )
        repLatest = await model.sendRepeater(req)
    }

    private func runIntruder() async {
        intrRunning = true
        defer { intrRunning = false }
        let payloads = intrPayloadsText
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        let config = IntruderConfig(
            authorizedHost: intrAuthorizedHost,
            template: HTTPExecutionRequest(method: intrMethod, urlString: intrURL),
            payloads: payloads,
            maxRequests: intrMaxRequests,
            requestsPerSecond: intrRPS
        )
        do {
            intrResults = try await model.runIntruder(config)
        } catch {
            model.errorMessage = error.localizedDescription
        }
    }

    private func severityColor(_ severity: FindingSeverity) -> Color {
        switch severity {
        case .high: return .red
        case .medium: return .orange
        case .low: return .blue
        case .info: return .secondary
        }
    }
}

import SwiftUI
import NetworkISPRCore

struct TrafficRulesView: View {
    @Bindable var model: AppModel
    @State private var selectedSection: RulesSection = .rewrite

    // Rewrite form
    @State private var rewriteName = ""
    @State private var rewriteHost = ""
    @State private var rewritePath = ""
    @State private var rewritePhase: RulePhase = .response
    @State private var rewriteHeaderName = ""
    @State private var rewriteHeaderValue = ""
    @State private var rewriteBodyFind = ""
    @State private var rewriteBodyReplace = ""

    // Map Local form
    @State private var mapLocalName = ""
    @State private var mapLocalHost = ""
    @State private var mapLocalPath = ""
    @State private var mapLocalFile = ""
    @State private var mapLocalStatus = 200

    // Map Remote form
    @State private var mapRemoteName = ""
    @State private var mapRemoteHost = ""
    @State private var mapRemoteDestHost = ""
    @State private var mapRemoteDestPort = 443

    // Breakpoint form
    @State private var bpName = ""
    @State private var bpHost = ""
    @State private var bpPath = ""
    @State private var bpPhase: RulePhase = .request

    enum RulesSection: String, CaseIterable, Identifiable {
        case rewrite = "Rewrite"
        case mapLocal = "Map Local"
        case mapRemote = "Map Remote"
        case breakpoints = "Breakpoints"
        case throttle = "Throttling"
        case faultAndQUIC = "Fault & QUIC"
        var id: String { rawValue }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Picker("ルール種別", selection: $selectedSection) {
                    ForEach(RulesSection.allCases) { section in
                        Text(model.localization.text(section.rawValue)).tag(section)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                Spacer()
                if model.trafficRules.throttle.enabled {
                    Label(
                        "Throttle: \(model.trafficRules.throttle.preset.rawValue) (\(model.trafficRules.throttle.latencyMs)ms)",
                        systemImage: "tortoise"
                    )
                    .font(.caption)
                    .foregroundStyle(.orange)
                }
            }
            .padding(14)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    switch selectedSection {
                    case .rewrite:
                        rewriteSection
                    case .mapLocal:
                        mapLocalSection
                    case .mapRemote:
                        mapRemoteSection
                    case .breakpoints:
                        breakpointsSection
                    case .throttle:
                        throttleSection
                    case .faultAndQUIC:
                        faultAndQUICSection
                    }
                }
                .padding(20)
            }
        }
    }

    private var rewriteSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            GroupBox("Rewriteルールを追加") {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        TextField("ルール名", text: $rewriteName)
                        TextField("Host含む", text: $rewriteHost)
                        TextField("Path含む", text: $rewritePath)
                        Picker("対象", selection: $rewritePhase) {
                            Text("Request").tag(RulePhase.request)
                            Text("Response").tag(RulePhase.response)
                            Text("Both").tag(RulePhase.both)
                        }.frame(width: 140)
                    }
                    HStack {
                        TextField("設定ヘッダー名 (任意)", text: $rewriteHeaderName)
                        TextField("設定ヘッダー値", text: $rewriteHeaderValue)
                    }
                    HStack {
                        TextField("ボディ置換前 (任意)", text: $rewriteBodyFind)
                        TextField("ボディ置換後", text: $rewriteBodyReplace)
                        Button("追加") {
                            let headers = rewriteHeaderName.isEmpty ? [] : [HTTPHeader(name: rewriteHeaderName, value: rewriteHeaderValue)]
                            let rule = RewriteRule(
                                name: rewriteName.isEmpty ? "Rewrite \(model.trafficRules.rewriteRules.count + 1)" : rewriteName,
                                phase: rewritePhase,
                                matcher: TrafficRuleMatcher(hostContains: rewriteHost, pathContains: rewritePath),
                                setHeaders: headers,
                                bodyFind: rewriteBodyFind.isEmpty ? nil : rewriteBodyFind,
                                bodyReplace: rewriteBodyFind.isEmpty ? nil : rewriteBodyReplace
                            )
                            model.trafficRules.rewriteRules.append(rule)
                            model.saveTrafficRules()
                            rewriteName = ""; rewriteHost = ""; rewritePath = ""
                            rewriteHeaderName = ""; rewriteHeaderValue = ""
                            rewriteBodyFind = ""; rewriteBodyReplace = ""
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
                .padding(8)
            }

            if model.trafficRules.rewriteRules.isEmpty {
                Text("Rewriteルールはまだありません。").foregroundStyle(.secondary)
            } else {
                ForEach($model.trafficRules.rewriteRules) { $rule in
                    HStack {
                        Toggle("", isOn: $rule.enabled)
                            .labelsHidden()
                            .onChange(of: rule.enabled) { model.saveTrafficRules() }
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(rule.name) [\(rule.phase.rawValue)]").font(.headline)
                            Text("Host: \(rule.matcher.hostContains.isEmpty ? "*" : rule.matcher.hostContains) / Path: \(rule.matcher.pathContains.isEmpty ? "*" : rule.matcher.pathContains)")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(role: .destructive) {
                            model.trafficRules.rewriteRules.removeAll { $0.id == rule.id }
                            model.saveTrafficRules()
                        } label: { Image(systemName: "trash") }
                    }
                    .padding(10)
                    .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 8))
                }
            }
        }
    }

    private var mapLocalSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            GroupBox("Map Localルールを追加") {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        TextField("ルール名", text: $mapLocalName)
                        TextField("Host含む", text: $mapLocalHost)
                        TextField("Path含む", text: $mapLocalPath)
                    }
                    HStack {
                        TextField("ローカルファイルパス", text: $mapLocalFile)
                        TextField("Status", value: $mapLocalStatus, format: .number).frame(width: 72)
                        Button("追加") {
                            let rule = MapLocalRule(
                                name: mapLocalName.isEmpty ? "MapLocal \(model.trafficRules.mapLocalRules.count + 1)" : mapLocalName,
                                matcher: TrafficRuleMatcher(hostContains: mapLocalHost, pathContains: mapLocalPath),
                                localFilePath: mapLocalFile,
                                statusCode: mapLocalStatus
                            )
                            model.trafficRules.mapLocalRules.append(rule)
                            model.saveTrafficRules()
                            mapLocalName = ""; mapLocalHost = ""; mapLocalPath = ""; mapLocalFile = ""
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(mapLocalFile.isEmpty)
                    }
                }
                .padding(8)
            }

            if model.trafficRules.mapLocalRules.isEmpty {
                Text("Map Localルールはまだありません。").foregroundStyle(.secondary)
            } else {
                ForEach($model.trafficRules.mapLocalRules) { $rule in
                    HStack {
                        Toggle("", isOn: $rule.enabled)
                            .labelsHidden()
                            .onChange(of: rule.enabled) { model.saveTrafficRules() }
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(rule.name) (HTTP \(rule.statusCode))").font(.headline)
                            Text("\(rule.matcher.hostContains)\(rule.matcher.pathContains) → \(rule.localFilePath)")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(role: .destructive) {
                            model.trafficRules.mapLocalRules.removeAll { $0.id == rule.id }
                            model.saveTrafficRules()
                        } label: { Image(systemName: "trash") }
                    }
                    .padding(10)
                    .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 8))
                }
            }
        }
    }

    private var mapRemoteSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            GroupBox("Map Remoteルールを追加（ループ防止内蔵）") {
                HStack {
                    TextField("ルール名", text: $mapRemoteName)
                    TextField("元Host含む", text: $mapRemoteHost)
                    TextField("転送先Host", text: $mapRemoteDestHost)
                    TextField("Port", value: $mapRemoteDestPort, format: .number).frame(width: 72)
                    Button("追加") {
                        let rule = MapRemoteRule(
                            name: mapRemoteName.isEmpty ? "MapRemote \(model.trafficRules.mapRemoteRules.count + 1)" : mapRemoteName,
                            matcher: TrafficRuleMatcher(hostContains: mapRemoteHost),
                            destinationHost: mapRemoteDestHost,
                            destinationPort: mapRemoteDestPort
                        )
                        model.trafficRules.mapRemoteRules.append(rule)
                        model.saveTrafficRules()
                        mapRemoteName = ""; mapRemoteHost = ""; mapRemoteDestHost = ""
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(mapRemoteDestHost.isEmpty)
                }
                .padding(8)
            }

            if model.trafficRules.mapRemoteRules.isEmpty {
                Text("Map Remoteルールはまだありません。").foregroundStyle(.secondary)
            } else {
                ForEach($model.trafficRules.mapRemoteRules) { $rule in
                    HStack {
                        Toggle("", isOn: $rule.enabled)
                            .labelsHidden()
                            .onChange(of: rule.enabled) { model.saveTrafficRules() }
                        VStack(alignment: .leading, spacing: 2) {
                            Text(rule.name).font(.headline)
                            Text("\(rule.matcher.hostContains) → \(rule.destinationScheme)://\(rule.destinationHost):\(rule.destinationPort)")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(role: .destructive) {
                            model.trafficRules.mapRemoteRules.removeAll { $0.id == rule.id }
                            model.saveTrafficRules()
                        } label: { Image(systemName: "trash") }
                    }
                    .padding(10)
                    .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 8))
                }
            }
        }
    }

    private var breakpointsSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            GroupBox("Breakpoint条件を追加") {
                HStack {
                    TextField("ルール名", text: $bpName)
                    TextField("Host含む", text: $bpHost)
                    TextField("Path含む", text: $bpPath)
                    Picker("対象", selection: $bpPhase) {
                        Text("Request").tag(RulePhase.request)
                        Text("Response").tag(RulePhase.response)
                        Text("Both").tag(RulePhase.both)
                    }.frame(width: 140)
                    Button("追加") {
                        let rule = BreakpointRule(
                            name: bpName.isEmpty ? "Breakpoint \(model.trafficRules.breakpointRules.count + 1)" : bpName,
                            phase: bpPhase,
                            matcher: TrafficRuleMatcher(hostContains: bpHost, pathContains: bpPath)
                        )
                        model.trafficRules.breakpointRules.append(rule)
                        model.saveTrafficRules()
                        bpName = ""; bpHost = ""; bpPath = ""
                    }
                    .buttonStyle(.borderedProminent)
                }
                .padding(8)
            }

            if model.trafficRules.breakpointRules.isEmpty {
                Text("Breakpoint条件はまだありません。").foregroundStyle(.secondary)
            } else {
                ForEach($model.trafficRules.breakpointRules) { $rule in
                    HStack {
                        Toggle("", isOn: $rule.enabled)
                            .labelsHidden()
                            .onChange(of: rule.enabled) { model.saveTrafficRules() }
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(rule.name) [\(rule.phase.rawValue)]").font(.headline)
                            Text("Host: \(rule.matcher.hostContains.isEmpty ? "*" : rule.matcher.hostContains) / Path: \(rule.matcher.pathContains.isEmpty ? "*" : rule.matcher.pathContains)")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(role: .destructive) {
                            model.trafficRules.breakpointRules.removeAll { $0.id == rule.id }
                            model.saveTrafficRules()
                        } label: { Image(systemName: "trash") }
                    }
                    .padding(10)
                    .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 8))
                }
            }
        }
    }

    private var throttleSection: some View {
        GroupBox("帯域・遅延シミュレーション（Throttling）") {
            VStack(alignment: .leading, spacing: 12) {
                Picker("プリセット", selection: Binding(
                    get: { model.trafficRules.throttle.preset },
                    set: { preset in
                        model.trafficRules.throttle = ThrottleProfile.forPreset(preset)
                        model.saveTrafficRules()
                    }
                )) {
                    ForEach(ThrottlePreset.allCases) { preset in
                        Text(preset.rawValue).tag(preset)
                    }
                }
                .pickerStyle(.segmented)

                Toggle("Throttlingを有効にする", isOn: $model.trafficRules.throttle.enabled)
                    .onChange(of: model.trafficRules.throttle.enabled) { model.saveTrafficRules() }

                HStack(spacing: 16) {
                    LabeledContent("遅延 (ms)") {
                        TextField("ms", value: $model.trafficRules.throttle.latencyMs, format: .number)
                            .textFieldStyle(.roundedBorder).frame(width: 80)
                    }
                    LabeledContent("下り (KB/s)") {
                        TextField("KB/s", value: $model.trafficRules.throttle.downstreamKBps, format: .number)
                            .textFieldStyle(.roundedBorder).frame(width: 90)
                    }
                    LabeledContent("上り (KB/s)") {
                        TextField("KB/s", value: $model.trafficRules.throttle.upstreamKBps, format: .number)
                            .textFieldStyle(.roundedBorder).frame(width: 90)
                    }
                    Button("適用") { model.saveTrafficRules() }
                        .buttonStyle(.borderedProminent)
                }
            }
            .padding(10)
        }
    }

    private var faultAndQUICSection: some View {
        VStack(alignment: .leading, spacing: 16) {
            GroupBox(model.localization.text("Proxy fault simulation")) {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Toggle(model.localization.text("Enable fault simulation"), isOn: $model.trafficRules.faultSimulation.enabled)
                            .onChange(of: model.trafficRules.faultSimulation.enabled) { model.saveTrafficRules() }
                        Spacer()
                        Button(role: .destructive) {
                            model.disableAllFaultSimulations()
                        } label: {
                            Label(model.localization.text("Disable all faults now"), systemImage: "xmark.octagon.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(!model.trafficRules.faultSimulation.enabled)
                    }
                    HStack {
                        Picker(model.localization.text("Fault mode"), selection: $model.trafficRules.faultSimulation.mode) {
                            ForEach(ProxyFaultMode.allCases) { mode in
                                Text(model.localization.text(mode.rawValue)).tag(mode)
                            }
                        }
                        .frame(width: 220)
                        LabeledContent(model.localization.text("Probability (%)")) {
                            TextField("%", value: $model.trafficRules.faultSimulation.probabilityPercent, format: .number)
                                .textFieldStyle(.roundedBorder).frame(width: 64)
                        }
                    }
                    HStack {
                        TextField(model.localization.text("Host contains (recommended)"), text: $model.trafficRules.faultSimulation.matcher.hostContains)
                        TextField(model.localization.text("Path contains (optional)"), text: $model.trafficRules.faultSimulation.matcher.pathContains)
                    }
                    if model.trafficRules.faultSimulation.mode == .jitterDelay {
                        HStack {
                            LabeledContent(model.localization.text("Minimum delay (ms)")) {
                                TextField("ms", value: $model.trafficRules.faultSimulation.minDelayMs, format: .number)
                                    .textFieldStyle(.roundedBorder).frame(width: 72)
                            }
                            LabeledContent(model.localization.text("Maximum delay (ms)")) {
                                TextField("ms", value: $model.trafficRules.faultSimulation.maxDelayMs, format: .number)
                                    .textFieldStyle(.roundedBorder).frame(width: 72)
                            }
                        }
                    }
                    HStack {
                        Button(model.localization.text("Save and apply to proxy")) { model.saveTrafficRules() }
                            .buttonStyle(.borderedProminent)
                        Text(model.localization.text("Proxy simulation runs without the privileged helper."))
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }.padding(8)
            }

            GroupBox(model.localization.text("QUIC and fault simulation support")) {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(QUICCapabilityMatrix.items) { item in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Text(model.localization.text(item.feature)).font(.headline)
                                Spacer()
                                Text(model.localization.text(item.status))
                                    .font(.caption2.bold())
                                    .padding(.horizontal, 6).padding(.vertical, 2)
                                    .background(item.status == "Supported" ? Color.green.opacity(0.2) : Color.orange.opacity(0.2), in: Capsule())
                            }
                            Text(model.localization.text(item.limitation)).font(.caption).foregroundStyle(.secondary)
                        }
                        .padding(6)
                    }
                }.padding(6)
            }
        }
    }
}

import SwiftUI
import NetworkISPRCore

struct SetupWizardView: View {
    @Bindable var model: AppModel
    @State private var pendingDHCP: InterfaceObservation?
    private let titles = ["iPhone USB", "Wi-Fi共有", "解析の準備", "検証機器"]

    var body: some View {
        VStack(alignment: .leading, spacing: 24) {
            HStack(spacing: 12) {
                ForEach(Array(titles.enumerated()), id: \.offset) { index, title in
                    Button { model.wizardStep = index } label: {
                        Label(LocalizedStringKey(title), systemImage: "\(index + 1).circle\(model.wizardStep == index ? ".fill" : "")")
                            .foregroundStyle(model.wizardStep == index ? Color.accentColor : .secondary)
                    }.buttonStyle(.plain)
                    if index < 3 { Divider().frame(height: 16) }
                }
            }
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    Text(LocalizedStringKey(titles[model.wizardStep])).isprFont(.title, weight: .bold)
                    switch model.wizardStep {
                    case 0:
                        Text("iPhoneをUSBで接続してください") .isprFont(.headline)
                        Text("iPhoneの「このコンピュータを信頼」を確認し、「設定 → インターネット共有」を有効にします。")
                        let candidates = model.snapshot?.iPhoneCandidates ?? []
                        StatusRow(title: "USB回線候補", value: candidates.isEmpty ? "未検出" : candidates.map(\.name).joined(separator: ", "), symbol: "cable.connector")
                        ForEach(candidates) { candidate in
                            Text(candidate.usbHardware.map { model.localization.format("%@: USB機器情報「%@」による候補", candidate.name,
                                $0.productName.isEmpty ? model.localization.text("製品名なし") : $0.productName) }
                                 ?? model.localization.format("%@: サービス表示名による候補。USB機器情報は未確認です。", candidate.name))
                                .isprFont(.callout).foregroundStyle(.secondary)
                        }
                        ForEach(model.snapshot?.warnings ?? [], id: \.self) { warning in
                            Text(warning).isprFont(.callout).foregroundStyle(.orange)
                        }
                        Text("未検出の場合はデータ通信対応ケーブル、iPhoneのロック解除、信頼確認を確認して再検出してください。候補の情報だけではテザリング疎通を確認できません。")
                            .foregroundStyle(.secondary)
                        Button("接続を再検出") { Task { await model.refresh() } }.disabled(model.isRefreshing)
                        Divider()
                        UplinkProbeControls(model: model, actionTitle: "USBの疎通を確認") {
                            model.verifyUplink()
                        }
                        Text("この試験はMacからのIPv4 HTTPSのみを確認します。USB経由のDNS、Wi-Fi共有、対象機器の通信は別途検証が必要です。")
                            .isprFont(.caption).foregroundStyle(.secondary)
                        Button("Open Network settings for USB IPv4") { model.openSystemSettings(usbSettings: true) }
                            .disabled(model.selectedUplink.isEmpty || model.isRefreshing || model.isRetryingDHCP)
                        if SharingSetup.needsUSBRecoveryReview {
                            Text(verbatim: model.localization.resolvedLanguage == .japanese
                                ? "前回のUSB変更は未確認です。ネットワーク設定のTCP/IPと退避記録を照合してください。自動復元は行いません。"
                                : "USB change unresolved. Compare TCP/IP settings with the recovery record. No automatic restore.")
                        }
                        Button("Switch USB IPv4 to DHCP") {
                            pendingDHCP = candidates.first { $0.name == model.selectedUplink }
                        }
                        .disabled(model.selectedUplink.isEmpty || model.isRefreshing || model.isRetryingDHCP ||
                                  model.isProbingUplink || model.capture.isRunning)
                        .confirmationDialog("Replace manual USB IPv4 settings?", isPresented: Binding(
                            get: { pendingDHCP != nil }, set: { if !$0 { pendingDHCP = nil } }
                        ), presenting: pendingDHCP) { candidate in
                            Button("Switch USB IPv4 to DHCP", role: .destructive) {
                                Task { await model.retryUSBDHCP(configuring: candidate) }
                            }
                        } message: { candidate in
                            Text(candidate.name + (model.localization.resolvedLanguage == .japanese
                                ? " · 手動 → DHCP（IPv4・マスク・ルーター） · ポリシー許可とmacOS権限が必要 · "
                                : " · Manual → DHCP (IPv4, mask, router) · Requires policy and macOS authorization · ") + model.localization.text("Record the manual IP, mask and router first. This replaces them and may disconnect USB."))
                        }
                        Button("Retry DHCP on selected USB interface") { Task { await model.retryUSBDHCP() } }
                            .disabled(model.selectedUplink.isEmpty || model.isRefreshing || model.isRetryingDHCP ||
                                      model.isProbingUplink || model.capture.isRunning)
                        Text("Requests a new DHCP check. USB connectivity may briefly change. Manual IP settings are preserved.")
                            .isprFont(.caption).foregroundStyle(.secondary)
                        if let message = model.dhcpRetryMessage { Text(message) }
                    case 1:
                        if model.selectedUplink.isEmpty {
                            Text("Check USB before changing sharing").isprFont(.headline)
                        } else if model.sharingDetected {
                            Text("Reuse detected AP and bridge").isprFont(.headline)
                        } else {
                            Text("Check existing sharing before setup").isprFont(.headline)
                            Text("「システム設定 → 一般 → 共有 → インターネット共有」で、共有元にiPhone USB、共有先にWi-Fiを選択します。Wi-Fiのネットワーク名とパスワードを設定し、共有を有効にしてください。")
                        }
                        Button("システム設定を開く") { model.openSystemSettings() }.isprProminentButton()
                        StatusRow(title: "Wi-Fi検出", value: model.snapshot?.wifiInterfaces.map(\.name).joined(separator: ", ") ?? "未検出", symbol: "wifi")
                        Button("Check sharing status") { Task { await model.inspectSharing() } }
                            .disabled(model.checkingSharing)
                        if let status = model.sharingObservation {
                            StatusRow(title: "Wi-Fi AP mode", value: status.hostAccessPoints.joined(separator: ", "), symbol: "wifi")
                            StatusRow(title: "USB IPv4 method", value: status.uplinkIPv4Methods.joined(separator: ", "), symbol: "cable.connector")
                            StatusRow(title: "Active bridge candidates", value: status.activeBridges.joined(separator: ", "), symbol: "network")
                            Text(status.observedAt, style: .time).isprFont(.caption)
                        }
                        Toggle("システム設定で共有を有効にしたことを確認しました", isOn: $model.sharingUserConfirmed)
                        Text("このチェックは利用者の確認記録です。DHCP・NAT・対象機器の疎通はまだ自動検証していません。設定の変更で現在のWi-Fi接続が切り替わる場合があります。")
                            .foregroundStyle(.secondary)
                    case 2:
                        Text("パケット取得の準備を確認します").isprFont(.headline)
                        StatusRow(title: "libpcap", value: CaptureEngine.libraryVersion, symbol: "waveform.path")
                        StatusRow(title: "特権ヘルパー", value: model.helperRegistrationStatus?.localizedDescription ?? model.localization.text("検出中"), symbol: "lock.shield")
                        StatusRow(title: "透過プロキシ", value: "pfによる自動転送は未実装", symbol: "arrow.left.arrow.right")
                        Text("現在のビルドは取得権限がある回線でCaptureを実行します。権限がない場合は理由を表示し、設定を変更せず停止します。")
                        Text("pfの適用・CA証明書の生成・共有設定の自動変更はまだ実行しません。")
                            .foregroundStyle(.secondary)
                    default:
                        Text("検証機器をMacのWi-Fiへ接続します").isprFont(.headline)
                        Text("Confirm DHCP and internet on the client")
                        TextField("Client DHCP IPv4", text: $model.captureClientIPv4)
                            .disabled(model.capture.isRunning || model.isBusy)
                        StatusRow(title: "Client subnet match", value: model.observedBridge ?? "未検出", symbol: "network")
                        Toggle("Client reports automatic IPv4 via DHCP", isOn: $model.dhcpConfirmed)
                            .disabled(!model.sharingUserConfirmed || model.observedBridge == nil)
                        Toggle("対象機器でWi-Fi接続とインターネット疎通を確認しました", isOn: $model.clientUserConfirmed)
                            .disabled(!model.sharingUserConfirmed)
                        SharedPathStatus(model: model)
                        Text("Client observations do not prove NAT translation").isprFont(.caption).foregroundStyle(.secondary)
                        Button("ダッシュボードで取得回線を選ぶ") { model.destination = .dashboard }
                            .isprProminentButton()
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            Spacer(minLength: 0)
            Divider()
            HStack {
                Button("戻る") { model.wizardStep -= 1 }.disabled(model.wizardStep == 0)
                Spacer()
                Text("\(model.wizardStep + 1) / 4").isprFont(.caption).foregroundStyle(.secondary)
                Button(LocalizedStringKey(model.wizardStep == 3 ? "ダッシュボードへ" : "次の手順")) {
                    if model.wizardStep < 3 { model.wizardStep += 1 } else { model.wizardStep = 0; model.destination = .dashboard }
                }.keyboardShortcut(.defaultAction)
            }
        }.padding(28)
        .task(id: model.wizardStep) { await model.resumeSharingCheck() }
    }
}

struct UplinkProbeControls: View {
    @Bindable var model: AppModel
    let actionTitle: String
    let verify: () -> Void

    var body: some View {
        let candidates = model.snapshot?.iPhoneCandidates ?? []
        let uplink = model.gatewayReadiness.uplink
        Picker("試験するUSB回線", selection: $model.selectedUplink) {
            Text("回線を選択").tag("")
            ForEach(candidates) { Text(verbatim: $0.name + " · " + $0.displayName).tag($0.name) }
        }
        .disabled(candidates.isEmpty || model.isProbingUplink || model.isRetryingDHCP)

        Text("AppleのHTTPSページに1回接続します。モバイル通信を使用します。ネットワーク設定は変更しません。")
            .isprFont(.callout)
            .foregroundStyle(.secondary)
        HStack {
            Button(LocalizedStringKey(actionTitle), action: verify)
                .isprProminentButton()
                .disabled((uplink != .readyForTest && uplink != .verified) || model.isProbingUplink)
            if model.isProbingUplink {
                ProgressView().controlSize(.small)
                Button("キャンセル") { model.cancelUplinkProbe() }
            }
        }
        if let evidence = model.currentUplinkEvidence {
            Label(model.localization.format("%@: IPv4 HTTPSを確認（%@）", evidence.interface.name,
                evidence.checkedAt.formatted(.dateTime.locale(model.localization.locale))), systemImage: "checkmark.circle")
                .foregroundStyle(.green)
        } else if uplink == .unavailable {
            Text("選択したUSB回線に利用可能なIPv4アドレスがありません。")
                .foregroundStyle(.secondary)
        } else if model.uplinkEvidence != nil {
            Text("前回のUSB試験結果は期限切れ、または回線の状態が変わりました。再試験してください。")
                .foregroundStyle(.secondary)
        }
        if let error = model.uplinkError { Text(verbatim: error).foregroundStyle(.orange) }
    }
}

struct SharedPathStatus: View {
    let model: AppModel
    var body: some View {
        StatusRow(title: "Wi-Fi AP mode", value: model.sharingObservation?.hostAccessPoints.joined(separator: ", ") ?? "", symbol: "wifi")
        StatusRow(title: "USB IPv4 method", value: model.sharingObservation?.uplinkIPv4Methods.joined(separator: ", ") ?? "", symbol: "cable.connector")
        StatusRow(title: "DHCP (client)", value: model.dhcpConfirmed && model.observedBridge != nil ? "Client confirmed" : "Not checked", symbol: "network")
        StatusRow(title: "NAT / forwarding", value: model.clientUserConfirmed && model.observedBridge != nil && model.currentUplinkEvidence != nil ? "Indirect evidence only" : "Not checked", symbol: "arrow.left.arrow.right")
    }
}

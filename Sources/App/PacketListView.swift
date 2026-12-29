import NetworkISPRCore
import SwiftUI

struct PacketListView: View {
    @Bindable var model: AppModel
    @State private var selection: Int?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(verbatim: model.importedFile?.lastPathComponent ?? model.localization.text("パケット一覧")).isprFont(.title2, weight: .bold)
                    Text(LocalizedStringKey(model.importedFile == nil
                         ? "ライブ表示は最新200件・4 MiBまで。取得した全パケットは容量上限内でPCAPへ保存します。"
                         : "オフラインPCAPの読込結果です。現在のネットワーク状態とは別です。"))
                        .isprFont(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                if !model.capture.files.isEmpty { Button("保存ファイルを表示") { model.revealCapture() } }
            }
            if let message = model.importMessage { Text(message).isprFont(.callout).foregroundStyle(.orange) }
            if let warning = model.capture.warning { Text(warning).isprFont(.caption).foregroundStyle(.orange) }
            HStack {
                TextField("IP、ポート、プロトコル、番号で絞り込み", text: $model.filter)
                    .textFieldStyle(.roundedBorder)
                Text(model.localization.format("%@ 件", String(model.visibleRows.count))).monospacedDigit().foregroundStyle(.secondary)
            }
            if model.rows.isEmpty {
                ContentUnavailableView {
                    Label("パケットはまだありません", systemImage: "waveform.path")
                } description: { Text("PCAPを開くか、Dashboardで許可された回線のキャプチャを開始してください。") }
                actions: {
                    Button("PCAPを開く…") { model.choosePCAP() }.disabled(model.capture.isRunning || model.isBusy)
                }
            } else {
                VSplitView {
                    Table(model.visibleRows, selection: $selection) {
                        TableColumn("No.") { Text("\($0.id)").monospacedDigit() }.width(55)
                        TableColumn("時刻") { Text($0.packet.timestamp, format: .dateTime.hour().minute().second()).monospacedDigit() }.width(85)
                        TableColumn("送信元", value: \.source)
                        TableColumn("宛先", value: \.destination)
                        TableColumn("Protocol") { Text($0.summary.protocolLabel) }.width(136)
                        TableColumn("Bytes") { Text("\($0.packet.data.count)/\($0.packet.wireLength)").monospacedDigit() }.width(90)
                    }.frame(minHeight: 180)
                    ScrollView([.vertical, .horizontal]) {
                        if let row = model.rows.first(where: { $0.id == selection }) {
                            VStack(alignment: .leading, spacing: 8) {
                                Text("#\(row.id) · \(row.summary.protocolName) · \(row.source) → \(row.destination)").isprFont(.headline)
                                let ja = model.localization.resolvedLanguage == .japanese
                                let candidates = TrafficCorrelator.correlate(packet: row.packet, flows: model.allFlows)
                                if candidates.isEmpty {
                                    Text(verbatim: ja ? "読込済みのHTTP通信に一致候補なし" : "No matches in loaded HTTP flows")
                                        .foregroundStyle(.secondary)
                                } else {
                                    Menu(ja ? "関連するHTTP通信候補" : "Possible HTTP matches") {
                                        ForEach(candidates, id: \.self) { id in
                                            Button {
                                                guard let flow = model.allFlows.first(where: { $0.id == id }) else { return }
                                                model.baselineEvidence = flow
                                                model.inspectedFlowID = id
                                                model.destination = .flows
                                            } label: { Text(verbatim: id) }
                                        }
                                    }.fixedSize()
                                }
                                if let quic = row.summary.quic, let dcid = quic.dcidLength, let scid = quic.scidLength {
                                    Text("\(quic.versionLabel) · \(quic.packetType) · DCID \(dcid) B · SCID \(scid) B")
                                    Text(model.localization.text("QUIC candidate based on the long header. Payload not decrypted."))
                                        .isprFont(.caption).foregroundStyle(.secondary)
                                }
                                if row.summary.isTruncated { Text("取得長不足、またはヘッダーに不正な値があります。").foregroundStyle(.orange) }
                                Text(row.packet.hexDump).isprFont(.caption, design: .monospaced).textSelection(.enabled)
                            }.padding()
                        } else { Text("パケットを選ぶと詳細とHexを表示します。").foregroundStyle(.secondary).padding() }
                    }.frame(minHeight: 160)
                }
            }
            if model.importedFile == nil {
                HStack {
                    Text(model.localization.format("取得 %@ 件", String(model.capture.packetCount)))
                    Text("Kernel drops: \(model.capture.kernelDrops.map(String.init) ?? model.localization.text("未取得"))")
                    Text("Interface drops: \(model.capture.interfaceDrops.map(String.init) ?? model.localization.text("未取得"))")
                }.isprFont(.caption).foregroundStyle(.secondary)
                if let error = model.capture.statisticsError { Text(model.localization.format("統計取得エラー: %@", error)).isprFont(.caption).foregroundStyle(.orange) }
            }
        }.padding(24)
        .onAppear {
            if let number = model.requestedPacketNumber {
                model.requestedPacketNumber = nil
                selection = model.rows.first(where: { $0.id == number })?.id
            }
        }
        .onChange(of: model.revision) { selection = nil }
    }
}

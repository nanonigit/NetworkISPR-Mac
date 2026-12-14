import SwiftUI
import NetworkISPRCore

struct MCPAgentView: View {
    @Bindable var model: AppModel
    @State private var section: MCPSection = .serverAndPermissions

    // Scoped unmask approval form
    @State private var approvalSessionID = "default-stdio"
    @State private var approvalFlowID = ""
    @State private var approvalTTLSeconds = 120
    @State private var approvalOneShot = true

    // External server form
    @State private var extName = ""
    @State private var extCommand = ""
    @State private var extAllowedTools = ""

    // Quick JSON-RPC test console
    @State private var rpcRequestLine = #"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#
    @State private var rpcResponseLine = ""

    enum MCPSection: String, CaseIterable, Identifiable {
        case serverAndPermissions = "MCP Server & 権限"
        case externalClients = "外部MCPクライアント"
        case auditLog = "監査ログ"
        var id: String { rawValue }
    }

    var body: some View {
        VStack(spacing: 0) {
            Picker("MCP管理", selection: $section) {
                ForEach(MCPSection.allCases) { s in
                    Text(s.rawValue).tag(s)
                }
            }
            .labelsHidden()
            .pickerStyle(.segmented)
            .padding(14)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    switch section {
                    case .serverAndPermissions: serverSection
                    case .externalClients: externalClientsSection
                    case .auditLog: auditLogSection
                    }
                }
                .padding(20)
            }
        }
        .task {
            await model.refreshMCPState()
        }
    }

    private var serverSection: some View {
        VStack(alignment: .leading, spacing: 16) {
            GroupBox(model.localization.text("MCP tool permissions")) {
                VStack(alignment: .leading, spacing: 10) {
                    Toggle(model.localization.text("Allow read-only tools"), isOn: Binding(
                        get: { model.mcpPolicy.allowReadOnlyTools },
                        set: { enabled in Task { await model.setMCPToolAccess(.readOnly, enabled: enabled) } }
                    ))
                    Toggle(model.localization.text("Allow active tool requests"), isOn: Binding(
                        get: { model.mcpPolicy.allowActiveTools },
                        set: { enabled in Task { await model.setMCPToolAccess(.active, enabled: enabled) } }
                    ))
                    .foregroundStyle(.orange)
                    Text(model.localization.text("Changes apply to this app and the stdio server. Body access and active requests have additional policy checks."))
                        .font(.caption).foregroundStyle(.secondary)
                }.padding(8)
            }
            .disabled(model.savingMCPPolicy)

            GroupBox("Flow ID 単位の時限アンマスク承認（セッション全体の恒久解除は不可）") {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        TextField("Agent Session ID", text: $approvalSessionID).frame(width: 170)
                        TextField("対象 Flow ID (必須)", text: $approvalFlowID)
                        LabeledContent("有効秒数") {
                            TextField("sec", value: $approvalTTLSeconds, format: .number).frame(width: 64)
                        }
                        Toggle("単発 (One-shot)", isOn: $approvalOneShot)
                    }
                    HStack {
                        Button("このFlow IDのみアンマスク承認を発行") {
                            Task {
                                let granted = await model.grantScopedUnmaskApproval(
                                    sessionID: approvalSessionID,
                                    flowID: approvalFlowID,
                                    ttlSeconds: TimeInterval(approvalTTLSeconds),
                                    oneShot: approvalOneShot
                                )
                                if granted { approvalFlowID = "" }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(approvalFlowID.isEmpty)

                        Button(role: .destructive) {
                            Task { await model.revokeAllMCPApprovals() }
                        } label: {
                            Text("全承認を即時失効")
                        }
                        .disabled(model.activeUnmaskApprovals.isEmpty)
                    }
                    if !model.activeUnmaskApprovals.isEmpty {
                        ForEach(model.activeUnmaskApprovals) { ap in
                            Text("承認中: session=\(ap.sessionID) / flow=\(ap.flowID) / \(ap.oneShot ? "One-shot" : "TTL") / 期限: \(ap.expiresAt.formatted(date: .omitted, time: .standard))")
                                .font(.caption.monospaced())
                                .foregroundStyle(.orange)
                        }
                    }
                }.padding(8)
            }

            GroupBox("公開MCPツール一覧 (\(MCPServer.toolCatalog.count))") {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(MCPServer.toolCatalog) { tool in
                        HStack(alignment: .top) {
                            Text(tool.name).font(.caption.monospaced().bold()).frame(width: 170, alignment: .leading)
                            Text(tool.category.rawValue)
                                .font(.caption2.monospaced())
                                .padding(.horizontal, 6).padding(.vertical, 2)
                                .background(tool.category == .activeAction ? Color.orange.opacity(0.2) : Color.blue.opacity(0.15), in: Capsule())
                            Text(tool.description).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }.padding(8)
            }

            GroupBox("stdio JSON-RPC 2.0 テストコンソール") {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        TextField("JSON-RPC 2.0 1行リクエスト", text: $rpcRequestLine)
                            .font(.caption.monospaced())
                        Button("実行") {
                            Task {
                                rpcResponseLine = await model.testMCPJSONRPC(rpcRequestLine) ?? "(no response / notification)"
                            }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                    if !rpcResponseLine.isEmpty {
                        TextEditor(text: .constant(rpcResponseLine))
                            .font(.caption.monospaced())
                            .frame(height: 110)
                            .border(.quaternary)
                    }
                }.padding(8)
            }
        }
    }

    private var externalClientsSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            GroupBox("外部MCPサーバーを追加（既定無効・ツール許可リスト＆人間承認付き）") {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        TextField("サーバー名", text: $extName)
                        TextField("起動コマンド (例: /usr/local/bin/mcp-tool)", text: $extCommand)
                    }
                    HStack {
                        TextField("許可ツール名（カンマ区切り）", text: $extAllowedTools)
                        Button("追加") {
                            let tools = extAllowedTools.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                            let cfg = ExternalMCPServerConfig(
                                name: extName.isEmpty ? "MCP Server \(model.externalMCPServers.count + 1)" : extName,
                                command: extCommand,
                                enabled: false,
                                allowedTools: tools,
                                requireHumanApproval: true
                            )
                            model.externalMCPServers.append(cfg)
                            extName = ""; extCommand = ""; extAllowedTools = ""
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(extCommand.isEmpty)
                    }
                }.padding(8)
            }

            if model.externalMCPServers.isEmpty {
                Text("登録済みの外部MCPサーバーはありません。").foregroundStyle(.secondary)
            } else {
                ForEach($model.externalMCPServers) { $srv in
                    HStack {
                        Toggle("", isOn: $srv.enabled).labelsHidden()
                        VStack(alignment: .leading, spacing: 2) {
                            Text(srv.name).font(.headline)
                            Text("\(srv.command) · 許可ツール: \(srv.allowedTools.joined(separator: ", "))")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Toggle("毎回承認", isOn: $srv.requireHumanApproval).frame(width: 90)
                        Button(role: .destructive) {
                            model.externalMCPServers.removeAll { $0.id == srv.id }
                        } label: { Image(systemName: "trash") }
                    }
                    .padding(10)
                    .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 8))
                }
            }
        }
    }

    private var auditLogSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("MCP / Agent 監査ログ（\(model.mcpAuditEntries.count)件）").font(.headline)
                Spacer()
                Button("更新") { Task { await model.refreshMCPState() } }
            }
            if model.mcpAuditEntries.isEmpty {
                Text("監査ログはまだ記録されていません。").foregroundStyle(.secondary)
            } else {
                ForEach(model.mcpAuditEntries) { entry in
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text(entry.decision.rawValue.uppercased())
                                .font(.caption2.bold())
                                .padding(.horizontal, 6).padding(.vertical, 2)
                                .background(decisionColor(entry.decision).opacity(0.2), in: Capsule())
                                .foregroundStyle(decisionColor(entry.decision))
                            Text(entry.toolName).font(.caption.monospaced().bold())
                            Text("session: \(entry.sessionID)").font(.caption2.monospaced()).foregroundStyle(.secondary)
                            Spacer()
                            Text(entry.timestamp.formatted(date: .omitted, time: .standard))
                                .font(.caption2.monospaced()).foregroundStyle(.secondary)
                        }
                        Text(entry.detail).font(.caption)
                        if !entry.referencedFlowIDs.isEmpty {
                            Text("参照Flow ID: \(entry.referencedFlowIDs.prefix(8).joined(separator: ", "))")
                                .font(.caption2.monospaced()).foregroundStyle(.secondary)
                        }
                        if !entry.unmaskedFlowIDs.isEmpty {
                            Text("アンマスクFlow ID: \(entry.unmaskedFlowIDs.joined(separator: ", "))")
                                .font(.caption2.monospaced()).foregroundStyle(.orange)
                        }
                    }
                    .padding(8)
                    .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 6))
                }
            }
        }
    }

    private func decisionColor(_ decision: MCPAuditDecision) -> Color {
        switch decision {
        case .allowed: return .green
        case .denied: return .red
        case .approvalRequired: return .orange
        }
    }
}

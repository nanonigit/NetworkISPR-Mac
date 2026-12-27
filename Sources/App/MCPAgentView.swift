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
    @State private var launchArguments = ""
    @State private var launchEnvironment = ""
    @State private var selectedServer: String?

    // Quick JSON-RPC test console
    @State private var rpcRequestLine = #"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#
    @State private var rpcResponseLine = ""
    @State private var consoleBusy = false
    @State private var needsConsoleApproval = false

    enum MCPSection: String, CaseIterable, Identifiable {
        case serverAndPermissions = "MCP server and permissions"
        case externalClients = "External MCP client"
        case auditLog = "Audit log"
        var id: String { rawValue }
    }

    var body: some View {
        VStack(spacing: 0) {
            Picker(model.localization.text("MCP management"), selection: $section) {
                ForEach(MCPSection.allCases) { s in
                    Text(model.localization.text(s.rawValue)).tag(s)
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
                        .isprFont(.caption).foregroundStyle(.secondary)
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
                        .isprProminentButton()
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
                                .isprFont(.caption, design: .monospaced)
                                .foregroundStyle(.orange)
                        }
                    }
                }.padding(8)
            }

            GroupBox("公開MCPツール一覧 (\(MCPServer.toolCatalog.count))") {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(MCPServer.toolCatalog) { tool in
                        HStack(alignment: .top) {
                            Text(tool.name).isprFont(.caption, weight: .bold, design: .monospaced).frame(width: 170, alignment: .leading)
                            Text(tool.category.rawValue)
                                .isprFont(.caption2, design: .monospaced)
                                .padding(.horizontal, 6).padding(.vertical, 2)
                                .background(tool.category == .activeAction ? Color.orange.opacity(0.2) : Color.blue.opacity(0.15), in: Capsule())
                            Text(model.localization.text(tool.description)).isprFont(.caption).foregroundStyle(.secondary)
                        }
                    }
                }.padding(8)
            }

            GroupBox(model.localization.text("MCP verification console")) {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        TextField(model.localization.text("JSON-RPC 2.0 request"), text: $rpcRequestLine)
                            .isprFont(.caption, design: .monospaced)
                            .onChange(of: rpcRequestLine) { needsConsoleApproval = false }
                        Button(model.localization.text("Run request")) { runConsole() }
                            .isprProminentButton()
                    }
                    .disabled(consoleBusy)
                    if needsConsoleApproval {
                        Button(model.localization.text("Approve once")) { runConsole(approve: true) }
                            .disabled(consoleBusy)
                    }
                    if !rpcResponseLine.isEmpty {
                        TextEditor(text: .constant(rpcResponseLine))
                            .isprFont(.caption, design: .monospaced)
                            .frame(height: 110)
                            .border(.quaternary)
                    }
                }.padding(8)
            }
        }
    }

    private func runConsole(approve: Bool = false) {
        guard !consoleBusy else { return }
        consoleBusy = true
        needsConsoleApproval = false
        rpcResponseLine = ""
        let request = rpcRequestLine
        Task {
            defer { consoleBusy = false }
            do {
                if approve {
                    _ = try await model.grantSecurityApproval(
                        for: .authenticateAndAuthorize, scope: MCPServer.consoleScope,
                        expiresAt: Date().addingTimeInterval(60), oneShot: true
                    )
                }
                rpcResponseLine = try await model.testMCPJSONRPC(request) ?? model.localization.text("Notification sent")
            } catch let error as SecurityPolicyError {
                if case .approvalRequired(.authenticateAndAuthorize, _) = error {
                    needsConsoleApproval = true
                }
                rpcResponseLine = error.localizedErrorDescription(using: model.localization)
            } catch {
                rpcResponseLine = error.localizedDescription
            }
        }
    }

    private var externalClientsSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            GroupBox(model.localization.text("External MCP servers")) {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        TextField(model.localization.text("Server name"), text: $extName)
                        TextField(model.localization.text("Absolute executable path"), text: $extCommand)
                    }
                    TextField(model.localization.text("Launch arguments · JSON array"), text: $launchArguments)
                    SecureField(model.localization.text("Environment and API keys · JSON object"), text: $launchEnvironment)
                    HStack {
                        TextField(model.localization.text("Allowed tools, separated by commas"), text: $extAllowedTools)
                        Button(model.localization.text("Add server")) {
                            let tools = extAllowedTools.split(separator: ",").map {
                                $0.trimmingCharacters(in: .whitespaces)
                            }.filter { !$0.isEmpty }
                            let server = ExternalMCPServerConfig(
                                name: extName, command: extCommand, allowedTools: tools
                            )
                            Task {
                                if await model.registerExternalServer(server, arguments: launchArguments, environment: launchEnvironment) {
                                    launchArguments = ""
                                    launchEnvironment = ""
                                    extName = ""
                                    extCommand = ""
                                    extAllowedTools = ""
                                }
                            }
                        }
                        .isprProminentButton()
                        .disabled(extName.isEmpty || extCommand.isEmpty)
                    }
                }.padding(8)
            }

            ForEach(model.externalMCPServers) { server in
                HStack {
                    Toggle(model.localization.text("Enabled"), isOn: serverBinding(server, \.enabled))
                    VStack(alignment: .leading, spacing: 2) {
                        Text(server.name).isprFont(.headline)
                        Text(verbatim: "\(server.command) · \(server.allowedTools.joined(separator: ", "))")
                            .isprFont(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Toggle(model.localization.text("Allow session approval for Ask"),
                           isOn: serverBinding(server, \.requireHumanApproval))
                    Button(model.localization.text("Test connection")) {
                        selectedServer = server.id
                    }
                    .disabled(!server.enabled)
                    Button(role: .destructive) {
                        Task { await model.changeExternalMCPServer(from: server, to: nil) }
                    } label: { Image(systemName: "trash") }
                }
                .padding(10)
                .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 8))
            }
        }
        .disabled(model.savingMCPPolicy)
        .sheet(isPresented: Binding(get: { selectedServer != nil }, set: { if !$0 { selectedServer = nil } })) {
            if let server = model.externalMCPServers.first(where: { $0.id == selectedServer }) {
                ExternalMCPConsole(model: model, serverID: server.id)
            }
        }
    }

    private func serverBinding(_ server: ExternalMCPServerConfig,
                               _ field: WritableKeyPath<ExternalMCPServerConfig, Bool>) -> Binding<Bool> {
        Binding(get: { server[keyPath: field] }, set: { value in
            var updated = server
            updated[keyPath: field] = value
            Task { await model.changeExternalMCPServer(from: server, to: updated) }
        })
    }

    private var auditLogSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("MCP / Agent 監査ログ（\(model.mcpAuditEntries.count)件）").isprFont(.headline)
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
                                .isprFont(.caption2, weight: .bold)
                                .padding(.horizontal, 6).padding(.vertical, 2)
                                .background(decisionColor(entry.decision).opacity(0.2), in: Capsule())
                                .foregroundStyle(decisionColor(entry.decision))
                            Text(entry.toolName).isprFont(.caption, weight: .bold, design: .monospaced)
                            Text("session: \(entry.sessionID)").isprFont(.caption2, design: .monospaced).foregroundStyle(.secondary)
                            Spacer()
                            Text(entry.timestamp.formatted(date: .omitted, time: .standard))
                                .isprFont(.caption2, design: .monospaced).foregroundStyle(.secondary)
                        }
                        Text(entry.detail).isprFont(.caption)
                        if !entry.referencedFlowIDs.isEmpty {
                            Text("参照Flow ID: \(entry.referencedFlowIDs.prefix(8).joined(separator: ", "))")
                                .isprFont(.caption2, design: .monospaced).foregroundStyle(.secondary)
                        }
                        if !entry.unmaskedFlowIDs.isEmpty {
                            Text("アンマスクFlow ID: \(entry.unmaskedFlowIDs.joined(separator: ", "))")
                                .isprFont(.caption2, design: .monospaced).foregroundStyle(.orange)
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

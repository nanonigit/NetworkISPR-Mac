import SwiftUI
import NetworkISPRCore

struct ExternalMCPConsole: View {
    @Bindable var model: AppModel
    let serverID: String
    private var server: ExternalMCPServerConfig? {
        model.externalMCPServers.first { $0.id == serverID }
    }
    @Environment(\.dismiss) private var dismiss
    @State private var session = UUID().uuidString
    @State private var tools: [ExternalMCPTool] = []
    @State private var selected = ""
    @State private var arguments = "{}"
    @State private var result = ""
    @State private var connected = false
    @State private var pendingApproval = false
    @State private var work: Task<Void, Never>?

    private func text(_ key: String) -> String { model.localization.text(key) }

    var body: some View {
        if let server {
            console(server)
        } else {
            Text(text("Disconnected")).onAppear { dismiss() }
        }
    }

    private func console(_ server: ExternalMCPServerConfig) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(server.name).font(.title2.bold())
                Spacer()
                Text(text(work != nil ? "Working…" : (connected ? "Connected" : "Disconnected")))
                if work != nil {
                    Button(text("Cancel")) { work?.cancel() }
                } else if !connected {
                    Button(text("Connect")) { run() }
                }
                Button(text("Disconnect")) {
                    work?.cancel()
                    Task {
                        await model.externalClient.disconnect()
                        dismiss()
                    }
                }
            }
            Text(verbatim: server.command).font(.caption).foregroundStyle(.secondary)
            if connected {
                HStack {
                    Picker(text("Tool"), selection: $selected) {
                        ForEach(tools) { tool in Text(verbatim: tool.name).tag(tool.name) }
                    }
                    .onChange(of: selected) { pendingApproval = false; result = "" }
                    if server.allowedTools.contains(selected) {
                        Button(text("Remove permission")) {
                            var updated = server
                            updated.allowedTools.removeAll { $0 == selected }
                            Task {
                                if await model.changeExternalMCPServer(from: server, to: updated) {
                                    connected = false
                                    result = ""
                                }
                            }
                        }
                        Button(text("Run tool")) { run() }.buttonStyle(.borderedProminent)
                    } else if !selected.isEmpty {
                        Button(text("Allow tool and reconnect")) {
                            var updated = server
                            updated.allowedTools.append(selected)
                            Task {
                                if await model.changeExternalMCPServer(from: server, to: updated) {
                                    connected = false
                                    run(reconnect: updated)
                                }
                            }
                        }
                    }
                }
                .disabled(work != nil || pendingApproval || model.savingMCPPolicy)
                Text(verbatim: tools.first { $0.name == selected }?.description ?? "")
                    .font(.caption).lineLimit(3)
                Text(text("Tool arguments · JSON object"))
                TextEditor(text: $arguments).font(.system(.body, design: .monospaced))
                    .frame(height: 80).disabled(work != nil || pendingApproval || model.savingMCPPolicy)
            }
            if pendingApproval {
                HStack {
                    Button(text("Approve once")) { run(approve: true) }
                    Button(text("Cancel")) { pendingApproval = false; result = "" }
                }
            }
            ScrollView {
                Text(verbatim: result).font(.system(.body, design: .monospaced))
                    .textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
            }.background(.quaternary.opacity(0.3))
        }
        .padding(22).frame(width: 660, height: 490)
        .interactiveDismissDisabled(work != nil)
        .task {
            run()
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
                if connected && work == nil {
                    guard let latest = self.server else { return }
                    let alive = await model.externalClient.isConnected(to: latest)
                    if !alive && work == nil { connected = false; pendingApproval = false }
                }
            }
        }
        .onDisappear {
            work?.cancel()
            Task { await model.externalClient.disconnect() }
        }
    }

    private func run(approve: Bool = false, reconnect: ExternalMCPServerConfig? = nil) {
        guard work == nil else { return }
        guard let server = reconnect ?? self.server else { return }
        let client = model.externalClient
        let tool = connected ? selected : nil
        pendingApproval = false
        result = ""
        work = Task {
            defer { work = nil }
            do {
                if approve {
                    try await client.approveOnce(server: server, tool: tool, arguments: arguments, sessionID: session)
                }
                try Task.checkCancellation()
                if let tool {
                    let response = try await client.callTool(server: server, toolName: tool,
                                                             argumentsJSON: arguments, sessionID: session)
                    result = SensitiveDataMasker.maskText(response)
                } else {
                    tools = try await client.connect(server: server, sessionID: session)
                    selected = tools.first(where: { server.allowedTools.contains($0.name) })?.name ?? tools.first?.name ?? ""
                    connected = true
                    if tools.isEmpty { result = text("No tools available") }
                }
            } catch SecurityPolicyError.approvalRequired(_, let scope) {
                pendingApproval = true
                result = scope
            } catch ExternalMCPError.approvalRequired {
                pendingApproval = true
                result = (try? ExternalMCPClient.approvalScope(server: server, toolName: selected)) ?? selected
            } catch is CancellationError {
                await client.disconnect()
                connected = false
                result = text("Cancelled")
            } catch {
                connected = await client.isConnected(to: server)
                result = error.localizedDescription
            }
        }
    }
}

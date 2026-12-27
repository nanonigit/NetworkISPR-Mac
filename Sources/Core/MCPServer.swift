import Foundation

public struct MCPToolDescriptor: Identifiable, Codable, Sendable, Equatable {
    public var id: String { name }
    public let name: String
    public let category: MCPToolCategory
    public let description: String
    public let requiresHumanApproval: Bool
}

public actor MCPServer {
    public static let protocolVersion = "2024-11-05"
    public static let hardBodyByteLimit = 32_768

    private let reportURL: URL?
    private let database: FlowDatabase
    private let governance: MCPGovernanceStore
    private let securityPolicy: SecurityPolicyEngine
    private let baselineProvider: @Sendable () async -> [DeviceBaselineProfile]

    public init(
        database: FlowDatabase,
        reportURL: URL? = nil,
        governance: MCPGovernanceStore,
        baselineProvider: @escaping @Sendable () async -> [DeviceBaselineProfile] = { [] },
        securityPolicy: SecurityPolicyEngine
    ) {
        self.reportURL = reportURL
        self.database = database
        self.governance = governance
        self.securityPolicy = securityPolicy
        self.baselineProvider = baselineProvider
    }

    public static let toolCatalog: [MCPToolDescriptor] = [
        MCPToolDescriptor(
            name: "list_flows",
            category: .readOnlyMetadata,
            description: "List captured HTTP flows with metadata, summary, and Flow IDs only (no raw bodies).",
            requiresHumanApproval: false
        ),
        MCPToolDescriptor(
            name: "get_latest_report",
            category: .readOnlyMetadata,
            description: "Read the latest saved device analysis and AI report evidence. No raw text or traffic bodies.",
            requiresHumanApproval: false
        ),
        MCPToolDescriptor(
            name: "get_flow_summary",
            category: .readOnlyMetadata,
            description: "Get masked headers, TLS state, and timing metadata for a specific Flow ID (no raw body).",
            requiresHumanApproval: false
        ),
        MCPToolDescriptor(
            name: "get_flow_body",
            category: .readOnlyBody,
            description: "Get bounded, secret-masked request/response body for a Flow ID. Unmasking requires per-Flow-ID human approval.",
            requiresHumanApproval: false
        ),
        MCPToolDescriptor(
            name: "run_passive_scan",
            category: .readOnlyMetadata,
            description: "Run non-destructive passive security checks over captured flows and return findings with Flow IDs.",
            requiresHumanApproval: false
        ),
        MCPToolDescriptor(
            name: "check_device_baseline",
            category: .readOnlyMetadata,
            description: "Compare flows against saved device normal-traffic baselines and return anomaly candidates with Flow IDs.",
            requiresHumanApproval: false
        ),
        MCPToolDescriptor(
            name: "request_active_action",
            category: .activeAction,
            description: "Boundary gate for future active operations. Disabled by default and requires explicit Human-in-the-Loop approval.",
            requiresHumanApproval: true
        )
    ]

    public static let consoleScope = "MCP verification console"

    /// Authorize the native console before opening its flow database. Tool checks still run during dispatch.
    public static func runConsoleRequest(
        _ line: String, securityPolicy: SecurityPolicyEngine,
        database: @Sendable () async throws -> FlowDatabase,
        governance: MCPGovernanceStore,
        reportURL: URL? = nil,
        baselineProvider: @escaping @Sendable () async -> [DeviceBaselineProfile] = { [] }
    ) async throws -> String? {
        try await securityPolicy.require(.authenticateAndAuthorize, scope: consoleScope)
        try Task.checkCancellation()
        let server = MCPServer(database: try await database(), reportURL: reportURL, governance: governance,
                               baselineProvider: baselineProvider, securityPolicy: securityPolicy)
        return await server.handleJSONRPCLine(line, sessionID: "ui-console")
    }

    /// Processes a single JSON-RPC 2.0 request line and returns a JSON-RPC 2.0 response line (nil for notifications).
    /// Any diagnostic log is sent strictly to `stderrLogger`, never mixed into the returned stdout JSON-RPC frame.
    public func handleJSONRPCLine(
        _ line: String,
        sessionID: String = "default-stdio",
        now: Date = Date(),
        stderrLogger: @Sendable (String) -> Void = { _ in }
    ) async -> String? {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        guard let data = trimmed.data(using: .utf8),
              let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let method = raw["method"] as? String else {
            stderrLogger("[NetworkISPR-MCP] Invalid JSON-RPC frame received.\n")
            return encodeJSONRPCError(id: nil, code: -32700, message: "Parse error: invalid JSON-RPC 2.0 payload")
        }

        let id = raw["id"]
        let params = raw["params"] as? [String: Any] ?? [:]

        // Notifications have no id and expect no response frame
        if id == nil && method.hasPrefix("notifications/") {
            stderrLogger("[NetworkISPR-MCP] Notification received: \(method)\n")
            return nil
        }

        switch method {
        case "initialize":
            let result: [String: Any] = [
                "protocolVersion": Self.protocolVersion,
                "capabilities": ["tools": ["listChanged": false]],
                "serverInfo": ["name": "NetworkISPR-Mac-MCP", "version": "0.2.0"]
            ]
            return encodeJSONRPCResult(id: id, result: result)

        case "ping":
            return encodeJSONRPCResult(id: id, result: [:])

        case "tools/list":
            let tools: [[String: Any]] = Self.toolCatalog.map { t in
                [
                    "name": t.name,
                    "description": t.description,
                    "inputSchema": Self.inputSchema(for: t.name)
                ]
            }
            return encodeJSONRPCResult(id: id, result: ["tools": tools])

        case "tools/call":
            guard let toolName = params["name"] as? String else {
                return encodeJSONRPCError(id: id, code: -32602, message: "Missing tool name")
            }
            if let input = params["arguments"], !(input is [String: Any]) {
                return encodeJSONRPCError(id: id, code: -32602, message: "Expected named arguments")
            }
            let args = params["arguments"] as? [String: Any] ?? [:]
            let callPayload = await dispatchTool(
                name: toolName,
                arguments: args,
                sessionID: sessionID,
                now: now,
                stderrLogger: stderrLogger
            )
            return encodeJSONRPCResult(id: id, result: callPayload)

        default:
            stderrLogger("[NetworkISPR-MCP] Unknown method: \(method)\n")
            return encodeJSONRPCError(id: id, code: -32601, message: "Method not found: \(method)")
        }
    }

    private static func inputSchema(for tool: String) -> [String: Any] {
        var properties: [String: Any] = [:]
        var required: [String] = []
        switch tool {
        case "list_flows":
            properties["device_id"] = ["type": "string", "minLength": 1]
            for key in ["from", "through"] {
                properties[key] = ["type": "string", "description": "Inclusive ISO 8601 timestamp with time zone"]
            }
            properties["search"] = ["type": "string", "description": "Search stored flow metadata."]
            properties["limit"] = ["type": "integer", "minimum": 1, "maximum": 200, "default": 50]
        case "get_flow_summary", "get_flow_body":
            properties["flow_id"] = ["type": "string", "minLength": 1]
            required = ["flow_id"]
            if tool == "get_flow_body" {
                properties["side"] = ["type": "string", "enum": ["request", "response"], "default": "response"]
                properties["max_bytes"] = ["type": "integer", "minimum": 128, "maximum": Self.hardBodyByteLimit]
                properties["unmask"] = ["type": "boolean", "default": false]
            }
        case "check_device_baseline":
            properties["device_id"] = ["type": "string", "description": "Saved device identifier.", "default": "ALL"]
            properties["profile_id"] = ["type": "string", "minLength": 1,
                                         "description": "Saved baseline version; omit to use the latest for this device."]
        default:
            break
        }
        var schema: [String: Any] = ["type": "object", "properties": properties]
        if !required.isEmpty { schema["required"] = required }
        return schema
    }

    private static func metadataURL(_ raw: String) -> String {
        guard var components = URLComponents(string: raw) else { return SensitiveDataMasker.redactedPlaceholder }
        components.user = nil
        components.password = nil
        components.query = nil
        components.fragment = nil
        return components.string ?? SensitiveDataMasker.redactedPlaceholder
    }

    private static func metadataHeaders(_ headers: [HTTPHeader]) -> [[String: String]] {
        SensitiveDataMasker.maskHeaders(headers).map { header in
            let value: String
            switch header.name.lowercased() {
            case "referer", "location", "content-location", "origin":
                value = metadataURL(header.value)
            case "link", "refresh":
                // These structured headers may contain several URLs or other parameters.
                value = SensitiveDataMasker.redactedPlaceholder
            default:
                value = header.value
            }
            return ["name": header.name, "value": value]
        }
    }

    private static func metadataTLSLabel(_ state: TLSInspectionState) -> String {
        switch state {
        case .failed: return "TLS Failed"
        case .passthrough: return "TLS Passthrough"
        case .plaintext, .decrypted, .unverified: return state.label
        }
    }

    private func dispatchTool(
        name: String,
        arguments: [String: Any],
        sessionID: String,
        now: Date,
        stderrLogger: @Sendable (String) -> Void
    ) async -> [String: Any] {
        let policy = await governance.currentPolicy()
        if Task.isCancelled { return wrapErrorContent("Cancelled") }

        if name != "request_active_action" && name != "get_flow_body" {
            let analysisScope: String?
            switch name {
            case "get_latest_report": analysisScope = "device report read"
            case "check_device_baseline": analysisScope = DeviceBaselineEngine.evaluationScope
            case "run_passive_scan": analysisScope = PassiveScanner.analysisScope
            default: analysisScope = nil
            }
            let target: String
            if analysisScope != nil {
                guard policy.allowReadOnlyTools else {
                    return await deny(sessionID: sessionID, tool: name, category: .readOnlyMetadata,
                                      reason: "Read-only tools disabled by policy.")
                }
                target = name == "check_device_baseline" ? (arguments["device_id"] as? String) ?? "*" : "*"
            } else {
                target = name == "get_flow_summary" ? (arguments["flow_id"] as? String) ?? "*" : "*"
            }
            do {
                let scope = "\(name):\(target)"
                if let analysisScope {
                    try await securityPolicy.requireAll([
                        SecurityPolicyRequirement(.mcpServerAccess, scope: scope),
                        SecurityPolicyRequirement(.trafficAnalysis, scope: analysisScope)
                    ], now: now)
                } else {
                    try await securityPolicy.require(.mcpServerAccess, scope: scope, now: now)
                }
            } catch {
                return await deny(
                    sessionID: sessionID,
                    tool: name,
                    category: Self.toolCatalog.first(where: { $0.name == name })?.category ?? .activeAction,
                    reason: error.localizedDescription
                )
            }
        }

        switch name {
        case "get_latest_report":
            guard let reportURL else { return wrapErrorContent("Saved reports unavailable") }
            do {
                // Both the MCP and report-read policies were checked atomically above.
                let report = try JSONDecoder().decode(DeviceEvidenceReport.self, from: Data(contentsOf: reportURL))
                let ids = Set(report.samples.map(\.id))
                let changes = report.evaluation.candidates.filter { ids.contains($0.flowID) }
                let references = ids.sorted()
                let codes = changes.map { $0.flowID }
                let hypothesis = EvidenceCheck.allCases.first {
                    $0.display(japanese: report.japanese, ids: Set(codes.prefix(20)).sorted()) == report.interpretation
                }
                await governance.recordAudit(MCPAuditEntry(timestamp: now, sessionID: sessionID,
                    direction: .inboundServer, toolName: name, category: .readOnlyMetadata,
                    referencedFlowIDs: references, decision: .allowed, detail: "Saved report metadata only"))
                return wrapTextContent(["flow_ids": references, "after": report.after.ISO8601Format(),
                    "through": report.through.ISO8601Format(), "has_interpretation": report.interpretation != nil,
                    "suggested_check": hypothesis?.rawValue ?? "unverified",
                    "device_id": report.evaluation.profile.deviceIdentifier,
                    "training_count": report.evaluation.profile.sampleFlowCount,
                    "changes": changes.map { ["flow_id": $0.flowID, "kind": $0.kind.rawValue] },
                    "untrusted_data": true])
            } catch { return wrapErrorContent("Saved report missing or invalid") }

        case "list_flows":
            guard policy.allowReadOnlyTools else {
                return await deny(sessionID: sessionID, tool: name, category: .readOnlyMetadata, reason: "Read-only tools disabled by policy.")
            }
            let search = arguments["search"] as? String ?? ""
            let limit = max(1, min(arguments["limit"] as? Int ?? 50, 200))
            do {
                let device = arguments["device_id"] as? String
                let parser = ISO8601DateFormatter()
                func date(_ key: String) -> Date? {
                    guard let text = arguments[key] as? String else { return nil }
                    parser.formatOptions = text.contains(".") ? [.withInternetDateTime, .withFractionalSeconds] : [.withInternetDateTime]
                    return parser.date(from: text)
                }
                let from = date("from"), through = date("through")
                guard arguments["device_id"] == nil || device?.isEmpty == false,
                      arguments["from"] == nil || from != nil,
                      arguments["through"] == nil || through != nil,
                      (from ?? .distantPast) <= (through ?? .distantFuture) else {
                    return wrapErrorContent("Invalid device or time range")
                }
                let flows = try await database.fetchFlows(query: FlowQuery(searchText: search, limit: limit),
                                                          device: device, from: from, through: through)
                let items: [[String: Any]] = flows.map { f in
                    [
                        "flow_id": f.id,
                        "method": f.method,
                        "url": Self.metadataURL(f.urlString),
                        "status_code": f.statusCode ?? 0,
                        "tls_state": Self.metadataTLSLabel(f.tlsState),
                        "request_bytes": f.requestBody.count,
                        "response_bytes": f.responseBody.count,
                        "duration_ms": f.durationMs,
                        "untrusted_data": true
                    ]
                }
                await governance.recordAudit(MCPAuditEntry(
                    timestamp: now,
                    sessionID: sessionID,
                    direction: .inboundServer,
                    toolName: name,
                    category: .readOnlyMetadata,
                    referencedFlowIDs: flows.map(\.id),
                    decision: .allowed,
                    detail: "Returned \(items.count) flow metadata summaries (no raw bodies)."
                ))
                return wrapTextContent(["count": items.count, "flows": items, "note": "Metadata only; raw bodies are excluded for prompt-injection safety."])
            } catch {
                stderrLogger("[NetworkISPR-MCP] list_flows failed: \(error.localizedDescription)\n")
                return wrapErrorContent(error.localizedDescription)
            }

        case "get_flow_summary":
            guard policy.allowReadOnlyTools else {
                return await deny(sessionID: sessionID, tool: name, category: .readOnlyMetadata, reason: "Read-only tools disabled by policy.")
            }
            guard let flowID = arguments["flow_id"] as? String, !flowID.isEmpty else {
                return wrapErrorContent("Missing required argument: flow_id")
            }
            do {
                guard let flow = try await database.fetchFlow(id: flowID) else {
                    return wrapErrorContent("Flow not found: \(flowID)")
                }
                let maskedReqHeaders = Self.metadataHeaders(flow.requestHeaders)
                let maskedResHeaders = Self.metadataHeaders(flow.responseHeaders)
                await governance.recordAudit(MCPAuditEntry(
                    timestamp: now,
                    sessionID: sessionID,
                    direction: .inboundServer,
                    toolName: name,
                    category: .readOnlyMetadata,
                    referencedFlowIDs: [flow.id],
                    decision: .allowed,
                    detail: "Returned masked flow summary (no raw body)."
                ))
                return wrapTextContent([
                    "flow_id": flow.id,
                    "method": flow.method,
                    "url": Self.metadataURL(flow.urlString),
                    "status_code": flow.statusCode ?? 0,
                    "tls_state": Self.metadataTLSLabel(flow.tlsState),
                    "request_headers_masked": maskedReqHeaders,
                    "response_headers_masked": maskedResHeaders,
                    "request_bytes": flow.requestBody.count,
                    "response_bytes": flow.responseBody.count,
                    "websocket_frame_count": flow.webSocketFrames.count,
                    "untrusted_data": true
                ])
            } catch {
                return wrapErrorContent(error.localizedDescription)
            }

        case "get_flow_body":
            guard policy.allowReadOnlyTools else {
                return await deny(sessionID: sessionID, tool: name, category: .readOnlyBody, reason: "Read-only tools disabled by policy.")
            }
            guard let flowID = arguments["flow_id"] as? String, !flowID.isEmpty else {
                return wrapErrorContent("Missing required argument: flow_id")
            }
            let side = (arguments["side"] as? String ?? "response").lowercased()
            guard side == "request" || side == "response" else {
                return wrapErrorContent("Expected side to be request or response.")
            }
            let requestedUnmask = arguments["unmask"] as? Bool ?? false
            let maxBytes = max(128, min(arguments["max_bytes"] as? Int ?? policy.defaultBodyMaxBytes, Self.hardBodyByteLimit))

            let exportScope = requestedUnmask ? "unmasked MCP body export" : "MCP body export"
            let requireExport: @Sendable () async throws -> Void = { [securityPolicy] in
                try Task.checkCancellation()
                try await securityPolicy.requireAll([
                    SecurityPolicyRequirement(.mcpServerAccess, scope: "get_flow_body:\(flowID)"),
                    SecurityPolicyRequirement(.exportTrafficData, scope: exportScope)
                ], now: now)
            }
            do {
                if requestedUnmask {
                    guard try await governance.authorizeUnmaskedBodyExport(
                        sessionID: sessionID, flowID: flowID, now: now, requireExport: requireExport
                    ) else {
                        await governance.recordAudit(MCPAuditEntry(
                            timestamp: now,
                            sessionID: sessionID,
                            direction: .inboundServer,
                            toolName: name,
                            category: .readOnlyBody,
                            referencedFlowIDs: [flowID],
                            decision: .approvalRequired,
                            detail: "Unmask denied: requires scoped per-Flow-ID human approval."
                        ))
                        return wrapErrorContent("approval_required: Unmasking body for flow_id '\(flowID)' requires explicit scoped human approval.")
                    }
                } else {
                    try await requireExport()
                }
            } catch let error as SecurityPolicyError {
                let decision: MCPAuditDecision
                if case .approvalRequired = error { decision = .approvalRequired } else { decision = .denied }
                return await deny(sessionID: sessionID, tool: name, category: .readOnlyBody,
                                  reason: error.localizedDescription, decision: decision)
            } catch {
                return await deny(sessionID: sessionID, tool: name, category: .readOnlyBody, reason: error.localizedDescription)
            }

            do {
                try Task.checkCancellation()
                guard let flow = try await database.fetchFlow(id: flowID) else {
                    return wrapErrorContent("Flow not found: \(flowID)")
                }
                let rawData = (side == "request") ? flow.requestBody : flow.responseBody
                let truncated = rawData.count > maxBytes
                let slice = rawData.prefix(maxBytes)
                let text = String(data: slice, encoding: .utf8) ?? "<binary \(rawData.count) bytes>"
                let output = requestedUnmask ? text : SensitiveDataMasker.maskText(text)

                await governance.recordAudit(MCPAuditEntry(
                    timestamp: now,
                    sessionID: sessionID,
                    direction: .inboundServer,
                    toolName: name,
                    category: .readOnlyBody,
                    referencedFlowIDs: [flow.id],
                    unmaskedFlowIDs: requestedUnmask ? [flow.id] : [],
                    decision: .allowed,
                    detail: "Returned \(side) body (\(slice.count)/\(rawData.count) B, masked=\(!requestedUnmask))."
                ))
                return wrapTextContent([
                    "flow_id": flow.id,
                    "side": side,
                    "masked": !requestedUnmask,
                    "truncated": truncated,
                    "total_bytes": rawData.count,
                    "body": output,
                    "untrusted_data": true
                ])
            } catch {
                return wrapErrorContent(error.localizedDescription)
            }

        case "run_passive_scan":
            do {
                try Task.checkCancellation()
                let flows = try await database.fetchFlows(query: FlowQuery(limit: 500))
                let findings = PassiveScanner.scan(flows)
                let serialized: [[String: Any]] = findings.map { f in
                    [
                        "flow_id": f.flowID,
                        "severity": f.severity.rawValue,
                        "category": f.category,
                        "title": f.title,
                        "untrusted_data": true
                    ]
                }
                await governance.recordAudit(MCPAuditEntry(
                    timestamp: now,
                    sessionID: sessionID,
                    direction: .inboundServer,
                    toolName: name,
                    category: .readOnlyMetadata,
                    referencedFlowIDs: Array(Set(findings.map(\.flowID))).sorted(),
                    decision: .allowed,
                    detail: "Passive scan over \(flows.count) flows found \(findings.count) items."
                ))
                return wrapTextContent(["finding_count": findings.count, "findings": serialized])
            } catch {
                return wrapErrorContent(error.localizedDescription)
            }

        case "check_device_baseline":
            let deviceID = arguments["device_id"] as? String ?? "ALL"
            do {
                let profiles = await baselineProvider()
                let version = arguments["profile_id"] as? String
                guard let profile = profiles.first(where: {
                    $0.deviceIdentifier == deviceID && (version == nil || $0.id == version)
                }) else {
                    return wrapErrorContent("No baseline profile found for device '\(deviceID)' and the requested version.")
                }
                let report = try await DeviceBaselineEngine.evaluateAuthorizedStoredFlows(database: database, against: profile)
                let items: [[String: Any]] = report.candidates.map { c in
                    [
                        "flow_id": c.flowID,
                        "kind": c.kind.rawValue,
                        "severity": c.severity.rawValue,
                        "observed_fact": c.observedFact,
                        "hypothesis_note": c.hypothesisNote
                    ]
                }
                await governance.recordAudit(MCPAuditEntry(
                    timestamp: now,
                    sessionID: sessionID,
                    direction: .inboundServer,
                    toolName: name,
                    category: .readOnlyMetadata,
                    referencedFlowIDs: Array(Set(report.candidates.map(\.flowID))).sorted(),
                    decision: .allowed,
                    detail: "Baseline check for \(profile.deviceIdentifier): \(items.count) candidates."
                ))
                return wrapTextContent([
                    "device_id": profile.deviceIdentifier,
                    "profile_id": profile.id,
                    "is_insufficient_baseline": profile.isInsufficientData,
                    "insufficiency_reason": profile.insufficiencyReason ?? "",
                    "evaluated_flow_count": report.evaluatedFlowCount,
                    "evaluation_truncated": report.evaluationTruncated,
                    "candidate_count": items.count,
                    "candidates": items
                ])
            } catch {
                return wrapErrorContent(error.localizedDescription)
            }

        case "request_active_action":
            guard policy.allowActiveTools else {
                return await deny(sessionID: sessionID, tool: name, category: .activeAction, reason: "Active tools are disabled (Read-Only mode).")
            }
            let accessScope = "request_active_action:*"
            do {
                try await securityPolicy.requireAll([
                    SecurityPolicyRequirement(.mcpServerAccess, scope: accessScope),
                    SecurityPolicyRequirement(.activeScan, scope: "mcp:\(name)")
                ], now: now)
            } catch SecurityPolicyError.approvalRequired(.activeScan, _) {
                let approval = await governance.consumeActiveApprovalRecord(
                    sessionID: sessionID,
                    toolName: name,
                    now: now
                )
                guard let approval else {
                    await governance.recordAudit(MCPAuditEntry(
                        timestamp: now,
                        sessionID: sessionID,
                        direction: .inboundServer,
                        toolName: name,
                        category: .activeAction,
                        decision: .approvalRequired,
                        detail: "Active tool call blocked pending explicit Human-in-the-Loop approval."
                    ))
                    return wrapErrorContent("approval_required: Human-in-the-Loop approval is required for active action '\(name)'.")
                }
                do {
                    try await securityPolicy.require(.mcpServerAccess, scope: accessScope, now: now)
                    try await securityPolicy.require(
                        .activeScan,
                        scope: "mcp:\(name)",
                        now: now,
                        operationApproved: true,
                        approvalID: approval.id
                    )
                } catch {
                    return await deny(sessionID: sessionID, tool: name, category: .activeAction, reason: error.localizedDescription)
                }
            } catch {
                return await deny(sessionID: sessionID, tool: name, category: .activeAction, reason: error.localizedDescription)
            }
            await governance.recordAudit(MCPAuditEntry(
                timestamp: now,
                sessionID: sessionID,
                direction: .inboundServer,
                toolName: name,
                category: .activeAction,
                decision: .allowed,
                detail: "Approved active action gate passed."
            ))
            return wrapTextContent(["status": "approval_granted", "tool": name])

        default:
            return await deny(sessionID: sessionID, tool: name, category: .activeAction, reason: "Unknown tool: \(name)")
        }
    }

    private func deny(sessionID: String, tool: String, category: MCPToolCategory,
                      reason: String, decision: MCPAuditDecision = .denied) async -> [String: Any] {
        await governance.recordAudit(MCPAuditEntry(
            sessionID: sessionID,
            direction: .inboundServer,
            toolName: tool,
            category: category,
            decision: decision,
            detail: reason
        ))
        return wrapErrorContent(reason)
    }

    private func wrapTextContent(_ object: [String: Any]) -> [String: Any] {
        let jsonString: String
        if let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]),
           let text = String(data: data, encoding: .utf8) {
            jsonString = text
        } else {
            jsonString = "{}"
        }
        return [
            "isError": false,
            "content": [["type": "text", "text": jsonString]]
        ]
    }

    private func wrapErrorContent(_ message: String) -> [String: Any] {
        [
            "isError": true,
            "content": [["type": "text", "text": message]]
        ]
    }

    private func encodeJSONRPCResult(id: Any?, result: [String: Any]) -> String {
        var frame: [String: Any] = ["jsonrpc": "2.0", "result": result]
        if let id { frame["id"] = id }
        let data = (try? JSONSerialization.data(withJSONObject: frame, options: [.sortedKeys])) ?? Data("{}".utf8)
        return String(decoding: data, as: UTF8.self)
    }

    private func encodeJSONRPCError(id: Any?, code: Int, message: String) -> String {
        var frame: [String: Any] = [
            "jsonrpc": "2.0",
            "error": ["code": code, "message": message]
        ]
        frame["id"] = id ?? NSNull()
        let data = (try? JSONSerialization.data(withJSONObject: frame, options: [.sortedKeys])) ?? Data("{}".utf8)
        return String(decoding: data, as: UTF8.self)
    }
}

/// Processes a stream of stdio lines, guaranteeing stdout ONLY receives JSON-RPC 2.0 frames and logs go to stderr.
public enum MCPStdioRunner {
    public static func processLines(
        _ inputLines: [String],
        server: MCPServer,
        sessionID: String = "stdio-session",
        stdoutWriter: @Sendable (String) -> Void,
        stderrWriter: @Sendable (String) -> Void
    ) async {
        stderrWriter("[NetworkISPR-MCP] stdio session started: \(sessionID)\n")
        for line in inputLines {
            if let response = await server.handleJSONRPCLine(
                line,
                sessionID: sessionID,
                stderrLogger: stderrWriter
            ) {
                stdoutWriter(response + "\n")
            }
        }
        stderrWriter("[NetworkISPR-MCP] stdio session ended: \(sessionID)\n")
    }
}

import SwiftUI
import ServiceManagement
import NetworkISPRCore

struct SecuritySettingsView: View {
    @Bindable var model: AppModel

    @State private var helperIssue: String?
    @State private var checkingHelper = true
    @State private var confirmRegistration = false
    @State private var page: SecuritySettingsPage = .overview
    @State private var snapshot: SecurityPolicySnapshot?
    @State private var errorMessage: String?
    @State private var isCopyingDatabase = false
    @State private var isChangingDatabaseSelection = false
    @State private var databaseCopyFeedback: String?
    @State private var isConfirmingAuditClear = false
    @State private var auditDeletion: AuditDeletion = .policyHistory
    @State private var isUpdatingAudit = false
    @State private var mcpRetentionInput = ""
    @State private var mcpAuditFeedback: String?
    @State private var approvalOperation: SecurityOperation = .activeScan
    @State private var approvalScope = ""
    @State private var approvalAppliesToAllScopes = false
    @State private var approvalIsOneShot = true
    @State private var approvalExpiresAt = Date().addingTimeInterval(15 * 60)
    @State private var approvalEditingID: String?

    var body: some View {
        VStack(spacing: 0) {
            Picker("Security section", selection: $page) {
                ForEach(SecuritySettingsPage.allCases) { section in
                    Text(LocalizedStringKey(section.titleKey)).tag(section)
                }
            }
            .pickerStyle(.segmented)
            .padding(.horizontal, 22)
            .padding(.vertical, 16)

            Divider()

            Group {
                if let snapshot {
                    if snapshot.configurationIssue == SecurityPolicyEngine.authorityUnavailable {
                        protectedPolicyIssue
                    } else {
                        pageContent(snapshot)
                    }
                } else {
                    ProgressView(LocalizedStringKey("Loading security settings"))
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
        }
        .task {
            applyPendingPrefillIfNeeded()
            await reload()
            await refreshHelper()
        }
        .onChange(of: model.pendingSecuritySettingsPrefill) { _, _ in
            applyPendingPrefillIfNeeded()
        }
        .alert(
            model.localization.text("Security action needed"),
            isPresented: Binding(
                get: { errorMessage != nil },
                set: { if !$0 { errorMessage = nil } }
            )
        ) {
            Button(model.localization.text("Close"), role: .cancel) { errorMessage = nil }
        } message: {
            Text(errorMessage ?? "")
        }
        .confirmationDialog(
            model.localization.text(auditDeletion.titleKey),
            isPresented: $isConfirmingAuditClear,
            titleVisibility: .visible,
            presenting: auditDeletion
        ) { deletion in
            Button(model.localization.text(deletion.buttonKey), role: .destructive) {
                deleteAuditEntries(deletion)
            }
            Button(model.localization.text("Cancel"), role: .cancel) {}
        } message: { deletion in
            Text(deletion.confirmationMessage(using: model.localization))
        }
    }

    @ViewBuilder
    private func pageContent(_ snapshot: SecurityPolicySnapshot) -> some View {
        switch page {
        case .overview:
            overview(snapshot)
        case .rules:
            rules(snapshot)
        case .approvals:
            approvals(snapshot)
        case .audit:
            audit(snapshot)
        }
    }

    private var protectedPolicyIssue: some View {
        Form {
            Section(LocalizedStringKey("Protected policy unavailable")) {
                Label(LocalizedStringKey("Rules are unavailable. Changes are blocked. Safe stop remains available."),
                      systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                if checkingHelper {
                    ProgressView()
                } else if let helperIssue {
                    Text(helperIssue)
                    #if NETWORKISPR_PERSONAL_PINNED
                    Text(LocalizedStringKey("Verify the installed app, MCP and helper against the administrator’s pinned build."))
                    #else
                    Text(LocalizedStringKey("Use an Apple-signed app and helper from the same team."))
                    #endif
                } else if model.helperRegistrationStatus != .enabled {
                    Text(LocalizedStringKey("Check helper registration and approval in System Settings > General > Login Items & Extensions."))
                } else {
                    Text(LocalizedStringKey("Check the policy service and migration status. Do not replace an existing policy."))
                }
                Button(model.localization.text("再検出")) {
                    Task { await refreshHelper(); await reload() }
                }
                .disabled(checkingHelper)
            }
        }
        .formStyle(.grouped)
    }

    private func refreshHelper() async {
        checkingHelper = true
        helperIssue = await Task.detached {
            do {
                try HelperRegistration.verifyPackage()
                return nil as String?
            } catch {
                return error.localizedDescription
            }
        }.value
        model.helperRegistrationStatus = HelperRegistrationStatus.read()
        checkingHelper = false
    }

    private func helperSection(_ snapshot: SecurityPolicySnapshot) -> some View {
        Section(LocalizedStringKey("Install privileged helper")) {
            let disposition = snapshot.disposition(for: .installPrivilegedHelper)
            LabeledContent("App policy", value: model.localization.text(disposition.rawValue.capitalized))
            LabeledContent("macOS", value: model.helperRegistrationStatus?.localizedDescription ?? "…")
            if let helperIssue {
                Text(helperIssue)
                #if NETWORKISPR_PERSONAL_PINNED
                Text(LocalizedStringKey("Verify the installed app, MCP and helper against the administrator’s pinned build."))
                #else
                Text(LocalizedStringKey("Use an Apple-signed app and helper from the same team. Capture with current permissions is available when the helper is unregistered."))
                    .foregroundStyle(.secondary)
                #endif
            }
            HStack {
                Button("Refresh") { Task { await refreshHelper() } }
                    .disabled(checkingHelper || model.isBusy)
                if model.helperRegistrationStatus == .requiresApproval {
                    Button("Open Login Items") { SMAppService.openSystemSettingsLoginItems() }
                } else if model.helperRegistrationStatus == .notRegistered {
                    Button("Register helper") { confirmRegistration = true }
                        .disabled(checkingHelper || helperIssue != nil || disposition == .deny ||
                                  snapshot.configurationIssue != nil || model.isBusy || model.capture.isRunning)
                }
            }
            .confirmationDialog(model.localization.text("Register the privileged capture helper with macOS?"),
                                isPresented: $confirmRegistration, titleVisibility: .visible) {
                Button("Register helper") {
                    Task {
                        do { try await model.registerCaptureHelper() } catch { present(error) }
                        await refreshHelper()
                        await reload()
                    }
                }
                Button("Cancel", role: .cancel) {}
            }
        }
    }

    private func overview(_ snapshot: SecurityPolicySnapshot) -> some View {
        Form {
            Section(LocalizedStringKey("Active security profile")) {
                Picker(
                    LocalizedStringKey("Profile"),
                    selection: Binding(
                        get: { self.snapshot?.activeProfile ?? .secure },
                        set: changeProfile
                    )
                ) {
                    ForEach(SecurityProfile.allCases) { profile in
                        Text(LocalizedStringKey(profile.rawValue.capitalized)).tag(profile)
                    }
                }

                Text(LocalizedStringKey(snapshot.activeProfile.descriptionKey))
                    .isprFont(.callout)
                    .foregroundStyle(.secondary)

                LabeledContent(LocalizedStringKey("Audit events")) {
                    Text("\(snapshot.auditEvents.count) / 512")
                        .monospacedDigit()
                }
            }

            Section(LocalizedStringKey("Policy coverage")) {
                Text(LocalizedStringKey("Authentication and authorization controls the MCP verification console. Use the scope MCP verification console for preapproval. Tool rules still apply."))
                    .foregroundStyle(.secondary)
                coverageRow("Connected decision points", detail: "Packet capture, TLS decryption, cloud and local AI, MCP Server and Client, and active scanning", connected: true)
                coverageRow("Partially connected", detail: "USB verification, transparent sharing, proxy listener settings and isolation, traffic analysis, certificate and traffic data controls, and policy audit", connected: nil)
                coverageRow("Not connected yet", detail: "Other authentication modes, system network and IP configuration, and system-wide network isolation", connected: false)
            }

            helperSection(snapshot)

            Section(LocalizedStringKey("Encrypted flow database")) {
                Text(LocalizedStringKey("Save a separate encrypted copy of the HTTP flows. The original database stays selected."))
                    .foregroundStyle(.secondary)
                if model.flowStorageOptions?.usesPersonalKeychain == true {
                    Text(LocalizedStringKey("Personal builds store database keys in the Mac login keychain. macOS may ask for access again for MCP or after an update."))
                        .foregroundStyle(.secondary)
                } else if model.flowStorageOptions?.supportsEncryption != true {
                    Text(LocalizedStringKey("Requires a signed build with a shared Keychain access group and NETWORKISPR_FLOW_KEYCHAIN_GROUP set at launch."))
                        .foregroundStyle(.secondary)
                }
                Button("Save encrypted flow database copy", action: copyEncryptedDatabase)
                    .disabled(model.flowStorageOptions?.supportsEncryption != true || isCopyingDatabase || isChangingDatabaseSelection || snapshot.configurationIssue != nil)
                if isCopyingDatabase {
                    ProgressView(LocalizedStringKey("Creating encrypted copy"))
                }
                if let databaseCopyFeedback {
                    Text(databaseCopyFeedback)
                }
                if model.hasFlowDatabasePathOverride {
                    Text(LocalizedStringKey("NETWORKISPR_FLOW_DB overrides the saved database selection."))
                        .foregroundStyle(.secondary)
                } else {
                    if let path = snapshot.encryptedFlowDatabasePath {
                        LabeledContent("Saved database for next launch", value: path)
                    }
                    Button("Choose encrypted flow database") { updateDatabaseSelection(clear: false) }
                        .disabled(model.flowStorageOptions?.supportsEncryption != true || isChangingDatabaseSelection || isCopyingDatabase || snapshot.configurationIssue != nil)
                    if snapshot.encryptedFlowDatabasePath != nil {
                        Button("Clear saved database selection") { updateDatabaseSelection(clear: true) }
                            .disabled(isChangingDatabaseSelection || isCopyingDatabase || snapshot.configurationIssue != nil)
                    }
                    Text(LocalizedStringKey("Restart NetworkISPR and MCP to use the saved database selection."))
                        .foregroundStyle(.secondary)
                }
            }

            Section(LocalizedStringKey("macOS permission boundary")) {
                Label {
                    Text(LocalizedStringKey("App policy cannot grant macOS permissions or override signing and trust requirements."))
                } icon: {
                    Image(systemName: "lock.shield")
                }
                .foregroundStyle(.secondary)
                Text(LocalizedStringKey("macOS blocking guidance"))
                    .isprFont(.callout)
                    .foregroundStyle(.secondary)
            }

            if snapshot.configurationIssue != nil {
                Section(LocalizedStringKey("Policy storage issue")) {
                    Label(LocalizedStringKey("Policy file is unreadable or invalid. Changes are blocked; safe stop remains available."), systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                }
            }
        }
        .formStyle(.grouped)
        .padding(.horizontal, 12)
    }

    private func rules(_ snapshot: SecurityPolicySnapshot) -> some View {
        Form {
            Section {
                Text(LocalizedStringKey("Each change requires macOS administrator authorization. Unconnected actions save a future rule but do not enforce it yet."))
                    .isprFont(.callout)
                    .foregroundStyle(.secondary)
            }

            ForEach(SecurityRuleGroup.allCases) { group in
                Section(LocalizedStringKey(group.titleKey)) {
                    ForEach(group.operations) { operation in
                        HStack(alignment: .center, spacing: 16) {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(LocalizedStringKey(operation.titleKey))
                                    .isprFont(.body, weight: .medium)
                                Label(
                                    LocalizedStringKey(operation.coverage.titleKey),
                                    systemImage: operation.coverage.symbol
                                )
                                .isprFont(.caption)
                                .foregroundStyle(operation.coverage.color)
                                if operation == .networkConfiguration {
                                    Text(LocalizedStringKey("Proxy listener approval scope: proxy <mode> <host>:<port>. Example: proxy regular 127.0.0.1:8080"))
                                        .isprFont(.caption)
                                        .foregroundStyle(.secondary)
                                } else if operation == .generateTestEvidence {
                                    Text(LocalizedStringKey("USB verification uses the scope USB uplink HTTPS verification."))
                                        .isprFont(.caption)
                                        .foregroundStyle(.secondary)
                                } else if operation == .networkIsolation {
                                    Text(LocalizedStringKey("Controls proxy listeners outside numeric loopback, including hostnames."))
                                        .isprFont(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer(minLength: 12)
                            Picker(
                                LocalizedStringKey("Decision"),
                                selection: dispositionBinding(for: operation, snapshot: snapshot)
                            ) {
                                ForEach(SecurityDisposition.allCases) { disposition in
                                    Text(LocalizedStringKey(disposition.rawValue.capitalized))
                                        .tag(disposition)
                                }
                            }
                            .labelsHidden()
                            .frame(width: 130)
                            .disabled(operation == .automaticStopAndRecovery)
                        }
                        .padding(.vertical, 3)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .padding(.horizontal, 12)
    }

    private func approvals(_ snapshot: SecurityPolicySnapshot) -> some View {
        Form {
            Section(LocalizedStringKey(approvalEditingID == nil ? "Add administrator approval" : "Edit administrator approval")) {
                Picker(LocalizedStringKey("Operation"), selection: $approvalOperation) {
                    ForEach(SecurityOperation.allCases.filter { $0 != .automaticStopAndRecovery }) { operation in
                        Text(LocalizedStringKey(operation.titleKey)).tag(operation)
                    }
                }

                Toggle(LocalizedStringKey("Apply to every target"), isOn: $approvalAppliesToAllScopes)
                if approvalAppliesToAllScopes {
                    Label(
                        LocalizedStringKey("This approval applies to any target until its expiry."),
                        systemImage: "exclamationmark.triangle"
                    )
                    .isprFont(.callout)
                    .foregroundStyle(.orange)
                } else {
                    TextField(LocalizedStringKey("Target scope"), text: $approvalScope)
                        .textFieldStyle(.roundedBorder)
                        .help(model.localization.text("Example: device.local or codex.read_file"))
                }

                DatePicker(
                    LocalizedStringKey("Approval expiry"),
                    selection: $approvalExpiresAt,
                    displayedComponents: [.date, .hourAndMinute]
                )

                Toggle(LocalizedStringKey("Single use"), isOn: $approvalIsOneShot)

                if approvalExpiresAt <= Date() {
                    Text(LocalizedStringKey("Approval expiry must be in the future."))
                        .isprFont(.callout)
                        .foregroundStyle(.orange)
                }

                if snapshot.disposition(for: approvalOperation) != .ask {
                    Text(LocalizedStringKey("Set this operation to Ask before adding or editing an approval."))
                        .isprFont(.callout)
                        .foregroundStyle(.secondary)
                }

                if !approvalAppliesToAllScopes && approvalScope.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Text(LocalizedStringKey("対象範囲を入力するか「すべての対象に適用」をオンにしてください。"))
                        .isprFont(.callout)
                        .foregroundStyle(.orange)
                }

                HStack {
                    if approvalEditingID != nil {
                        Button(LocalizedStringKey("Cancel edit"), action: resetApprovalEditor)
                            .buttonStyle(.bordered)
                    }
                    Button(LocalizedStringKey(approvalEditingID == nil ? "Add approval" : "Save changes"), action: saveApproval)
                        .isprProminentButton()
                        .disabled(approvalExpiresAt <= Date())
                }
                .disabled(
                    snapshot.disposition(for: approvalOperation) != .ask ||
                        (!approvalAppliesToAllScopes && approvalScope.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                )
            }

            Section(LocalizedStringKey("Existing approvals")) {
                if snapshot.approvals.isEmpty {
                    Text(LocalizedStringKey("No approvals registered"))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(snapshot.approvals) { approval in
                        HStack(alignment: .top, spacing: 16) {
                            VStack(alignment: .leading, spacing: 5) {
                                Text(LocalizedStringKey(approval.operation.titleKey))
                                    .isprFont(.body, weight: .medium)
                                Text(approval.scope)
                                    .isprFont(.callout, design: .monospaced)
                                    .textSelection(.enabled)
                                HStack(spacing: 8) {
                                    Text(LocalizedStringKey(approval.oneShot ? "Single use" : "Reusable"))
                                    Text("·")
                                    Text(LocalizedStringKey(approval.expiresAt > Date() ? "Expires" : "Expired"))
                                    Text(approval.expiresAt, format: .dateTime.year().month().day().hour().minute())
                                }
                                .isprFont(.caption)
                                .foregroundStyle(.secondary)
                            }
                            Spacer()
                            VStack {
                                Button(LocalizedStringKey("Edit")) {
                                    editApproval(approval)
                                }
                                .buttonStyle(.bordered)
                                Button(LocalizedStringKey("Revoke"), role: .destructive) {
                                    revokeApproval(approval.id)
                                }
                                .buttonStyle(.bordered)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .padding(.horizontal, 12)
    }

    private func audit(_ snapshot: SecurityPolicySnapshot) -> some View {
        Form {
            Section(LocalizedStringKey("Policy audit history")) {
                Toggle(
                    LocalizedStringKey("Record policy decisions"),
                    isOn: Binding(
                        get: { self.snapshot?.auditLoggingEnabled ?? true },
                        set: setAuditLogging
                    )
                )
                .disabled(isUpdatingAudit)

                Text(LocalizedStringKey("The log stores policy metadata only, up to 512 events. Packet and request contents are not recorded."))
                    .isprFont(.callout)
                    .foregroundStyle(.secondary)

                Button(LocalizedStringKey("Clear policy audit history"), role: .destructive) {
                    confirmAuditDeletion(.policyHistory)
                }
                .disabled(snapshot.auditEvents.isEmpty || isUpdatingAudit)
            }

            mcpAuditControls(snapshot)

            Section(LocalizedStringKey("Recent events")) {
                if snapshot.auditEvents.isEmpty {
                    Text(LocalizedStringKey("No audit events"))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(Array(snapshot.auditEvents.suffix(100).reversed())) { event in
                        auditEvent(event)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .padding(.horizontal, 12)
    }

    private func mcpAuditControls(_ snapshot: SecurityPolicySnapshot) -> some View {
        let input = mcpRetentionInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let days = Int(input).flatMap { (1...3650).contains($0) ? $0 : nil }
        return Section(LocalizedStringKey("MCP audit history")) {
            LabeledContent(LocalizedStringKey("Automatic MCP cleanup")) {
                if let savedDays = snapshot.mcpAuditRetentionDays {
                    Text(model.localization.format("Keep entries for %@ days", String(savedDays)))
                } else {
                    Text(LocalizedStringKey("Off"))
                }
            }
            TextField(LocalizedStringKey("Retention days (1–3650)"), text: $mcpRetentionInput)
            Text(LocalizedStringKey("Automatic cleanup runs on audit activity, at most once every 24 hours, when the audit policy allows it."))
                .isprFont(.callout)
                .foregroundStyle(.secondary)

            Button(LocalizedStringKey("Save MCP retention period")) {
                guard let days else { return }
                runAuditUpdate {
                    try await model.setMCPAuditRetentionDays(days)
                    return nil
                }
            }
            .disabled(days == nil || days == snapshot.mcpAuditRetentionDays)

            if snapshot.mcpAuditRetentionDays != nil {
                Button(LocalizedStringKey("Turn off automatic MCP cleanup")) {
                    runAuditUpdate {
                        try await model.setMCPAuditRetentionDays(nil)
                        return nil
                    }
                }
            }

            Button(LocalizedStringKey("Remove expired MCP audit entries…"), role: .destructive) {
                guard let days else { return }
                confirmAuditDeletion(.expiredMCPEntries(days))
            }
            .disabled(days == nil)

            Button(LocalizedStringKey("Clear MCP audit history…"), role: .destructive) {
                confirmAuditDeletion(.mcpHistory)
            }
            if let mcpAuditFeedback {
                Text(mcpAuditFeedback)
                    .isprFont(.callout)
                    .foregroundStyle(.secondary)
            }
        }
        .disabled(isUpdatingAudit)
    }

    private func auditEvent(_ event: SecurityPolicyAuditEvent) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack {
                Text(LocalizedStringKey(event.kind.titleKey))
                    .isprFont(.body, weight: .medium)
                Spacer()
                Text(event.timestamp, format: .dateTime.year().month().day().hour().minute().second())
                    .isprFont(.caption, monospacedDigit: true)
                    .foregroundStyle(.secondary)
            }
            HStack(spacing: 8) {
                Text(LocalizedStringKey(event.profile.rawValue.capitalized))
                if let operation = event.operation {
                    Text("·")
                    Text(LocalizedStringKey(operation.titleKey))
                }
                if let outcome = event.outcome {
                    Text("·")
                    Text(LocalizedStringKey(outcome.titleKey))
                }
            }
            .isprFont(.caption)
            .foregroundStyle(.secondary)
            if let scope = event.scope {
                Text(scope)
                    .isprFont(.caption, design: .monospaced)
                    .textSelection(.enabled)
            }
            if let expiry = event.approvalExpiresAt {
                HStack(spacing: 6) {
                    if let oneShot = event.approvalOneShot {
                        Text(LocalizedStringKey(oneShot ? "Single use" : "Reusable"))
                        Text("·")
                    }
                    Text(LocalizedStringKey("Expires"))
                    Text(expiry, format: .dateTime.year().month().day().hour().minute())
                }
                .isprFont(.caption2)
                .foregroundStyle(.secondary)
            }
            if let approvalID = event.approvalID {
                Text(model.localization.format("Approval ID: %@", String(approvalID.prefix(8))))
                    .isprFont(.caption2, design: .monospaced)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 4)
    }

    private func coverageRow(_ title: String, detail: String, connected: Bool?) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: connected == true ? "checkmark.circle.fill" : connected == false ? "minus.circle" : "circle.lefthalf.filled")
                .foregroundStyle(connected == true ? .green : connected == false ? .secondary : .orange)
                .frame(width: 18)
            VStack(alignment: .leading, spacing: 3) {
                Text(LocalizedStringKey(title)).isprFont(.body, weight: .medium)
                Text(LocalizedStringKey(detail)).isprFont(.callout).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 3)
    }

    private func dispositionBinding(
        for operation: SecurityOperation,
        snapshot: SecurityPolicySnapshot
    ) -> Binding<SecurityDisposition> {
        Binding(
            get: { self.snapshot?.disposition(for: operation) ?? snapshot.disposition(for: operation) },
            set: { changeDisposition($0, for: operation) }
        )
    }

    private func changeProfile(_ profile: SecurityProfile) {
        Task {
            do {
                try await model.setSecurityProfile(profile)
                await reload()
            } catch {
                present(error)
                await reload()
            }
        }
    }

    private func changeDisposition(_ disposition: SecurityDisposition, for operation: SecurityOperation) {
        Task {
            do {
                let profile = snapshot?.activeProfile ?? .secure
                try await model.setSecurityDisposition(disposition, for: operation, in: profile)
                await reload()
            } catch {
                present(error)
                await reload()
            }
        }
    }

    private func saveApproval() {
        Task {
            do {
                let scope = approvalAppliesToAllScopes ? "*" : approvalScope.trimmingCharacters(in: .whitespacesAndNewlines)
                if let approvalEditingID {
                    _ = try await model.updateSecurityApproval(
                        id: approvalEditingID,
                        for: approvalOperation,
                        scope: scope,
                        expiresAt: approvalExpiresAt,
                        oneShot: approvalIsOneShot
                    )
                } else {
                    _ = try await model.grantSecurityApproval(
                        for: approvalOperation,
                        scope: scope,
                        expiresAt: approvalExpiresAt,
                        oneShot: approvalIsOneShot
                    )
                }
                resetApprovalEditor()
                await reload()
            } catch {
                present(error)
                await reload()
            }
        }
    }

    private func editApproval(_ approval: SecurityPolicyApproval) {
        approvalEditingID = approval.id
        approvalOperation = approval.operation
        approvalAppliesToAllScopes = approval.scope == "*"
        approvalScope = approval.scope == "*" ? "" : approval.scope
        approvalIsOneShot = approval.oneShot
        approvalExpiresAt = approval.expiresAt
    }

    private func resetApprovalEditor() {
        approvalEditingID = nil
        approvalOperation = .activeScan
        approvalScope = ""
        approvalAppliesToAllScopes = false
        approvalIsOneShot = true
        approvalExpiresAt = Date().addingTimeInterval(15 * 60)
    }

    private func revokeApproval(_ id: String) {
        Task {
            do {
                try await model.revokeSecurityApproval(id: id)
                await reload()
            } catch {
                present(error)
                await reload()
            }
        }
    }

    private func setAuditLogging(_ enabled: Bool) {
        Task {
            do {
                try await model.setSecurityAuditLoggingEnabled(enabled)
                await reload()
            } catch {
                present(error)
                await reload()
            }
        }
    }

    private func confirmAuditDeletion(_ deletion: AuditDeletion) {
        auditDeletion = deletion
        isConfirmingAuditClear = true
    }

    private func deleteAuditEntries(_ deletion: AuditDeletion) {
        runAuditUpdate {
            switch deletion {
            case .policyHistory:
                try await model.clearSecurityAuditLog()
                return nil
            case .mcpHistory:
                try await model.clearMCPAuditHistory()
                return model.localization.text("MCP audit history cleared.")
            case .expiredMCPEntries(let days):
                let removed = try await model.pruneMCPAuditHistory(retentionDays: days)
                return model.localization.format("MCP audit entries removed: %@", String(removed))
            }
        }
    }

    private func copyEncryptedDatabase() {
        isCopyingDatabase = true
        databaseCopyFeedback = nil
        Task {
            defer { isCopyingDatabase = false }
            do {
                if let count = try await model.copyEncryptedFlowDatabase() {
                    databaseCopyFeedback = model.localization.format("Encrypted copy saved with %@ HTTP flows.", String(count))
                }
            } catch {
                present(error)
            }
            await reload()
        }
    }

    private func updateDatabaseSelection(clear: Bool) {
        isChangingDatabaseSelection = true
        Task {
            defer { isChangingDatabaseSelection = false }
            do {
                if clear {
                    try await model.saveEncryptedFlowDatabaseSelection(at: nil)
                } else {
                    _ = try await model.chooseEncryptedFlowDatabase()
                }
            } catch {
                present(error)
            }
            await reload()
        }
    }

    private func runAuditUpdate(_ update: @escaping @MainActor () async throws -> String?) {
        guard !isUpdatingAudit else { return }
        isUpdatingAudit = true
        mcpAuditFeedback = nil
        Task {
            defer { isUpdatingAudit = false }
            do {
                mcpAuditFeedback = try await update()
            } catch {
                present(error)
            }
            await reload()
        }
    }

    private func applyPendingPrefillIfNeeded() {
        guard let prefill = model.pendingSecuritySettingsPrefill else { return }
        page = .approvals
        approvalEditingID = nil
        approvalOperation = prefill.operation
        approvalScope = prefill.scope
        approvalAppliesToAllScopes = false
        approvalExpiresAt = Date().addingTimeInterval(15 * 60)
        model.pendingSecuritySettingsPrefill = nil
    }

    private func reload() async {
        let policy = await model.securityPolicySnapshot()
        if snapshot?.mcpAuditRetentionDays != policy.mcpAuditRetentionDays {
            mcpRetentionInput = policy.mcpAuditRetentionDays.map(String.init) ?? ""
        }
        snapshot = policy
    }

    private func present(_ error: Error) {
        guard let policyError = error as? SecurityPolicyError else {
            errorMessage = model.localization.format("Security action failed: %@", error.localizedDescription)
            return
        }
        switch policyError {
        case .administratorAuthorizationRequired:
            errorMessage = model.localization.text("Administrator authorization is required to change security policy.")
        case .approvalRequired(let operation, let scope):
            errorMessage = model.localization.format("Approval is required for %@ in scope %@.", model.localization.text(operation.titleKey), scope)
        case .operationDenied(let operation, let scope):
            errorMessage = model.localization.format("%@ is denied for scope %@.", model.localization.text(operation.titleKey), scope)
        case .invalidApprovalScope:
            errorMessage = model.localization.text("Approval scope is invalid.")
        case .invalidApprovalExpiry:
            errorMessage = model.localization.text("Approval expiry must be in the future.")
        case .approvalOnlyForAskPolicy:
            errorMessage = model.localization.text("Approvals can only be created for Ask rules.")
        case .approvalNotFound:
            errorMessage = model.localization.text("This approval was changed elsewhere. Refresh the list and try again.")
        case .configurationUnreadable:
            errorMessage = model.localization.text("Security policy could not be read.")
        case .persistenceFailed:
            errorMessage = model.localization.text("Security policy could not be saved. Review macOS permissions and available storage.")
        }
    }
}

private enum AuditDeletion {
    case policyHistory
    case mcpHistory
    case expiredMCPEntries(Int)

    var titleKey: String {
        switch self {
        case .policyHistory: "Clear policy audit history?"
        case .mcpHistory: "Clear MCP audit history?"
        case .expiredMCPEntries: "Remove expired MCP audit entries?"
        }
    }

    var buttonKey: String {
        switch self {
        case .policyHistory: "Clear policy audit history"
        case .mcpHistory: "Clear MCP audit history"
        case .expiredMCPEntries: "Remove expired MCP audit entries"
        }
    }

    func confirmationMessage(using localization: Localization) -> String {
        switch self {
        case .policyHistory:
            localization.text("A record of this deletion will be retained.")
        case .mcpHistory:
            localization.text("All MCP audit entries in the shared log will be removed. Policy audit history will be kept.")
        case .expiredMCPEntries(let days):
            localization.format("MCP audit entries older than %@ days will be removed.", String(days))
        }
    }
}

private enum SecuritySettingsPage: String, CaseIterable, Identifiable {
    case overview, rules, approvals, audit
    var id: String { rawValue }
    var titleKey: String { rawValue.capitalized }
}

private enum SecurityRuleGroup: String, CaseIterable, Identifiable {
    case accessAndNetwork, captureAndData, integrations, auditAndRecovery
    var id: String { rawValue }

    var titleKey: String {
        switch self {
        case .accessAndNetwork: "Access & network"
        case .captureAndData: "Capture & data"
        case .integrations: "AI, MCP & testing tools"
        case .auditAndRecovery: "Audit & recovery"
        }
    }

    var operations: [SecurityOperation] {
        switch self {
        case .accessAndNetwork:
            [.authenticateAndAuthorize, .selectNetworkInterface, .networkConfiguration, .networkSharing,
             .installPrivilegedHelper, .usePrivilegedHelper]
        case .captureAndData:
            [.packetCapture, .trafficAnalysis, .tlsDecryption, .manageCertificates, .configureFlowStorage,
             .exportTrafficData, .deleteTrafficData, .generateTestEvidence]
        case .integrations:
            [.cloudAITransmission, .localLLMUse, .mcpServerAccess, .externalMCPCall, .activeScan]
        case .auditAndRecovery:
            [.manageAuditLog, .networkIsolation, .approveOperation, .automaticStopAndRecovery]
        }
    }
}

private extension SecurityProfile {
    var descriptionKey: String {
        switch self {
        case .secure: "Secure profile description"
        case .testing: "Testing profile description"
        case .custom: "Custom profile description"
        }
    }
}

private extension SecurityOperation {
    var titleKey: String {
        switch self {
        case .authenticateAndAuthorize: "Authentication and authorization"
        case .selectNetworkInterface: "Select network interface"
        case .networkConfiguration: "Change network configuration"
        case .networkSharing: "Start or maintain network sharing"
        case .installPrivilegedHelper: "Install privileged helper"
        case .usePrivilegedHelper: "Use registered privileged helper"
        case .packetCapture: "Capture packets"
        case .trafficAnalysis: "Analyze traffic"
        case .tlsDecryption: "Decrypt TLS traffic"
        case .manageCertificates: "Manage certificates"
        case .configureFlowStorage: "Configure encrypted flow storage"
        case .exportTrafficData: "Export traffic data"
        case .deleteTrafficData: "Delete traffic data"
        case .manageAuditLog: "Manage audit log"
        case .generateTestEvidence: "Generate test evidence"
        case .networkIsolation: "Network isolation"
        case .cloudAITransmission: "Send data to cloud AI"
        case .localLLMUse: "Use local language model"
        case .mcpServerAccess: "MCP server access"
        case .externalMCPCall: "Call external MCP tools"
        case .activeScan: "Active scanning"
        case .approveOperation: "Approve an operation"
        case .automaticStopAndRecovery: "Automatic stop and recovery"
        }
    }

    var coverage: (titleKey: String, symbol: String, color: Color) {
        switch self {
        case .packetCapture, .tlsDecryption, .cloudAITransmission, .localLLMUse,
             .mcpServerAccess, .externalMCPCall, .activeScan, .usePrivilegedHelper, .configureFlowStorage, .approveOperation:
            ("Enforced in this build", "checkmark.circle", .green)
        case .networkSharing, .manageCertificates, .exportTrafficData, .deleteTrafficData, .manageAuditLog,
             .trafficAnalysis, .networkConfiguration, .generateTestEvidence, .networkIsolation, .installPrivilegedHelper, .selectNetworkInterface, .authenticateAndAuthorize:
            ("Partially enforced", "circle.lefthalf.filled", .orange)
        case .automaticStopAndRecovery:
            ("Emergency stop stays available", "checkmark.circle", .green)
        }
    }
}

private extension SecurityPolicyAuditKind {
    var titleKey: String {
        switch self {
        case .operationEvaluated: "Operation evaluated"
        case .profileChanged: "Profile changed"
        case .ruleChanged: "Rule changed"
        case .approvalGranted: "Approval added"
        case .approvalRevoked: "Approval revoked"
        case .auditLoggingChanged: "Audit recording changed"
        case .auditLogCleared: "Audit history cleared"
        }
    }
}

private extension SecurityPolicyAuditOutcome {
    var titleKey: String {
        switch self {
        case .allowed: "Allowed"
        case .approvalRequired: "Approval required"
        case .denied: "Denied"
        }
    }
}

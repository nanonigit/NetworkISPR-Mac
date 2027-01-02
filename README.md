# NetworkISPR Mac

[日本語](README.ja.md)

<img src="Resources/Branding/NetworkISPR-Icon.png" width="128" alt="NetworkISPR Mac app icon">

A native macOS app for portable network inspection and security testing using a MacBook and an iPhone USB uplink. Built with Swift/SwiftUI; it does not use a browser or Electron runtime.

## Screenshots

Captured from the isolated verification build with no personal data or real captured traffic.

| Advanced Mode (Dark) | Simple Mode (Light) |
| --- | --- |
| ![NetworkISPR Mac Advanced Dashboard (Dark)](Docs/Screenshots/dashboard-advanced-en.png) | ![NetworkISPR Mac Simple Dashboard (Light)](Docs/Screenshots/dashboard-simple-en.png) |

## Product goal

Complete Phases 0–7 as a native app built locally for personal use on a MacBook Air M2 / 16 GB, macOS 14 or later. Phase 1 Gateway/Capture is an intermediate milestone. The authoritative acceptance criteria are [G01–G27](Docs/GOAL.md).

Target topology, not yet verified end to end:

```text
Authorized test device → Mac Wi-Fi AP → Mac DHCP/NAT and analysis → iPhone USB → Internet
```

The three use cases are IoT black-box investigation, AI-assisted development/security analysis with source-code correlation, and a portable independent test network. Later phases include HTTP/HTTPS inspection, traffic editing, security tools, cloud/local AI, per-device behavior learning/anomaly candidates, and both MCP Server and Client.

## Current development build

- **Phase 1 (Gateway/Capture foundation)**: Read-only interface discovery, four-step setup guidance, explicit USB candidate selection, IPv4 HTTPS test with results tied to the selected USB uplink, accessible directly from Dashboard → Gateway Only, classic PCAP import/export/rotation (32 MiB files, 256 MiB session cap), packaged privileged helper binary & XPC/signature verification, and live JP/EN/system-language switching.
- **Phase 2 (SQLite + mitmproxy + HAR/CA)**: Thread-safe SQLite flow store (WAL, search/filter, retention pruning, size cap), HAR 1.2 import/export with default secret masking, isolated CA certificate inspection/export, `mitmdump` bridge addon & **HTTP Flows** view (verified live against local HTTP server with `mitmproxy 12.3.1`).
- **Phase 3 (Traffic Manipulation)**: **Sequence / Structure** tree switcher, priority-ordered **Rewrite**, **Map Local**, **Map Remote** (with self-loop & max-hop prevention), **Breakpoints**, and **Throttling** presets in **Traffic Rules**.
  - Under Traffic Rules → Breakpoints, select Request, Response or Both. Edit headers, UTF-8 text (up to 256 KiB on input) and response status, resume unchanged or abort. Disabling the rule or reaching its timeout (default 60 seconds) resumes without pending edits.
  - Map Local takes precedence over Map Remote. Rewrite runs in ascending priority order before the breakpoint. Use Host and Path to scope throttling. Blank filters match all flows. Delay is simulated per buffered message using its size and configured rate.
- **Phase 4 (Security Tools)**: **Repeater** (with history), **Intruder** (approved host scope, request cap, RPS limit, emergency stop), **Decoder** (URL/Base64/Hex/HTML/SHA-256/JWT), **Comparer** (line diff), **Site Map**, and **Passive Scanner** (evidence Flow IDs).
  - Load saved HTTP flows into Repeater or Comparer. Open an original flow from Site Map or a saved passive finding. The latest 200 replay receipts retain time, method and status in the selected database. Full replay details are session-only. Clearing all flows also clears receipts and findings. Flow-only encrypted copies exclude tool records. Intruder live acceptance remains pending.
  - Dashboard HTTP totals use all matching saved rows, independent of the list limit. Live rates sample one Mac interface, including unrelated traffic. Packet charts use the labelled preview. Advanced mode adds movable charts and extra KPIs. Change the link interval in the pinned menu. AI estimates cover up to 200 analyses this session. Device and active-service acceptance is pending.
- **Phase 5 & G20 (AI + Per-Device Baseline)**: 4 Cloud providers (OpenAI, Anthropic, Gemini, OpenAI-compatible) + 4 Local providers (Ollama, LM Studio, MLX, llama.cpp), Keychain API key storage, explicit Cloud send approval & secret masking (masked provider prompts omit raw passive evidence while retaining Flow IDs), per-device normal-traffic baseline learning (explicit insufficient-data warnings, no silent mutation) & anomaly candidates, plus bilingual evidence-linked reports in **AI & Baseline**. Explicit retraining preserves earlier profiles. Device baselines learn from the latest supplied device traffic window (30 minutes by default) and compare only later traffic. Frequency increases are reported as candidates with a flow ID. The app and MCP select matching device traffic from storage before applying their 500-flow limit and flag incomplete samples. Both evaluate the shared traffic analysis policy before comparing stored traffic and use metadata and byte counts without opening saved bodies.
  G20 compares consecutive profiles for the same client. Follow a Flow ID to inspect evidence or request a local-only explanation. Synthetic Mac trials passed. Field accuracy remains unverified.
- G12 • Select a saved device baseline and an interval after training. Generate Japanese or English Markdown and follow candidate Flow IDs. Optional local AI sees only IDs and change types. Save replaces the latest local plaintext JSON snapshot, subject to export policy.
- Encrypted flow copies preserve replay receipts and saved findings. Masked HAR and cURL exports also cover session headers and quoted credentials. PCAP and separate report files remain outside database encryption.
- The app and MCP use the encrypted flow database selected for the next launch. Streaming was verified with Ollama and llama.cpp. Live LM Studio and MLX checks are pending.
- The development build streams AI report drafts from OpenAI, OpenAI-compatible endpoints, Anthropic and Gemini. Loopback HTTP tests verified incremental delivery with synthetic responses and cancellation on the OpenAI path. Live provider checks are pending.
- Local AI reports are rejected when the provider signals an output length limit. The optional client token limit is unset by default.
- AI analysis separates the question from observations and includes up to 20 Flow IDs with available HTTP statuses and a count of omitted flows. The sample excludes paths and bodies.
- **Phase 6 (MCP Server/Client + Agent)**: JSON-RPC 2.0 `stdio` MCP Server (strict `stdout`/`stderr` separation, prompt-injection output separation, redacted URL metadata and passive finding summaries, read-only tool schemas and ping verified with the official Python SDK, per-Flow-ID one-shot/TTL unmask approvals, Read-Only/Active boundary, JSONL audit log) and External MCP Client allowlist and approvals scoped to the server configuration and tool in **MCP & Agent**.
- **Phase 7 (Active Scanner + Proxy Fault Simulation + QUIC)**: Default-disabled **Active Scanner** (approved scope only, no auto-redirect following, rate/request limits, emergency stop), scoped proxy-layer **Fault Simulation** (latency jitter, synthetic HTTP 502, flow termination) with instant Off kill-switch, and QUIC v1/v2 header inspection & capability matrix.
  - In Traffic Rules → Fault & QUIC, set a host and path, choose a mode and probability, then save. Disable all faults now resets the simulation settings, including the target.
  - Search the packet list for `QUIC` or `Initial` to find UDP packets with candidate v1/v2 long headers. Details include packet type and connection ID lengths. A match does not establish HTTP/3 use or decrypt any payload.
  - To test both versions locally, set `NETWORKISPR_QUIC_PYTHON` to an absolute Python path with aioquic (tested with 1.2.0) and run `bash Scripts/test-isolated.sh --filter testLoopbackQUICDatagramsThroughPCAP`. The test wraps endpoint datagrams in synthetic IP/UDP headers. It does not capture other applications.
  - Proxy latency simulation lets unrelated requests proceed. Emergency Off releases pending simulated delays when the updated rule is read. A synthetic HTTP 502 or terminated flow does not establish packet loss or a TCP reset on the wire.
- **UI, Appearance & Accessibility**: **Simple** (guided 3-choice Easy Check mode) and **Advanced** (draggable/resizable/lockable dashboard blocks & Swift Charts with independent layout persistence), Light/Dark/System appearance sync, live global font scaling (80%–140% with presets, custom slider, live preview in Settings `⌘,`, and `⌘+` / `⌘-` / `⌘0` shortcuts), native waveform icon & sidebar product header, and instant Japanese/English/System language switching.
- **B8 Security Policy Foundation (G23–G27, in progress)**: Secure/Testing/Custom profiles, Allow/Ask/Deny, and a JP/EN Security Settings screen for Overview, Rules, Approvals, and Audit. Administrators can switch/edit profiles and rules; add, edit, and revoke scoped approvals with an explicit expiry and single-use/reusable behavior; and control metadata-only policy audit recording. Policy edits request macOS administrator authorization. Shared enforcement covers selected-interface capture, offline PCAP and HAR import (HAR records are appended with new local IDs), TLS decryption in both proxy modes, transparent network sharing, first-time CA generation, USB HTTPS verification (requiring both evidence generation and permission for the selected interface), Repeater/Intruder, Active Scanner, AI, MCP, HTTP Flow deletion and expiry pruning, automatic PCAP ring-buffer deletion, HAR export, and CA certificate export. Grouped prerequisites are evaluated together, so Ask/Deny starts nothing and preserves earlier one-shot approvals. Secure Mode denies test-evidence generation until an administrator allows it. The offline audit scope omits local filenames and paths. Ask/Deny preserves expired Flow rows and PCAPs. Under Ask, masked and unmasked HAR export use distinct approval scopes (`HAR export` and `unmasked HAR export`). Masked HAR export redacts recognized query secrets, removes URL credentials and fragments, and replaces non-UTF-8 bodies and WebSocket payload previews with redaction markers. Proxy startup checks Change network configuration using the scope `proxy regular 127.0.0.1:8080` (replace mode, host and port as needed). Deny also stops a running listener. OS network configuration, helper, isolation, retention scheduling/configuration, encryption at rest, and several data controls still need connection. A Secure network rule saved after macOS administrator authorization in English persisted after a Japanese restart. Testing and Custom also persisted across restarts with independent rules. Adding, editing and revoking a single-use approval was verified on macOS against the audit history. Non-admin rejection remains unverified. Standard Debug builds use user-writable JSON. Release and `bash Scripts/build-app.sh --protected-policy` use a separate XPC endpoint on the existing helper. The protected build requires matching Apple signatures, registered service and [explicit policy migration](Docs/IMPLEMENTATION_PLAN.md#b8-sec-01-保護版の移行復旧). Ad hoc builds can test refusal only. Signed deployment remains unverified.
- For MCP server access, use `list_flows:*` for the list and `get_flow_summary:<flow_id>` for one summary. The `request_active_action:*` gate also checks MCP access. Revoking a grant affects the next call in an open session.
- The native MCP verification console checks **Authentication and authorization** before opening the flow database. Allow permits entry, Ask accepts a single approval or an existing grant scoped to `MCP verification console`, and Deny blocks entry. Server and tool rules still apply.
- In **MCP & Agent → External MCP client**, enter the executable’s absolute path, optional launch arguments (JSON array of strings), environment variables and API keys (JSON object of strings), and comma-separated tool names. The app stores launch values in Keychain. Enable the registration and choose **Test connection** to initialize stdio and list tools. Select an allowed tool, enter a JSON object and choose **Run tool**. Ask checks connection and tool access separately. Cancel or disconnect to end the process. Requests time out after 20 seconds. During a request, Deny, a changed registration or an unreadable policy closes the connection and suppresses the response. This cannot undo actions already taken by a server.
- The MCP tool switches in **MCP & Agent** require administrator authorization and apply across profiles to the app and the same user’s stdio server on the next call. Unreadable settings block both groups. The approval-only gate now reports `approval_granted` in place of `approved_and_executed`. It runs no action.
- Set **Approve an operation** to Deny to freeze new grants and edits. Existing approvals remain valid within their scope and lifetime. Administrators can still revoke them. Ask uses the explicit administrator action, and Allow still requires administrator authorization. Issuing a temporary MCP unmask or tool approval also requires administrator authorization. Revoke All cancels pending session grants.
- **Registered privileged helper (B8)**. Before the Mac app uses a registered helper for packet capture, it checks **Use registered privileged helper** in Security Settings along with the capture rules for the selected interface. The default is Ask, and administrators can configure Allow, Ask, or Deny. macOS registration and code signature checks still apply.
- Security Settings → Overview shows the app policy, signature check and macOS helper status. On a signed build, confirm registration while capture is stopped. Ask uses `NetworkISPR helper registration`. If macOS requires approval, open Login Items and refresh the status.
- **Traffic Rules policy gate (B8 slice)**: Rule saves from the app and proxy service pass through the shared `trafficAnalysis` policy with a fixed audit scope; Ask/Deny leaves the prior file intact. Rule files use a 0700 directory and 0600 file. The fault-simulation emergency disable is evaluated under `automaticStopAndRecovery`, separately from the analysis setting; it preserves unreadable rule data and stops a running proxy if the disable cannot be persisted safely.
- Device behavior baselines use the same `trafficAnalysis` policy before save or deletion, preserve prior/corrupt data on Ask/Deny or decode failure, and use the same 0700/0600 storage protection.
- New device baselines flag long gaps between HTTP flows as insufficient evidence. Idle time and missed observations cannot be distinguished from timestamps alone.

For audit settings and history deletion, failed administrator authentication preserves one-time approval. NetworkISPR checks the policy again after authentication and stops if the rule changed to Deny.

In Security Settings → Audit, administrators can set the MCP retention period, remove expired MCP entries, or clear the MCP history. MCP audit history refreshes from the shared log, including entries appended by the bundled stdio server. It reads recent entries from the last 4 MiB. The bundled CLI can clear the default MCP audit history with `--clear-mcp-audit --confirm`. This requires macOS administrator authorization and permission for `manageAuditLog` under the `MCP audit history` scope. Use `--prune-mcp-audit DAYS --confirm` with 1–3650 days to remove expired entries while keeping newer entries. Pruning requires administrator authorization and the separate `MCP audit retention` scope. Use `--mcp-audit-retention DAYS --confirm` to enable automatic cleanup for the default log, or `--mcp-audit-retention off --confirm` to disable it. Changing automatic cleanup requires administrator authorization and the `MCP audit retention configuration` scope. Automatic cleanup is off by default. With the policy set to Allow, appending to the default log triggers maintenance at most once every 24 hours.

Dashboard → Intercept and HTTP Flows share the same proxy start and stop controls. Regular mode uses a proxy configured on an authorized test device. Transparent mode requires a separately configured forwarding route. To reproduce the loopback HTTP/HTTPS/WebSocket, masked HAR and policy-triggered shutdown smoke test, set `NETWORKISPR_SMOKE_MITMDUMP` to the installed mitmdump path and run `swift test --filter ProxyLoopbackSmokeTests`. Set `NETWORKISPR_SMOKE_NODE` to a Node.js executable to include an HTTP/2-only TLS origin. The test uses a temporary CA, policy file, and SQLite database.

HTTP Flows → Flow retention lets you preview the cutoff and count for a chosen retention period before confirming deletion. If the expired count changes, the app asks for a new preview. Administrators can save retention days for the selected database and enable automatic cleanup. Cleanup is off by default. When the deletion policy permits it, incoming HTTP flows trigger cleanup at most once every 24 hours.

In **AI & Baseline**, the Mac app displays Ollama responses from a loopback server as text arrives. Stopping or losing the connection discards the draft and restores any previous completed report. Other providers and non-loopback endpoints return the response when complete.

The Ollama smoke test lists installed models, streams a short answer, and checks whether English and Japanese reports cite the expected flow ID from synthetic traffic. It uses a local-only server and measures time to first report text and completion. Set `NETWORKISPR_SMOKE_OLLAMA_PORT` to its loopback port and run `swift test --filter testInstalledOllamaListsAndRunsQuantizedModel`. The test uses `qwen3:4b` by default and can take several minutes.

AI requests do not follow redirects. Automatic retries are limited to connection setup failures and HTTP 429 or 503. The security policy is checked again before each retry. A timeout or cancellation ends the request. The AI analysis screen includes a Stop control while it waits for the response.

### Honest status & remaining verification (Batch B8)
Core API: Start live capture through `CaptureService.start(interface:directory:authorized:)`. Direct backend starts and helper request handling are no longer public.

Current milestone progress (tracked in [Feature Completion Matrix](Docs/FEATURE_COMPLETION_MATRIX.md) and [UAT-A](Docs/UAT_A.md)):
- **Feature Completion**: **61.4% (27 / 44 weighted points)** — 11 / 27 mandatory goals (`G01–G27`) verified, including `G01`, `G07`, `G12`, `G13`, `G14`, `G18`, `G21`, `G23`, `G24`, `G25`, and `G26`.
- **B8 Security Policy**: **90% (9 / 10 points)**; **UAT-A.4** developer verification **69 / 70** passed (`G13` verified).
- **Product Readiness**: **12.5% (1 / 8 items)** — local M2 native build and launch verified; hardware E2E (`BLK-02`/`BLK-04`), clean-Mac personal install/recovery (`BLK-03`), and 8-hour M2 endurance (`TD-04`) remain open.
- **Automated Tests**: Verified via `bash Scripts/test-isolated.sh --quiet` (confirms isolated storage and unchanged personal data fingerprints before and after running the SwiftPM test suite).

SQLite traffic storage restricts file access to the owner. Writes that exceed the database page budget roll back without evicting saved flows. Temporary WAL usage can increase total disk consumption. The storage API supports encrypted headers, bodies, WebSocket previews, and URL query strings and fragments in protected databases. Path search uses the path without its query or fragment. Protected databases also encrypt notes, tags, HTTP reason phrases and TLS details on new writes and updates (schema 4). Schema upgrades leave existing plaintext intact. Use matching app and MCP builds. Older writers cannot update protected flows. A managed storage API can keep keys in the macOS data protection keychain. The storage API can copy existing data to a separate encrypted database while retaining the original. For signed builds configured with a shared entitlement, the app and MCP CLI can select the same encrypted database via launch settings. Key sharing between signed binaries remains unverified. See the [Feature Completion Matrix](Docs/FEATURE_COMPLETION_MATRIX.md) for acceptance evidence and remaining implementation, including Gateway Only and Intercept startup from the dashboard, traffic baseline comparisons, and encryption of sensitive stored data. The app and MCP command line tool use the shared audit recording setting and report write failures. Hardware and distribution checks also remain.
- Personal builds require no Apple Developer Program membership, Developer ID certificate, private key or notarization. The privileged helper and protected XPC policy service are unavailable in this build. See the personal database instructions below.

**Experimental personal protection** — `bash Scripts/build-app.sh --personal-protected` produces a separate hardened bundle and three pinned code hashes. Administrator installation and macOS helper approval are separate steps. See [installation and limitations](Docs/HELPER_TRUST.md). Setup checks policy before opening System Settings or reading USB IPv4, Wi-Fi AP and bridge status. Verify DHCP and NAT from a downstream device.

**Capture one device.** In Packet Capture, choose the downstream interface and enter the device’s current IPv4 address. Leaving it blank includes all devices. A specified address limits libpcap to IPv4 traffic to or from that address. Verify the lease before capture. An address can be reassigned. Update the helper together with the app.
- Protected policy recovery preserves settings with a newer schema version. Open them with a compatible helper.
- `BLK-02`: End-to-end live hardware verification (`Authorized test device → Mac Wi-Fi AP → iPhone USB`, IPv6 bypass & DoH/DoT checks) is pending.
- `BLK-04`: Local `mitmdump` smoke tests cover HTTP/Rewrite, HTTPS decryption, WebSocket capture, and CA generation. Testing HTTPS/WebSocket from an authorized device through the Mac Wi-Fi AP remains.
- See [Technical Debt & Blocker Backlog](Docs/TECHNICAL_DEBT_BACKLOG.md) for B8 security exit criteria (`SEC-01`–`SEC-02`), deferred polish, and M2 endurance tests (`TD-01`–`TD-10`). OpenVPN is not required and is not scheduled for integration.

## Build and launch

Install Xcode, then run:

```sh
bash Scripts/build-app.sh --personal
open 'build/Apps.noindex/Personal/NetworkISPR Mac.app'
swift test --enable-code-coverage
```

Use the packaged .app for language and icon verification. Running the SwiftPM executable directly can leave some fixed UI labels untranslated because main-bundle resources differ. The build uses ad hoc signatures for development; this is not a notarized release. Bundling the helper does not install or enable it.

The app targets Apple Silicon and macOS 14+. Docker and VPN clients are not required. Host network changes, helper installation, and CA trust changes require explicit approval; only authorized test devices are in scope.

## Documentation

Most project specifications are currently in Japanese. The user guides and selected design decisions have English/Japanese versions.

- [User guide — English](Docs/USER_GUIDE.en.md) / [日本語](Docs/USER_GUIDE.md)
- [Goals and acceptance criteria](Docs/GOAL.md)
- [Original user specification](Docs/MASTER_PROMPT.md)
- [Requirements](Docs/REQUIREMENTS.md), [architecture](Docs/ARCHITECTURE.md), [implementation plan](Docs/IMPLEMENTATION_PLAN.md)
- [Security policy](Docs/SECURITY.md), [test plan](Docs/TEST_PLAN.md), [verification results](Docs/TEST_RESULTS.md)
- [Environment evidence](Docs/PHASE0_EVIDENCE.md), [approved local changes](Docs/LOCAL_ENVIRONMENT_CHANGES.md)
- [USB verification](Docs/UPLINK_VERIFICATION.md), [helper trust](Docs/HELPER_TRUST.md), [capture service](Docs/HELPER_CAPTURE.md), [helper client](Docs/HELPER_CLIENT.md)
- [Behavior learning](Docs/BEHAVIOR_BASELINE.md) / [日本語](Docs/BEHAVIOR_BASELINE.ja.md)
- [VPN decision — English](Docs/DECISIONS/0001-vpn-ingress.md) / [日本語](Docs/DECISIONS/0001-vpn-ingress.ja.md)
- [UI research](Docs/UI_DESIGN.md), [app icon](Docs/APP_ICON.md)

README.md and README.ja.md are maintained together as part of the development rules.

### Encrypted database selection and migration

**Personal build**. An isolated personal build verified key access in both directions with synthetic data, including selection in Security Settings and reopening after restart. If no default keychain is available, cancel and keep the original database. Do not reset the keychain. In Security Settings → Overview, save an encrypted copy, choose the copy and restart the app and MCP. Leave both database environment overrides unset. Only the protected flow fields are encrypted. The source stays unchanged. Keys use the local macOS login keychain. macOS may request access for the app or MCP when opening a copy created by the other process, or after a rebuild. Check the requesting app and item before granting one-time access. Keep the original until both processes can read the copy. Losing the key prevents reopening it.
If permission to switch databases is revoked during key validation, the previous selection stays in effect.

A signed build whose app and MCP bundle are both provisioned and entitled to the same data protection Keychain access group accepts these launch variables. The packaged MCP executable is at `Contents/Helpers/NetworkISPRMCP.app/Contents/MacOS/NetworkISPRMCP` inside the Mac app. The existing `Contents/MacOS/NetworkISPRMCP` path points to it. The MCP bundle has its own identifier, `com.nanonigit.NetworkISPRMac.MCP`, for its provisioning profile.

- `NETWORKISPR_FLOW_DB` selects the database. Use the same absolute path for both processes.
- `NETWORKISPR_FLOW_KEYCHAIN_GROUP` selects the authorized group. With it set, normal startup rejects a plaintext database.

The same copy command and settings action can read a selected encrypted database with its original key. The copy operation opens the source read-only and creates a separate key for the new file. It does not switch the active database.

For a legacy database, stop capture and set both variables with `NETWORKISPR_FLOW_DB` pointing to the existing database. In the Mac app, open **Security Settings → Overview → Encrypted flow database** and save the copy to a new file. The CLI alternative is `NetworkISPRMCP --copy-to-encrypted /absolute/new.sqlite`. Both use the export policy scope `encrypted flow database copy`. If the copy fails before the new file is in place, NetworkISPR removes the key created for that copy and reports any cleanup error. To switch after a successful copy, relaunch both processes with `NETWORKISPR_FLOW_DB` pointing to the new file. The original database stays at its original path. The development build lacks the shared Keychain entitlement required for a successful copy.

With `NETWORKISPR_FLOW_DB` unset, administrators can choose or clear an existing encrypted database in the same settings section. This requires macOS administrator authentication and the **Configure encrypted flow storage** policy with scope `encrypted flow database selection`. The Mac app and MCP use the saved selection on their next launch. A missing database or key stops the selected database from opening. An explicit `NETWORKISPR_FLOW_DB` takes precedence.

### HAR and cURL export

Masked HAR files retain HTTP status codes and TLS states but omit reason phrases and failure or passthrough details. MIME fields use the filtered headers. Masked HAR and cURL exports also filter URL headers and hide Link and Refresh values. Review free text and unknown query parameters before sharing.

The HTTP Flows screen uses the same masking switch for HAR files and cURL copies. With masking enabled, both redact recognized sensitive query values and remove URL credentials and fragments. Copying cURL checks the **Export traffic data** policy before writing to the clipboard. Under Ask, use `cURL export` for masked copies or `unmasked cURL export` for unmasked copies.

Under Ask, copying an analysis report uses scope `traffic report copy`. The MCP `get_flow_body` tool uses `MCP body export` for masked output and `unmasked MCP body export` for unmasked output. Unmasked MCP output also requires the existing per-session, per-flow approval.

CA export writes exactly one verified public X.509 certificate in PEM format. It rejects files containing other data, such as a private key, and protects the proxy configuration directory from being used as an export destination. Under Ask, use the **Manage certificates** policy with scope `CA certificate export`.

Proxy startup uses a dedicated CA directory with mode 0700 and owner-only access to its PEM and PKCS #12 private key files. It rejects linked CA files. If the key file appears or disappears during approval, startup stops and the next attempt reevaluates authorization.

With the proxy stopped, **CA Certificate → Archive current CA** moves its active CA files to a private archive inside the proxy configuration directory. Under Ask, approve scope `CA certificate archive`. The next proxy start applies the separate `CA certificate generation` scope. Update trust on authorized test devices before using the new certificate. If an archive is interrupted, startup is blocked while `.ca-archive-in-progress` exists. That file identifies the archive whose contents an administrator should review and reconcile before clearing the marker.

With the proxy stopped and no current CA, choose **Restore CA…** and select a `ca-archive-<UUID>` folder directly inside the proxy configuration folder. Ask uses `CA certificate restore`. Restoration moves the CA files back and removes the folder if empty. Archive any replacement CA first. Device trust settings are managed separately.

### Passive analysis permissions

The Mac app and MCP use **Analyze traffic** with scope `passive HTTP flow analysis` for passive analysis of stored HTTP flows. This also applies to the app's offline and AI reports. MCP still evaluates its server access rule, and AI providers still apply the configured transmission policy. The HTTP proxy checks the analysis rule for its configured listen address before startup.

Remote AI requests, retries and model discovery also check network isolation. Use `AI api.openai.com` for that host, replacing the hostname for other providers. Consent to send a prompt applies only to the cloud AI rule. Loopback local providers use the local LLM rule.

The USB HTTPS check evaluates evidence generation, interface selection and network isolation together. Evidence and isolation use the scope `USB uplink HTTPS verification`. Interface selection uses the selected interface name. Denial or missing approval prevents the request and preserves other one-time grants.

The proxy also checks **Network isolation** when the listen address is anything other than a numeric loopback address. Hostnames and wildcard addresses use the same policy. The default Secure profile uses Ask with a scope such as `proxy listener 192.0.2.5:8080`. While running, the app checks the relevant rules once per second and stops its proxy if an applicable rule changes to Deny or the policy becomes unreadable. The check leaves approved Ask sessions running and does not consume approvals. System-wide isolation remains a separate requirement.

Live packet capture uses the same runtime policy check for its selected interface, capture, analysis, and registered-helper rules. A denial or unreadable policy stops capture through its normal PCAP close routine. This stop runs independently of Internet Sharing.

The local policy store rejects linked policy and lock files. An unreadable policy blocks governed operations and preserves the emergency stop. Policy updates are staged with owner-only permissions before publication. The signed, OS-protected policy service is still required to prevent direct edits by another process running as the same macOS user.

### Flow retention

Set `NETWORKISPR_FLOW_RETENTION_DAYS` to a positive number of days (default: 30). Use `NetworkISPRMCP --retention-preview` to count expired flows and `NetworkISPRMCP --prune-expired` to delete them. Use the same database and keychain settings for both commands. Deletion requires the `expired HTTP flow retention` scope under the Delete Traffic Data policy. Taking a preview does not reserve a set of records. The delete command evaluates the cutoff when it runs.

### Isolated verification

Run `bash Scripts/build-app.sh --verification` to check separate app and MCP identifiers, storage under `Application Support/NetworkISPR Verification`, and dedicated service names in the login Keychain. This build omits the launch daemon registration file. Run `bash Scripts/test-isolated.sh --filter PolicyAuthorityTests` to check storage first and compare personal data fingerprints before and after testing. Quit the personal app first to avoid concurrent writes.

After the sharing and isolation checks, the wizard requests the macOS Sharing pane. If the link fails, it opens System Settings. Choose General → Sharing → Internet Sharing. Configure iPhone USB → Wi-Fi once in macOS. The approved workflow reuses Internet Sharing for AP, DHCP and NAT because a supported direct setup API was not identified. Connect the iPhone and launch the app. A unique USB candidate can be selected automatically under Allow. At launch, on topology changes, on return from Settings and at Start, status checks use Allow or reusable approvals. Keep single-use approvals for manual checks.

Enter the client’s automatic IPv4 address in the wizard. A unique matching bridge can be suggested when an AP is detected. Confirm the intended interface and capture permission before Start. Verify internet access on the client with mobile data off, including after Stop. Client reports and the Mac USB HTTPS check are indirect evidence, not proof of NAT translation. Stop leaves OS sharing in place.

An encrypted copy requires both export and encrypted storage configuration permissions for `encrypted flow database copy`. A blocked prerequisite leaves other one-shot approvals intact.

Before updating an installed personal protected build, run `bash Scripts/check-personal-update.sh`. Exit 78 means stop and review the [registration requirements](Docs/HELPER_TRUST.md). This check does not install anything.

The [helper update procedure](Docs/HELPER_TRUST.md) requires an installed build with update preparation support. Build `0b5d721` includes this command. After an update, verify a live MCP policy read even if macOS shows background execution as enabled.

Manual and batch HTTP sends require network isolation approval in scope `HTTP <host>` when set to Ask. Redirect responses are returned without following them. Deny stops subsequent batch sends.

In the iPhone USB setup step, request a DHCP retry on the selected uplink. USB connectivity may briefly change. Interface selection uses the interface name, while network configuration and isolation use `USB DHCP <interface>`. Refresh and verify connectivity after requesting a retry. This leaves manual IP settings and downstream DHCP service unchanged.

Capture rechecks the selected interface before starting. A change in interface type, service name or USB evidence requires renewed confirmation. These checks cannot distinguish devices with identical descriptors.

After registering a personal protected update, run `bash Scripts/check-personal-update.sh --verify-live`. A missing job or failed app or MCP policy read leaves the update unverified. Keep the backup and follow the [recovery procedure](Docs/HELPER_TRUST.md).

The USB IPv4 action requests macOS Network settings after interface, configuration and isolation checks. If another pane opens, choose Network → iPhone USB → Details → TCP/IP. Opening the pane does not write IP settings. The separate Switch USB IPv4 to DHCP action replaces manual addresses, masks and router after confirmation. Record them first. It checks configuration and isolation for `USB IPv4 DHCP <interface>`. Retry permission does not authorize this change. Live validation is pending.

### Dashboard layout and controls

Drag the dotted grip to move an individual chart or KPI across sections. Use the block menu to collapse, hide or set its width. Edit Layout exposes resize grips, section actions, presets, saved copies, undo and reset. Simple and Advanced keep separate layouts. Lock layout prevents accidental moves. Use the HTTP count for scope details. The Analysis menu lists shortcuts including ⇧⌘. for emergency stop. The speed graph measures one Mac link. Associated Wi-Fi clients remain unknown even when HTTP clients are observed.

Move a dashboard block using its title handle. Click the ellipsis or right-click the block, then click Width or Minimum height to expand the choices. Moving across rows keeps the choices open. Hover over a KPI or edit the layout to reveal its controls. Unlock the layout before editing.

For protected setup, rollback and recovery, see the [personal installation guide](Docs/USER_GUIDE.en.md). Clean installation is pending verification. On macOS run `python3 Scripts/check-localization.py` for static label coverage. Dynamic messages still need a bilingual UI check.

Language choices always read **日本語** and **English**. Choose **Follow system language** to use the system preference. The selected menu item is checked. See the [setup and recovery guide](Docs/USER_GUIDE.en.md), also bundled under Contents/Resources/Guides.

### Local analysis and MCP

Use `list_flows` with optional `device_id`, `from` and `through` (inclusive ISO 8601 timestamps). Filters precede the result limit. `get_latest_report` reads the latest saved device report under both MCP and analysis policy. It returns evidence IDs, change categories, period, device and a verified follow-up code when available. It excludes free-form model output and packet bodies. Local report explanations use recorded IDs and constrained follow-up suggestions. They cannot establish causation. See [acceptance results](Docs/TEST_RESULTS.md).

### Setup and offline checks

Reopening Setup restores the last unfinished step. The selected operating mode survives relaunch. Neither restores consent or starts capture. Recheck the target after waking or changing networks. The wizard does not install transparent pf forwarding.

Flow details keep the original body alongside optional formatted JSON. Binary previews show up to 4,096 bytes. HTTPS without inspection evidence is unverified. Captured upstream certificates describe the presented chain, not a trust verdict. Masked HAR omits certificate details.

For a staged personal backup, run `bash Scripts/check-personal-update.sh --verify-backup /absolute/backup /absolute/separate/trusted-pins.json`. Use independently preserved pre-update pins. This does not install, register or prove live XPC. See [test evidence](Docs/TEST_RESULTS.md).

### USB recovery and saved TLS details

If setup reports an unfinished USB IPv4 change, preserve the recovery record and compare the service and current settings before retrying. Never replay an old configuration over later changes. HTTP details show available certificate dates and connection failures. Packet matches are candidates. See the [combined acceptance plan](Docs/TEST_PLAN.md) for verification-only diagnostics and deferred device checks.

Match USB IPv4 audit outcomes to the recovery record by transaction ID. Missing certificate fields no longer discard other collected details.

### Offline flow and packet navigation

Load the saved HTTP flows and open the corresponding PCAP. In the HTTP overview, choose a packet number to select its details (clears the packet search). From the packet details, choose **Possible HTTP matches** and a Flow ID. Matches are estimates using the loaded packets and up to 500 recent loaded flows, not proof of decryption or certificate trust. [Acceptance notes](Docs/TEST_RESULTS.md#uat-01-03-2026-12-29)

[UAT-A developer results](Docs/UAT_A.md) — 56/70 passed. Settings isolation remains unresolved.

[UAT-A.1](Docs/UAT_A1/ledger.json) — 62/70 cumulative. Use Scripts/run-verification.sh with a dedicated build home. The earlier preferences change remains unattributed.

[UAT-A.2](Docs/UAT_A.md) — 64/70 developer checks passed. Verification-only Keychain and isolated concurrent writes passed. Six checks remain open.

UAT-A.3 developer checks 65/70. Isolated recovery audit verified. Interactive cancellation and live GUI stop checks remain open.

[UAT-A.4](Docs/UAT_A.md) 69/70, G13 verified. Feature completion 61.4%, product readiness 12.5%.

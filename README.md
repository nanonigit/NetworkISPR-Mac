# NetworkISPR Mac

[日本語](README.ja.md)

<img src="Resources/Branding/NetworkISPR-Icon.png" width="128" alt="NetworkISPR Mac app icon">

A native macOS app for portable network inspection and security testing using a MacBook and an iPhone USB uplink. Built with Swift/SwiftUI; it does not use a browser or Electron runtime.

## Product goal

Complete Phases 0–7 as a signed, notarized app usable on a MacBook Air M2 / 16 GB, macOS 14 or later. Phase 1 Gateway/Capture is an intermediate milestone. The authoritative acceptance criteria are [G01–G22](Docs/GOAL.md).

Target topology, not yet verified end to end:

```text
Authorized test device → Mac Wi-Fi AP → Mac DHCP/NAT and analysis → iPhone USB → Internet
```

The three use cases are IoT black-box investigation, AI-assisted development/security analysis with source-code correlation, and a portable independent test network. Later phases include HTTP/HTTPS inspection, traffic editing, security tools, cloud/local AI, per-device behavior learning/anomaly candidates, and both MCP Server and Client.

## Current development build (Phase 1–7 core modules implemented; hardware/signing acceptance pending)

- **Phase 1 (Gateway/Capture foundation)**: Read-only interface discovery, four-step setup guidance, explicit USB candidate selection, interface-bound IPv4 HTTPS test, classic PCAP import/export/rotation (32 MiB files, 256 MiB session cap), packaged privileged helper binary & XPC/signature verification, and live JP/EN/system-language switching.
- **Phase 2 (SQLite + mitmproxy + HAR/CA)**: Thread-safe SQLite flow store (WAL, search/filter, retention pruning, size cap), HAR 1.2 import/export with default secret masking, isolated CA certificate inspection/export, `mitmdump` bridge addon & **HTTP Flows** view (verified live against local HTTP server with `mitmproxy 12.3.1`).
- **Phase 3 (Traffic Manipulation)**: **Sequence / Structure** tree switcher, priority-ordered **Rewrite**, **Map Local**, **Map Remote** (with self-loop & max-hop prevention), **Breakpoints**, and **Throttling** presets in **Traffic Rules**.
- **Phase 4 (Security Tools)**: **Repeater** (with history), **Intruder** (approved host scope, request cap, RPS limit, emergency stop), **Decoder** (URL/Base64/Hex/HTML/SHA-256/JWT), **Comparer** (line diff), **Site Map**, and **Passive Scanner** (evidence Flow IDs).
- **Phase 5 & G20 (AI + Per-Device Baseline)**: 4 Cloud providers (OpenAI, Anthropic, Gemini, OpenAI-compatible) + 4 Local providers (Ollama, LM Studio, MLX, llama.cpp), Keychain API key storage, explicit Cloud send approval & secret masking, per-device normal-traffic baseline learning (explicit insufficient-data warnings, no silent mutation) & anomaly candidates, plus bilingual evidence-linked reports in **AI & Baseline**.
- **Phase 6 (MCP Server/Client + Agent)**: JSON-RPC 2.0 `stdio` MCP Server (strict `stdout`/`stderr` separation, prompt-injection output separation, per-Flow-ID one-shot/TTL unmask approvals, Read-Only/Active boundary, JSONL audit log) and External MCP Client allowlist/approval gate in **MCP & Agent**.
- **Phase 7 (Active Scanner + Proxy Fault Simulation + QUIC)**: Default-disabled **Active Scanner** (approved scope only, no auto-redirect following, rate/request limits, emergency stop), scoped proxy-layer **Fault Simulation** (latency jitter, 502 drop, flow kill/RST) with instant Off kill-switch, and QUIC v1/v2 header inspection & capability matrix.

### Honest status & remaining verification (Batch B8)

All core modules, SwiftUI screens, and unit tests (**147 tests GREEN**) are implemented and the `.app` bundle builds cleanly. Full end-to-end release acceptance is **not yet complete**:
- `BLK-01` / `BLK-03`: Developer ID signing, privileged helper SMAppService installation, and notarized distribution are pending signing credentials.
- `BLK-02`: End-to-end live hardware verification (`Authorized test device → Mac Wi-Fi AP → iPhone USB`, IPv6 bypass & DoH/DoT checks) is pending.
- `BLK-04`: Live `mitmdump` HTTP proxy + Rewrite + CA generation is verified locally; CA-trusted device HTTPS/WebSocket live testing remains.
- See [Technical Debt & Blocker Backlog](Docs/TECHNICAL_DEBT_BACKLOG.md) for all deferred polish & M2 endurance test items (`TD-01`–`TD-10`). OpenVPN is not required and is not scheduled for integration.

## Build and launch

Install Xcode, then run:

```sh
bash Scripts/build-app.sh
open 'build/NetworkISPR Mac.app'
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

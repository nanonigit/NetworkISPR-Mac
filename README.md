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

## Current development build

- Native app builds and launches with its own Dock/Finder icon; the user confirmed the corrected colored Dock icon.
- Read-only interface discovery, four-step setup guidance, explicit USB candidate selection, and an interface-bound IPv4 HTTPS test are implemented. The USB test does not prove client-device connectivity or DNS over USB.
- Classic PCAP import, packet list, ports/protocol basics, hex, and filtering are available. PCAPNG import is not supported.
- Capture includes PCAP saving,32 MiB rotation,256 MiB session limits including headers, drop statistics, and bounded preview. Files remain in the user's Application Support directory.
- Start selects the helper only when OS registration is enabled, then verifies signed peers. Other registration states use current-user capture permissions. Helper connection/signature failure is reported without silent downgrade.
- The helper binary, XPC client/service, bounded batches, ownership checks, lease cleanup, and unprivileged PCAP pipeline are packaged. No helper registration or installation has been performed; signed helper setup remains unfinished.
- Japanese, English, and system-language selection apply immediately and persist. Standard OS menus and external diagnostics retain their own language.

Phase 1 is **not complete**. On this Mac, direct BPF capture lacks permission, and Developer ID signing is not configured. Real signed-helper capture, test-device DHCP/DNS/NAT through the AP, continued device connectivity after stop, supported-OS/M2 acceptance, and notarized distribution remain unverified. A prior manually bound USB IPv4 HTTPS test returned HTTP 200; it is historical evidence, not a current or end-to-end gateway result.

Gateway Only and Intercept cannot start yet. AI, MCP Server/Client, and behavior learning are not implemented. OpenVPN is not required and is not scheduled for integration.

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

# User guide

[日本語](USER_GUIDE.md)

Build the native macOS app locally for personal use without a paid developer account or distribution certificate. The ordinary personal build uses local settings. See the separate protected build instructions below.

## Launch and language

Open `build/Apps.noindex/Personal/NetworkISPR Mac.app` produced by `Scripts/build-app.sh --personal`. Use the packaged app so its language resources are present. Choose Follow system language, 日本語, or English from the globe menu or app Settings. Changes apply immediately and persist across launches without changing macOS language settings. Standard OS menus and external library diagnostics retain their own language.

## Check iPhone USB

1. Connect an unlocked iPhone with a USB data cable. Confirm Trust This Computer if requested and enable Personal Hotspot on the iPhone.
2. Open Setup Wizard → iPhone USB and Refresh connections. USB descriptors and service names identify candidates; they do not prove connectivity.
3. Select a USB interface and click Test USB connectivity. This connects once to a fixed Apple HTTPS page using mobile data. It does not change network settings. You can cancel an active test.
4. A successful result confirms IPv4 HTTPS from this Mac on that interface only. It expires after 60 seconds or an interface change. DNS over USB, IPv6, Wi-Fi sharing, and test-device connectivity require separate checks.

If no candidate appears, check the cable, unlock state, and Personal Hotspot. The Mac's Network → iPhone USB → Details → Disable unless needed option can prevent USB use while another connection is available. Changing it may cause mobile-data use. The app does not change it automatically.

## Wi-Fi sharing and Gateway

The Wi-Fi sharing step guides you to System Settings to select iPhone USB as the source and Wi-Fi as the destination, with a protected network name and password. This may switch the Mac's current Wi-Fi connection.

User confirmation checkboxes do not automatically verify DHCP, DNS, or NAT. Gateway Only checks the uplink. Intercept starts the configured proxy subject to policy. Test-device Wi-Fi association and DNS, HTTP, and HTTPS access must be checked on the actual device.

## Open a PCAP

Use Open PCAP or ⌘O to select a classic PCAP file, or use Finder's Open With. Inspect addresses, ports, protocol, captured/original length, and hex. Filter by address, port, protocol, or packet number. Offline data is identified separately from the current network. Invalid files show an error while retaining the previous packet list. PCAPNG is unsupported.

## Capture and stop

On Dashboard, explicitly select an interface, confirm that you manage or have permission to test the devices, then start capture. When OS registration is enabled, capture uses the helper after signature verification. Otherwise it uses the current user's libpcap permissions and does not elevate automatically. Helper connection/signature failures stop with an error rather than silently switching to direct capture. Missing BPF permissions produce an error; no privileged helper has been installed.

Files are saved under the user's Application Support directory in `NetworkISPR Mac/Captures`. Limits include PCAP headers: 32 MiB per file and 256 MiB per session. Live preview retains the latest 200 packets or 4 MiB. Reveal saved files in Finder.

Stop analysis or press ⌘. to finish capture and save. This build's capture path does not change Internet Sharing, pf, routes, or CA trust, and does not stop sharing. Actual continued test-device connectivity after capture stop remains unverified. Quitting also cancels a USB test and waits for its process to exit.

## Protected personal installation

**Evidence.** An M2 with 16 GB has prior records for installation, update and live XPC reads from the app and bundled MCP. A clean Mac installation from these instructions and a full uninstall remain unverified.

1. Use macOS 14 or later on Apple silicon and Xcode with Swift 6 and its command-line tools. Live HTTP inspection requires mitmdump from mitmproxy. Local AI requires an available server and model. Viewing a PCAP requires neither.
2. Run `bash Scripts/build-app.sh --personal-protected` at the repository root. Keep `build/Apps.noindex/PersonalProtected/NetworkISPR Mac.app` and its `pins.json` together. Leave ordinary and verification installations untouched. For an existing installation use the update procedure below.
3. Have the administrator follow [helper installation and trust](HELPER_TRUST.md). Verify the app, MCP and helper signatures, identifiers and three CDHashes. Install the bundle under `/Library/Application Support/NetworkISPR-Protected/` and the matching regular file at `/private/var/db/com.nanonigit.NetworkISPRMac.pins.json` with mode 0644. Require root ownership and prevent user writes to the installation, pins and their parent directories.
4. Run the installed bundle’s `Contents/MacOS/NetworkISPR` with `--helper-preflight` and then `--policy-preview`. Only for an unregistered first installation, review the preview and replace the placeholder in `--policy-register <SHA256> --confirm` with its digest. Follow macOS administrator authentication and allow only the matching background item if prompted. Registration does not import policies. Migration requires a separate backup and approval.
5. Launch the installed app and check registration and signature in Security Settings. The service can be idle on demand. After registration use `bash Scripts/check-personal-update.sh --verify-live` at the repository root with the matching build available. This may wake the service. Check both app and MCP reads before calling the update successful.
6. Complete USB and Wi-Fi setup as above. On the authorized client, exclude alternate connections and record automatic IPv4 assignment, DNS, HTTP and HTTPS separately. Obtain permission before changing a VPN. An HTTPS response alone cannot establish NAT or DHCP.

## Daily use

- Gateway Only checks the uplink. For Capture, verify the interface and authorized target before Start. For Intercept, check the listener in HTTP Flows and configure the authorized client proxy. Install a test CA only on an explicitly approved client, then undo the test configuration. Transparent forwarding and full client protocol coverage await acceptance.
- Search HTTP Flows and compare details with the Flow ID. See the PCAP path and ⌘O above. On the dashboard, select a range and client, drag by the title handle, choose width or height from the ellipsis and use Edit Layout to select a preset. Unlock before editing.
- Choose the device, period and local model in AI & Baseline. Open the original flow from its evidence ID. External transmission requires separate approval. Distinguish the bundled MCP server from external connections. Review allowed tools and approval scope before use.
- Stop ends the selected operation. Emergency stop (⇧⌘.) requests cancellation of app-owned capture, proxy, tests and AI while preserving Internet Sharing. If stopping is unconfirmed, check errors and saved data. Resolve the error and verify target and permission before restarting. Full recovery under simultaneous live workloads is pending.

## Recovery

| Symptom | Action |
|---|---|
| USB or sharing missing | Check the data cable, trust, hotspot, sharing source and destination, then refresh. Preserve existing sharing settings. |
| No DHCP or connectivity | Check USB and downstream addresses separately. Record original settings. Change or retry DHCP only on the approved USB service. Check client association, route, DNS and HTTPS separately. |
| Helper or XPC failure | Check signatures, pins, registration, job and live reads in sequence. Stop on rejection. Follow the [recovery guide](HELPER_TRUST.md). Do not reset unrelated services. |
| Keychain or encrypted database unavailable | Verify login keychain access to the original key. Avoid resetting the keychain or generating a replacement key. Stop writers including MCP. Use Security Settings to select the matching encrypted copy for the next launch. Clearing selection returns to the default database without decrypting a copy. Check environment overrides. |
| Backup and restore | Obtain approval and stop all writers. Protect a consistent set of the database, any WAL/SHM files, settings, audit history, separate PCAPs and reports. Keep the original key and create encrypted copies at a new path. Reopen in isolation and compare counts and Flow IDs before considering replacement. Policy recovery requires separate approval. |
| Failed update | Retain the prior app, matching pins, policy and audit evidence before updating. With approval, use the installed version’s supported unregister procedure before replacement. Register the update and verify live reads. Stop on failure. Check compatibility before restoring the previous app and pins as a pair. Never roll back protected data automatically. |
| Reset or uninstall | Use Edit Layout and confirm Reset layout for layout-only recovery. Avoid global resets. For uninstall, stop work and use the supported installed version to unregister the helper with approval first. Verify removal before removing the app. Decide separately whether to remove pins, data, keys and client trust. |

Keep `~/Library/Application Support/NetworkISPR Mac` and ordinary preferences out of testing. Build with `--verification`, check `--verify-storage` on both binaries and compare `bash Scripts/test-isolated.sh --fingerprint` before and after. Stop writes on mismatch and preserve evidence.

### Staging and recovery rehearsal
In Finder choose Show Package Contents. Both guides and the helper procedure are under `Contents/Resources/Guides`. The language menu lists Follow system language, 日本語 and English in order. Report language is independent.

1. Build in an empty workspace and run `codesign --verify --deep --strict "build/Apps.noindex/PersonalProtected/NetworkISPR Mac.app"`. Service startup requires separate verification.
2. Before installation keep the app and its matching `pins.json` together in isolated storage with no active writers. Rehearse by copying the pair into another empty directory. Recheck the signature, all three pins and the guides. Stop if versions differ or the installed files could be modified by a non-administrator.
3. For live recovery obtain separate approval and follow the [helper procedure](HELPER_TRUST.md). Never roll back the database, keys, audit history or protected policy with the binary. Resume only after checking real XPC replies from both the app and MCP.

### Personal build dependencies
SwiftPM has no external packages. The app links macOS system libraries [libpcap (BSD)](https://github.com/the-tcpdump-group/libpcap/blob/master/LICENSE) and [SQLite (public domain)](https://www.sqlite.org/copyright.html). [mitmproxy (MIT)](https://github.com/mitmproxy/mitmproxy/blob/main/LICENSE) runs separately. Its executable, Python environment, AI servers and models are not bundled. Check the terms of each model and optional tool separately. Personal build checks do not establish redistribution rights or third-party asset clearance.

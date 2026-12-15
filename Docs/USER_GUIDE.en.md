# User guide

[日本語](USER_GUIDE.md)

Build the native macOS app locally for personal use without a paid developer account or distribution certificate. The privileged helper and protected XPC service are unavailable in this build.

## Launch and language

Open `build/Personal/NetworkISPR Mac.app` produced by `Scripts/build-app.sh --personal`. Use the packaged app so its language resources are present. Choose Follow system language, 日本語, or English from the globe menu or app Settings. Changes apply immediately and persist across launches without changing macOS language settings. Standard OS menus and external library diagnostics retain their own language.

## Check iPhone USB

1. Connect an unlocked iPhone with a USB data cable. Confirm Trust This Computer if requested and enable Personal Hotspot on the iPhone.
2. Open Setup Wizard → iPhone USB and Refresh connections. USB descriptors and service names identify candidates; they do not prove connectivity.
3. Select a USB interface and click Test USB connectivity. This connects once to a fixed Apple HTTPS page using mobile data. It does not change network settings. You can cancel an active test.
4. A successful result confirms IPv4 HTTPS from this Mac on that interface only. It expires after 60 seconds or an interface change. DNS over USB, IPv6, Wi-Fi sharing, and test-device connectivity require separate checks.

If no candidate appears, check the cable, unlock state, and Personal Hotspot. The Mac's Network → iPhone USB → Details → Disable unless needed option can prevent USB use while another connection is available. Changing it may cause mobile-data use. The app does not change it automatically.

## Wi-Fi sharing and Gateway

The Wi-Fi sharing step guides you to System Settings to select iPhone USB as the source and Wi-Fi as the destination, with a protected network name and password. This may switch the Mac's current Wi-Fi connection.

User confirmation checkboxes do not automatically verify DHCP, DNS, or NAT. Gateway Only and Intercept cannot start yet. Test-device Wi-Fi association and DNS, HTTP, and HTTPS access must be checked on the actual device.

## Open a PCAP

Use Open PCAP or ⌘O to select a classic PCAP file, or use Finder's Open With. Inspect addresses, ports, protocol, captured/original length, and hex. Filter by address, port, protocol, or packet number. Offline data is identified separately from the current network. Invalid files show an error while retaining the previous packet list. PCAPNG is unsupported.

## Capture and stop

On Dashboard, explicitly select an interface, confirm that you manage or have permission to test the devices, then start capture. When OS registration is enabled, capture uses the helper after signature verification. Otherwise it uses the current user's libpcap permissions and does not elevate automatically. Helper connection/signature failures stop with an error rather than silently switching to direct capture. Missing BPF permissions produce an error; no privileged helper has been installed.

Files are saved under the user's Application Support directory in `NetworkISPR Mac/Captures`. Limits include PCAP headers: 32 MiB per file and 256 MiB per session. Live preview retains the latest 200 packets or 4 MiB. Reveal saved files in Finder.

Stop analysis or press ⌘. to finish capture and save. This build's capture path does not change Internet Sharing, pf, routes, or CA trust, and does not stop sharing. Actual continued test-device connectivity after capture stop remains unverified. Quitting also cancels a USB test and waits for its process to exit.

## Remaining work

Live capture, sustained load, actual disk exhaustion, signed helper installation, test-device connectivity through the Wi-Fi AP, and acceptance on supported macOS/Mac hardware remain unverified. Transparent HTTP/HTTPS analysis, certificates, traffic editing, AI, and MCP are later phases.

The developer-only signing prerequisite command is `NetworkISPR --helper-preflight`. Ad hoc builds are rejected with exit status 78. It is read-only and does not register a helper, elevate privileges, or change network settings.

# Decision 0001: VPN ingress is optional, not a baseline dependency

Date: 2026-11-18. Status: accepted for baseline architecture; optional VPN ingress remains unimplemented.

## Context and evidence

The user asked why the [Flatt Security mitmproxy tutorial](https://blog.flatt.tech/entry/mitmproxy), published on 2022-08-31, installs OpenVPN and requested integration if NetworkISPR needs it.

In that tutorial, OpenVPN transports client traffic to a Linux/cloud analysis server. Network-layer redirection then sends TCP ports 80 and 443 to mitmproxy, covering applications that do not honor explicit HTTP proxy settings. The article explicitly permits skipping OpenVPN. The tunnel transports traffic; the transparent proxy inspects supported protocols. A VPN connection alone does not decrypt HTTPS.

Current [mitmproxy modes](https://docs.mitmproxy.org/stable/concepts/modes/) distinguish explicit proxy, same-host local capture, WireGuard VPN ingress, and traditional transparent routing. [Transparent proxying](https://docs.mitmproxy.org/stable/howto/transparent/) documents redirection and original-destination lookup on macOS. [Certificate documentation](https://docs.mitmproxy.org/stable/concepts/certificates/) treats client CA trust and certificate pinning separately.

## Decision

1. Preserve the mandatory topology: authorized test device → Mac Wi-Fi AP → Mac routing/NAT and supported interception → iPhone USB → Internet. Do not require an OpenVPN server, a target VPN app, or a cloud host for this baseline.
2. In planned Intercept mode, use the selected downstream interface and minimal app-owned pf rules plus original-destination lookup for supported TCP traffic. This is still unimplemented and requires real integration tests; a USB uplink test does not prove it.
3. Explicit proxy settings can serve supported configurable clients. They do not cover every application. macOS local capture is for apps on the Mac, not proof that forwarded IoT traffic is intercepted.
4. Consider optional VPN ingress only for a concrete target that can run a VPN client and can reach the analysis endpoint, when the AP/gateway path cannot satisfy the use case. Evaluate mitmproxy's built-in WireGuard mode first. OpenVPN is deferred unless a verified compatibility/use-case requirement justifies its extra runtime and lifecycle.
5. Optional VPN ingress cannot replace acceptance of the baseline AP topology. VPN-incapable IoT devices must remain supported through that topology.

## Optional VPN feasibility gates

- Verify selected engine/version, target client compatibility, endpoint reachability, IPv4/IPv6, DNS path, protocol support, routing loops, MTU and reconnect behavior. iPhone mobile uplink/CGNAT does not imply inbound reachability from another network.
- mitmproxy's current WireGuard mode uses a userspace VPN server and requires target-side client configuration. Its documented IPv6 support is limited; generated AllowedIPs must not be presented as covering all address families automatically.
- Require explicit selection and permission for listener exposure and route changes. Keep keys/configurations in protected storage, exclude them from Git/cloud AI, allow revocation, and remove only owned state on stop.
- Preserve TLS server verification by default. CA installation/trust and pinning failures remain separate even when VPN transport works.

The article's Linux install script, full NAT flush, broad listener bindings, SSL verification disable flag, and HTTP distribution of client profiles are not imported into the macOS product. No software, VPN profile, route, firewall rule or CA trust was installed or changed for this decision.

## Acceptance and implementation status

Baseline acceptance must prove HTTP/HTTPS handling for an authorized proxy-oblivious client through the Mac AP without a VPN client. A future VPN option needs separate endpoint/client and lifecycle tests. OpenVPN and WireGuard ingress are not implemented, enabled, or claimed as passing today. This decision does not add a new mandatory product completion gate beyond G01–G22.

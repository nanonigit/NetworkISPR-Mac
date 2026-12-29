import Foundation
import Darwin

public enum ProxyMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case regular = "regular"
    case transparent = "transparent"
    public var id: String { rawValue }
}

public struct MitmproxyConfig: Codable, Sendable, Equatable {
    public var mode: ProxyMode
    public var listenHost: String
    public var listenPort: Int
    public var configDirectory: URL
    public var binaryPathOverride: String?
    public var passthroughHosts: [String]
    public var forcePortPrecheck: Bool

    public init(
        mode: ProxyMode = .regular,
        listenHost: String = "127.0.0.1",
        listenPort: Int = 8080,
        configDirectory: URL = ProxyCAManager.defaultConfigDirectory(),
        binaryPathOverride: String? = nil,
        passthroughHosts: [String] = [],
        forcePortPrecheck: Bool = false
    ) {
        self.mode = mode
        self.listenHost = listenHost
        self.listenPort = max(1024, min(listenPort, 65535))
        self.configDirectory = configDirectory
        self.binaryPathOverride = binaryPathOverride
        self.passthroughHosts = passthroughHosts
        self.forcePortPrecheck = forcePortPrecheck
    }

    // A hostname may resolve to an address outside loopback. Only numeric loopback bypasses this check.
    var listenerIsolationScope: String? {
        var ipv4 = in_addr()
        if listenHost.withCString({ inet_pton(AF_INET, $0, &ipv4) }) == 1,
           UInt32(bigEndian: ipv4.s_addr) >> 24 == 127 {
            return nil
        }
        var ipv6 = in6_addr()
        if listenHost.withCString({ inet_pton(AF_INET6, $0, &ipv6) }) == 1,
           withUnsafeBytes(of: ipv6, { $0.dropLast().allSatisfy { $0 == 0 } && $0.last == 1 }) {
            return nil
        }
        let host = listenHost.isEmpty ? "*" : listenHost
        let scopedHost = host.contains(":") ? "[\(host)]" : host
        return "proxy listener \(scopedHost):\(listenPort)"
    }
}

public struct ProxyStatus: Sendable, Equatable {
    public let isRunning: Bool
    public let isStarting: Bool
    public let mode: ProxyMode
    public let listenAddress: String
    public let binaryPath: String?
    public let caStatus: ProxyCAStatus
    public let capturedFlowCount: Int
    public let lastError: String?

    public init(
        isRunning: Bool = false,
        isStarting: Bool = false,
        mode: ProxyMode = .regular,
        listenAddress: String = "127.0.0.1:8080",
        binaryPath: String? = nil,
        caStatus: ProxyCAStatus = ProxyCAManager().inspect(),
        capturedFlowCount: Int = 0,
        lastError: String? = nil
    ) {
        self.isRunning = isRunning
        self.isStarting = isStarting
        self.mode = mode
        self.listenAddress = listenAddress
        self.binaryPath = binaryPath
        self.caStatus = caStatus
        self.capturedFlowCount = capturedFlowCount
        self.lastError = lastError
    }
}

public enum MitmproxyError: Error, LocalizedError, Sendable, Equatable {
    case binaryNotFound
    case alreadyRunning
    case invalidListenHost
    case portInUse(host: String, port: Int, suggestedPort: Int?)
    case launchFailed(String)

    public var errorDescription: String? {
        localizedErrorDescription(using: .current)
    }

    public func localizedErrorDescription(using localization: Localization) -> String {
        switch self {
        case .binaryNotFound:
            return "mitmdump was not found. Install mitmproxy (e.g. `brew install mitmproxy`) or configure its path."
        case .alreadyRunning:
            return "mitmproxy is already running."
        case .invalidListenHost:
            return localization.text("The proxy listen address is invalid.")
        case .portInUse(_, let port, let suggested):
            if let suggested {
                return localization.format(
                    "ポート %@ は他のアプリが使用中です。別のポート（例: %@）を使用してください。",
                    String(port), String(suggested)
                )
            }
            return localization.format(
                "ポート %@ は他のアプリが使用中です。別のポートを使用してください。",
                String(port)
            )
        case .launchFailed(let message):
            return "Failed to launch mitmdump: \(message)"
        }
    }
}

public enum MitmproxyPortProbe {
    public static func isPortAvailable(host: String, port: Int) -> Bool {
        guard (1...65535).contains(port) else { return false }
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        hints.ai_flags = AI_PASSIVE

        var result: UnsafeMutablePointer<addrinfo>?
        let node = host.isEmpty ? "127.0.0.1" : host
        let rc = getaddrinfo(node, String(port), &hints, &result)
        guard rc == 0, let first = result else { return true }
        defer { freeaddrinfo(first) }

        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let info = cursor {
            let fd = Darwin.socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            if fd >= 0 {
                defer { Darwin.close(fd) }
                var reuse: Int32 = 1
                setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
                if Darwin.bind(fd, info.pointee.ai_addr, info.pointee.ai_addrlen) != 0 {
                    if errno == EADDRINUSE {
                        return false
                    }
                }
            }
            cursor = info.pointee.ai_next
        }
        return true
    }

    public static func suggestAvailablePort(
        host: String,
        excluding currentPort: Int,
        candidates: [Int] = [8888, 18080, 8081, 8090, 9080, 18888]
    ) -> Int? {
        for candidate in candidates where candidate != currentPort {
            if isPortAvailable(host: host, port: candidate) {
                return candidate
            }
        }
        return nil
    }
}

public enum MitmproxyBinaryLocator {
    public static func locate(override: String? = nil) -> String? {
        let fm = FileManager.default
        if let override, !override.isEmpty {
            return fm.isExecutableFile(atPath: override) ? override : nil
        }
        let candidates = [
            "/opt/homebrew/bin/mitmdump",
            "/usr/local/bin/mitmdump",
            NSHomeDirectory() + "/.pyenv/shims/mitmdump",
            NSHomeDirectory() + "/.local/bin/mitmdump"
        ]
        for path in candidates where fm.isExecutableFile(atPath: path) {
            return path
        }
        if let envPath = ProcessInfo.processInfo.environment["PATH"] {
            for dir in envPath.split(separator: ":") {
                let candidate = String(dir) + "/mitmdump"
                if fm.isExecutableFile(atPath: candidate) {
                    return candidate
                }
            }
        }
        return nil
    }
}

public enum MitmproxyEventParser {
    private struct RawHeader: Decodable {
        let name: String
        let value: String
    }

    private struct RawEvent: Decodable {
        let type: String
        let flow_id: String
        let started_at: Double?
        let duration_ms: Double?
        let method: String?
        let scheme: String?
        let host: String?
        let port: Int?
        let path: String?
        let http_version: String?
        let client_address: String?
        let server_address: String?
        let request_headers: [RawHeader]?
        let request_body_b64: String?
        let status_code: Int?
        let reason_phrase: String?
        let response_headers: [RawHeader]?
        let response_body_b64: String?
        let tls_state: String?
        let tls_alpn: String?
        let tls_version: String?
        let certificates: [TLSCertificateSummary]?
        let tls_reason: String?
        let ws_direction: String?
        let ws_opcode: String?
        let ws_preview: String?
        let ws_bytes: Int?
        let timestamp: Double?
    }

    public enum ParsedEvent: Sendable, Equatable {
        case flow(HTTPFlow)
        case webSocketFrame(WebSocketFrameRecord)
        case tlsFailure(flowID: String, host: String, reason: String, timestamp: Date)
    }

    public static func parseLine(_ line: String) -> ParsedEvent? {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("{"), let data = trimmed.data(using: .utf8),
              let raw = try? JSONDecoder().decode(RawEvent.self, from: data) else {
            return nil
        }

        switch raw.type {
        case "http_flow":
            let scheme = raw.scheme ?? "http"
            let tls: TLSInspectionState
            switch raw.tls_state {
            case "decrypted":
                tls = .decrypted(alpn: raw.tls_alpn, tlsVersion: raw.tls_version, certificates: raw.certificates)
            case "passthrough":
                tls = .passthrough(reason: raw.tls_reason ?? "passthrough")
            case "failed":
                tls = .failed(reason: raw.tls_reason ?? "TLS handshake failed")
            default:
                tls = (scheme == "https" || scheme == "wss")
                    ? .unverified
                    : .plaintext
            }
            let flow = HTTPFlow(
                id: raw.flow_id,
                startedAt: Date(timeIntervalSince1970: raw.started_at ?? Date().timeIntervalSince1970),
                durationMs: raw.duration_ms ?? 0,
                method: raw.method ?? "GET",
                scheme: scheme,
                host: raw.host ?? "unknown",
                port: raw.port ?? ((scheme == "https" || scheme == "wss") ? 443 : 80),
                path: raw.path ?? "/",
                httpVersion: raw.http_version ?? "HTTP/1.1",
                clientAddress: raw.client_address,
                serverAddress: raw.server_address,
                requestHeaders: (raw.request_headers ?? []).map { HTTPHeader(name: $0.name, value: $0.value) },
                requestBody: raw.request_body_b64.flatMap { Data(base64Encoded: $0) } ?? Data(),
                statusCode: raw.status_code,
                reasonPhrase: raw.reason_phrase,
                responseHeaders: (raw.response_headers ?? []).map { HTTPHeader(name: $0.name, value: $0.value) },
                responseBody: raw.response_body_b64.flatMap { Data(base64Encoded: $0) } ?? Data(),
                tlsState: tls
            )
            return .flow(flow)

        case "ws_frame":
            let direction: WebSocketDirection = raw.ws_direction == "server_to_client" ? .serverToClient : .clientToServer
            let opcode = WebSocketOpcode(rawValue: raw.ws_opcode ?? "text") ?? .unknown
            let frame = WebSocketFrameRecord(
                flowID: raw.flow_id,
                direction: direction,
                opcode: opcode,
                payloadPreview: raw.ws_preview ?? "",
                byteCount: raw.ws_bytes ?? 0,
                timestamp: Date(timeIntervalSince1970: raw.timestamp ?? Date().timeIntervalSince1970)
            )
            return .webSocketFrame(frame)

        case "tls_failed":
            return .tlsFailure(
                flowID: raw.flow_id,
                host: raw.host ?? "unknown",
                reason: raw.tls_reason ?? "TLS handshake or certificate pinning failure",
                timestamp: Date(timeIntervalSince1970: raw.timestamp ?? Date().timeIntervalSince1970)
            )

        default:
            return nil
        }
    }
}

public struct PausedMessage: Codable, Sendable, Identifiable, Equatable {
    public let id: String
    public let phase: RulePhase
    public let target: String
    public let headers: [HTTPHeader]
    public let body: Data?
    public let status: Int?
}

private struct BreakpointReply: Encodable {
    let id: String
    let action: String
    var headers: [HTTPHeader]?
    var body: Data?
    var status: Int?
}

public enum MitmproxyAddonScript {
    public static let source = #"""
import asyncio
import base64
import json
import os
import random
import re
import uuid
import sys
import time
from mitmproxy import http, tls

MAX_BODY_BYTES = 262144
MAP_HOP_HEADER = "X-NetworkISPR-Map-Hops"
MAX_MAP_HOPS = 3

def _emit(payload: dict) -> None:
    try:
        sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    except Exception:
        pass

def _headers(h):
    return [{"name": k, "value": v} for k, v in h.items(multi=True)]

def _b64(content: bytes) -> str:
    if not content:
        return ""
    return base64.b64encode(content[:MAX_BODY_BYTES]).decode("ascii")

class NetworkISPRBridge:
    def __init__(self) -> None:
        self._rules_path = os.path.join(os.path.dirname(__file__), "rules.json")
        self._rules_mtime = 0.0
        self._rules = {}
        self._pending = {}
        self._buffer = bytearray()
        self._reading = False

    def _read_actions(self):
        chunk = os.read(0, 65536)
        if not chunk:
            asyncio.get_running_loop().remove_reader(0)
            for future in self._pending.values():
                if not future.done():
                    future.set_result({"action": "abort"})
            return
        self._buffer.extend(chunk)
        while b"\n" in self._buffer:
            line, _, self._buffer = self._buffer.partition(b"\n")
            command = json.loads(line)
            future = self._pending.get(command["id"])
            if future and not future.done():
                future.set_result(command)

    async def _pause(self, flow, phase):
        def matching():
            return next((r for r in self._load_rules().get("breakpointRules", [])
                         if r.get("enabled") and r.get("phase") in (phase, "both")
                         and self._matches(r["matcher"], flow)), None)
        rule = matching()
        if not rule:
            return True
        loop = asyncio.get_running_loop()
        if not self._reading:
            loop.add_reader(0, self._read_actions)
            self._reading = True
        msg = getattr(flow, phase)
        key = str(uuid.uuid4())
        future = self._pending[key] = loop.create_future()
        try:
            body = msg.get_content(strict=False) or b""
            _emit({"type": "breakpoint", "id": key, "phase": phase,
                   "target": flow.request.method + " " + flow.request.pretty_url,
                   "headers": _headers(msg.headers), "status": getattr(msg, "status_code", None),
                   "body": _b64(body) if len(body) <= MAX_BODY_BYTES else None})
            deadline = loop.time() + max(1, rule.get("timeoutSeconds") or 60)
            while not future.done():
                if matching() != rule or loop.time() >= deadline:
                    return True
                await asyncio.wait([future], timeout=0.05)
            command = future.result()
            if command["action"] == "abort":
                flow.kill()
                return False
            if command["action"] == "edit" and matching() == rule:
                msg.headers = http.Headers([(h["name"].encode("ascii"), h["value"].encode("utf8"))
                                            for h in command["headers"]])
                msg.content = base64.b64decode(command["body"])
                if phase == "response" and command.get("status"):
                    msg.status_code = command["status"]
            return True
        except (ValueError, TypeError):
            flow.kill()
            return False
        finally:
            self._pending.pop(key, None)
            _emit({"type": "breakpoint_end", "id": key})

    def _rewrite(self, rules, flow, phase):
        msg = getattr(flow, phase)
        for rule in sorted(rules.get("rewriteRules", []), key=lambda r: r.get("priority", 100)):
            if not rule.get("enabled") or rule.get("phase") not in (phase, "both"):
                continue
            if not self._matches(rule.get("matcher", {}), flow):
                continue
            try:
                if rule.get("jsonKey"):
                    obj = json.loads(msg.content)
                    key = rule["jsonKey"]
                    if not isinstance(obj, dict) or key not in obj:
                        continue
                    value = obj[key] if isinstance(obj[key], str) else json.dumps(obj[key])
                    if value != rule.get("jsonValue"):
                        continue
                find = rule.get("bodyFind")
                if find and rule.get("bodyReplace") is not None and msg.raw_content:
                    text = msg.content.decode("utf8")
                    replacement = rule["bodyReplace"]
                    edited = (re.sub(find, lambda _: replacement, text) if rule.get("bodyRegex")
                              else text.replace(find, replacement))
                    if edited != text:
                        msg.content = edited.encode("utf8")
            except (ValueError, TypeError, re.error):
                continue
            for name in rule.get("removeHeaderNames", []):
                msg.headers.pop(name, None)
            for h in rule.get("setHeaders", []):
                msg.headers[h["name"]] = h["value"]
            if phase == "response" and rule.get("statusCodeOverride"):
                msg.status_code = int(rule["statusCodeOverride"])
            if phase == "request" and (rule.get("pathReplacement") or "").startswith("/"):
                msg.path = rule["pathReplacement"]

    def _load_rules(self) -> dict:
        try:
            st = os.stat(self._rules_path)
            if st.st_mtime != self._rules_mtime:
                with open(self._rules_path, "r", encoding="utf-8") as f:
                    self._rules = json.load(f)
                self._rules_mtime = st.st_mtime
        except Exception:
            pass
        return self._rules

    def _matches(self, matcher: dict, flow: http.HTTPFlow) -> bool:
        req = flow.request
        host_sub = (matcher.get("hostContains") or "").lower()
        if host_sub and host_sub not in (req.pretty_host or "").lower():
            return False
        path_sub = (matcher.get("pathContains") or "").lower()
        if path_sub and path_sub not in (req.path or "").lower():
            return False
        methods = [m.upper() for m in (matcher.get("methods") or []) if m]
        if methods and req.method.upper() not in methods:
            return False
        scheme = (matcher.get("scheme") or "").lower()
        if scheme and req.scheme.lower() != scheme:
            return False
        return True

    async def _apply_throttle(self, flow, rules: dict, byte_count: int, is_request: bool) -> None:
        th = rules.get("throttle") or {}
        if not th.get("enabled") or not self._matches(th.get("matcher") or {}, flow):
            return
        delay = float(th.get("latencyMs") or 0) / 1000.0
        kbps = int(th.get("upstreamKBps") or 0) if is_request else int(th.get("downstreamKBps") or 0)
        if kbps > 0 and byte_count > 0:
            delay += float(byte_count) / (float(kbps) * 1024.0)
        if delay > 0:
            deadline = time.monotonic() + delay
            while (remaining := deadline - time.monotonic()) > 0:
                await asyncio.sleep(min(remaining, 0.05))
                if self._load_rules().get("throttle") != th:
                    break

    async def request(self, flow: http.HTTPFlow) -> None:
        rules = self._load_rules()
        # 0. Scoped Proxy-Layer Fault Simulation (instant Off when enabled == False)
        fault = rules.get("faultSimulation") or {}
        if fault.get("enabled") and fault.get("mode") not in (None, "None"):
            prob = int(fault.get("probabilityPercent") or 0)
            if prob > 0 and self._matches(fault.get("matcher") or {}, flow):
                if random.randint(1, 100) <= prob:
                    mode = fault.get("mode")
                    if mode == "Latency Jitter":
                        lo = max(0, int(fault.get("minDelayMs") or 0))
                        hi = max(lo, int(fault.get("maxDelayMs") or lo))
                        # Yield to other flows and release pending delays when the rule changes.
                        deadline = time.monotonic() + min(random.randint(lo, hi) / 1000.0, 15.0)
                        while (remaining := deadline - time.monotonic()) > 0:
                            await asyncio.sleep(min(remaining, 0.05))
                            rules = self._load_rules()
                            if rules.get("faultSimulation") != fault:
                                break
                    elif mode == "Drop (502)":
                        flow.response = http.Response.make(
                            502,
                            b"NetworkISPR Fault Simulation: Simulated Drop (502)",
                            {"Content-Type": "text/plain", "X-NetworkISPR-Fault": "drop-502"},
                        )
                        return
                    elif mode == "RST / Kill Flow":
                        flow.kill()
                        return

        # 1. Map Local
        for r in sorted(rules.get("mapLocalRules") or [], key=lambda x: x.get("priority", 50)):
            if not r.get("enabled"):
                continue
            if self._matches(r.get("matcher") or {}, flow):
                path = r.get("localFilePath") or ""
                if os.path.isfile(path):
                    with open(path, "rb") as f:
                        body = f.read()
                    flow.response = http.Response.make(
                        int(r.get("statusCode") or 200),
                        body,
                        {"Content-Type": r.get("contentType") or "application/json"},
                    )
                    break

        # 2. Map Remote (with loop prevention)
        for r in sorted(rules.get("mapRemoteRules") or [], key=lambda x: x.get("priority", 60)):
            if flow.response is not None or not r.get("enabled"):
                continue
            if self._matches(r.get("matcher") or {}, flow):
                try:
                    hops = max(0, int(flow.request.headers.get(MAP_HOP_HEADER, "0")))
                except ValueError:
                    hops = MAX_MAP_HOPS
                dest_scheme = (r.get("destinationScheme") or "https").lower()
                dest_host = r.get("destinationHost") or flow.request.host
                dest_port = int(r.get("destinationPort") or 443)
                prefix = r.get("destinationPathPrefix")
                new_path = (prefix.rstrip("/") + "/" + flow.request.path.lstrip("/")) if prefix else flow.request.path
                is_self = (
                    dest_scheme == flow.request.scheme.lower()
                    and dest_host.lower() == flow.request.host.lower()
                    and dest_port == flow.request.port
                    and new_path == flow.request.path
                )
                if not is_self and hops < MAX_MAP_HOPS:
                    flow.request.scheme = dest_scheme
                    flow.request.host = dest_host
                    flow.request.port = dest_port
                    flow.request.path = new_path
                    flow.request.headers[MAP_HOP_HEADER] = str(hops + 1)
                break

        self._rewrite(rules, flow, "request")
        if await self._pause(flow, "request"):
            await self._apply_throttle(flow, self._load_rules(), len(flow.request.raw_content or b""), True)

    async def response(self, flow: http.HTTPFlow) -> None:
        if flow.response:
            self._rewrite(self._load_rules(), flow, "response")
            if not await self._pause(flow, "response"):
                return
            await self._apply_throttle(flow, self._load_rules(), len(flow.response.raw_content or b""), False)

        self._record(flow)

    def error(self, flow: http.HTTPFlow) -> None:
        if flow.request and flow.error:
            message = str(flow.error).lower()
            if "timeout" in message or "timed out" in message:
                category = "timeout"
            elif any(term in message for term in ("closed", "reset", "disconnect", "eof")):
                category = "disconnected"
            else:
                category = "request_failed"
            self._record(flow, category)

    def _record(self, flow, failure=None):
        req = flow.request
        res = None if failure else flow.response
        started = req.timestamp_start or time.time()
        ended = (res.timestamp_end if res and res.timestamp_end else time.time())
        duration_ms = max(0.0, (ended - started) * 1000.0)
        is_tls = req.scheme in ("https", "wss")
        alpn = None
        certificates = []
        tls_ver = None
        if flow.server_conn and flow.server_conn.tls_established:
            if flow.server_conn.alpn:
                alpn = flow.server_conn.alpn.decode("utf-8", errors="replace")
            tls_ver = flow.server_conn.tls_version
            def field(read):
                try:
                    value = read()
                    return str(value) if value is not None else ""
                except (ValueError, AttributeError, TypeError, OverflowError):
                    return ""

            for cert in getattr(flow.server_conn, "certificate_list", ()) or ():
                certificates.append({"subject": field(lambda: cert.subject),
                                     "issuer": field(lambda: cert.issuer),
                                     "validFrom": field(lambda: cert.notbefore.isoformat()) or None,
                                     "sha256": field(lambda: cert.fingerprint().hex()),
                                     "expires": field(lambda: cert.notafter.isoformat())})
        _emit({
            "type": "http_flow",
            "flow_id": flow.id,
            "started_at": started,
            "duration_ms": duration_ms,
            "method": req.method,
            "scheme": req.scheme,
            "host": req.pretty_host,
            "port": req.port,
            "path": req.path,
            "http_version": req.http_version,
            "client_address": flow.client_conn.peername[0] if flow.client_conn and flow.client_conn.peername else None,
            "server_address": flow.server_conn.peername[0] if flow.server_conn and flow.server_conn.peername else None,
            "request_headers": _headers(req.headers),
            "request_body_b64": _b64(req.raw_content or b""),
            "status_code": res.status_code if res else None,
            "reason_phrase": res.reason if res else failure,
            "response_headers": _headers(res.headers) if res else [],
            "response_body_b64": _b64(res.raw_content or b"") if res else "",
            "tls_state": ("decrypted" if flow.client_conn and flow.client_conn.tls_established else "unverified") if is_tls else "plaintext",
            "tls_alpn": alpn,
            "tls_version": tls_ver,
            "certificates": certificates,
        })

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        if not flow.websocket or not flow.websocket.messages:
            return
        msg = flow.websocket.messages[-1]
        content = msg.content or b""
        if msg.is_text:
            preview = content[:4096].decode("utf-8", errors="replace")
            opcode = "text"
        else:
            preview = f"<binary {len(content)} bytes>"
            opcode = "binary"
        _emit({
            "type": "ws_frame",
            "flow_id": flow.id,
            "ws_direction": "client_to_server" if msg.from_client else "server_to_client",
            "ws_opcode": opcode,
            "ws_preview": preview,
            "ws_bytes": len(content),
            "timestamp": msg.timestamp or time.time(),
        })

    def tls_failed_client(self, data: tls.TlsData) -> None:
        host = data.context.server.address[0] if data.context and data.context.server and data.context.server.address else "unknown"
        _emit({
            "type": "tls_failed",
            "flow_id": f"tls-{int(time.time()*1000)}-{host}",
            "host": host,
            "tls_reason": str(data.conn.error or "Client rejected proxy certificate (possible pinning or untrusted CA)"),
            "timestamp": time.time(),
        })

addons = [NetworkISPRBridge()]
"""#
}

public actor MitmproxyService {
    private let database: FlowDatabase
    private let securityPolicy: SecurityPolicyEngine
    private var process: Process?
    private var commands: FileHandle?
    public private(set) var pausedMessages: [PausedMessage] = []

    public func resolve(_ id: String, action: BreakpointAction) async throws {
        guard await securityPolicy.runningDenial(for: [.trafficAnalysis]) == nil,
              let message = pausedMessages.first(where: { $0.id == id }), let commands else {
            throw URLError(.cancelled)
        }
        let reply: BreakpointReply
        switch action {
        case .resumeOriginal: reply = BreakpointReply(id: id, action: "continue")
        case .abort: reply = BreakpointReply(id: id, action: "abort")
        case let .resumeEdited(headers, body, status):
            guard message.body != nil, status.map({ (100...599).contains($0) }) ?? true,
                  headers.allSatisfy({ !$0.name.isEmpty && !$0.name.contains(":") &&
                      !$0.name.contains(where: { $0.isWhitespace || $0.isNewline }) &&
                      !$0.value.contains(where: { $0.isNewline }) }) else { throw URLError(.badURL) }
            reply = BreakpointReply(id: id, action: "edit", headers: headers, body: body, status: status)
        }
        try commands.write(contentsOf: JSONEncoder().encode(reply) + Data([10]))
        pausedMessages.removeAll { $0.id == id }
    }

    private func receive(_ line: String, session: UUID) async {
        guard runningRequest == session else { return }
        if line.hasPrefix("{\"type\": \"breakpoint") {
            let data = Data(line.utf8)
            if let paused = try? JSONDecoder().decode(PausedMessage.self, from: data) {
                pausedMessages.append(paused)
            } else if let event = try? JSONDecoder().decode([String: String].self, from: data) {
                pausedMessages.removeAll { $0.id == event["id"] }
            }
        } else {
            await ingestLine(line)
        }
    }

    private var runningRequest: UUID?
    private var startRequest: UUID?
    private var isStopping = false
    private var isArchivingCA = false
    private var readerTask: Task<Void, Never>?
    private var policyMonitorTask: Task<Void, Never>?
    private var currentConfig: MitmproxyConfig = MitmproxyConfig()
    private var capturedCount = 0
    private var lastRetentionCheck: Date?
    private var lastError: String?

    public init(
        database: FlowDatabase,
        securityPolicy: SecurityPolicyEngine = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)
    ) {
        self.database = database
        self.securityPolicy = securityPolicy
    }

    public func syncRules(_ rules: TrafficRuleSet) async throws {
        let rulesURL = currentConfig.configDirectory.appendingPathComponent("rules.json")
        try await TrafficRuleStore(fileURL: rulesURL, securityPolicy: securityPolicy).save(rules)
    }

    public var runningPID: Int32? {
        guard let process, process.isRunning else { return nil }
        return process.processIdentifier
    }

    public func status() -> ProxyStatus {
        let caManager = ProxyCAManager(configDirectory: currentConfig.configDirectory)
        let running = process?.isRunning ?? false
        return ProxyStatus(
            isRunning: running,
            isStarting: startRequest != nil,
            mode: currentConfig.mode,
            listenAddress: "\(currentConfig.listenHost):\(currentConfig.listenPort)",
            binaryPath: MitmproxyBinaryLocator.locate(override: currentConfig.binaryPathOverride),
            caStatus: caManager.inspect(),
            capturedFlowCount: capturedCount,
            lastError: lastError
        )
    }

    public func start(config: MitmproxyConfig) async throws {
        guard !config.listenHost.utf8.contains(0) else { throw MitmproxyError.invalidListenHost }
        guard startRequest == nil, !isStopping, !isArchivingCA, process?.isRunning != true else {
            throw MitmproxyError.alreadyRunning
        }
        try Task.checkCancellation()
        let request = UUID()
        startRequest = request
        defer { if startRequest == request { startRequest = nil } }
        guard let binary = MitmproxyBinaryLocator.locate(override: config.binaryPathOverride) else {
            lastError = MitmproxyError.binaryNotFound.localizedDescription
            throw MitmproxyError.binaryNotFound
        }

        let caManager = ProxyCAManager(configDirectory: config.configDirectory)
        let proxyScope = "\(config.listenHost):\(config.listenPort)"
        var requirements: [SecurityPolicyRequirement] = []
        if let scope = config.listenerIsolationScope {
            requirements.append(SecurityPolicyRequirement(.networkIsolation, scope: scope))
        }
        requirements += [
            SecurityPolicyRequirement(.tlsDecryption, scope: proxyScope),
            SecurityPolicyRequirement(.trafficAnalysis, scope: proxyScope)
        ]
        if config.mode == .transparent {
            requirements.append(SecurityPolicyRequirement(.networkSharing, scope: proxyScope))
        }
        let runningOperations = requirements.map(\.operation) + [.networkConfiguration]
        let needsCAGeneration = try caManager.needsGeneration()
        if needsCAGeneration {
            requirements.append(SecurityPolicyRequirement(.manageCertificates, scope: "CA certificate generation"))
        }
        requirements.append(SecurityPolicyRequirement(
            .networkConfiguration, scope: "proxy \(config.mode.rawValue) \(proxyScope)"
        ))

        // Preflight policy without consuming one-shot approvals; then check port availability BEFORE consuming (UAT-07 & UAT-08).
        let preflightNow = Date()
        for req in requirements {
            let decision = try await securityPolicy.evaluate(
                req.operation,
                scope: req.scope,
                now: preflightNow,
                operationApproved: false,
                deferAllowedDecision: true
            )
            switch decision {
            case .allowedByPolicy, .allowedByApproval:
                continue
            case .approvalRequired:
                throw SecurityPolicyError.approvalRequired(operation: req.operation, scope: req.scope)
            case .denied:
                throw SecurityPolicyError.operationDenied(operation: req.operation, scope: req.scope)
            }
        }
        if (config.binaryPathOverride == nil || config.forcePortPrecheck),
           !MitmproxyPortProbe.isPortAvailable(host: config.listenHost, port: config.listenPort) {
            let suggested = MitmproxyPortProbe.suggestAvailablePort(host: config.listenHost, excluding: config.listenPort)
            let err = MitmproxyError.portInUse(host: config.listenHost, port: config.listenPort, suggestedPort: suggested)
            lastError = err.localizedDescription
            throw err
        }

        try await securityPolicy.requireAll(requirements)
        guard startRequest == request else { throw CancellationError() }
        try Task.checkCancellation()
        try caManager.prepareForStartup(authorizedGeneration: needsCAGeneration)
        let addonURL = config.configDirectory.appendingPathComponent("networkispr_bridge.py")
        try MitmproxyAddonScript.source.write(to: addonURL, atomically: true, encoding: .utf8)

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: binary)
        var args = [
            "--set", "confdir=\(config.configDirectory.path)",
            "--listen-host", config.listenHost,
            "--listen-port", String(config.listenPort),
            "--mode", config.mode.rawValue,
            "-q",
            "-s", addonURL.path
        ]
        for host in config.passthroughHosts where !host.isEmpty {
            args.append(contentsOf: ["--ignore-hosts", host])
        }
        proc.arguments = args

        let stdoutPipe = Pipe()
        let input = Pipe()
        proc.standardInput = input
        proc.standardOutput = stdoutPipe
        proc.standardError = FileHandle.nullDevice
        proc.terminationHandler = { [weak self] child in
            let status = child.terminationStatus
            Task { await self?.recordUnexpectedExit(request: request, status: status) }
        }

        do {
            try proc.run()
        } catch {
            lastError = error.localizedDescription
            throw MitmproxyError.launchFailed(error.localizedDescription)
        }

        commands = input.fileHandleForWriting
        self.process = proc
        self.runningRequest = request
        self.currentConfig = config
        self.lastError = nil
        self.policyMonitorTask = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
                guard await self?.checkRunningPolicy(request: request, operations: runningOperations) == true else {
                    return
                }
            }
        }

        let handle = stdoutPipe.fileHandleForReading
        self.readerTask = Task.detached(priority: .utility) { [weak self] in
            var buffer = Data()
            while !Task.isCancelled {
                let chunk = handle.availableData
                if chunk.isEmpty { break }
                buffer.append(chunk)
                while let newlineIndex = buffer.firstIndex(of: 0x0A) {
                    let lineData = buffer.subdata(in: buffer.startIndex..<newlineIndex)
                    buffer.removeSubrange(buffer.startIndex...newlineIndex)
                    if let line = String(data: lineData, encoding: .utf8) {
                        await self?.receive(line, session: request)
                    }
                }
            }
            if !buffer.isEmpty, let line = String(data: buffer, encoding: .utf8) {
                await self?.receive(line, session: request)
            }
        }
    }

    public func archiveLocalCA() async throws -> URL {
        try await manageLocalCA(scope: "CA certificate archive") { try $0.archiveLocalCA() }
    }

    public func restoreLocalCA(from archive: URL) async throws {
        try await manageLocalCA(scope: "CA certificate restore") { try $0.restoreLocalCA(from: archive) }
    }

    private func manageLocalCA<Result>(scope: String, perform: (ProxyCAManager) throws -> Result) async throws -> Result {
        guard startRequest == nil, !isStopping, !isArchivingCA, process?.isRunning != true else {
            throw MitmproxyError.alreadyRunning
        }
        isArchivingCA = true
        defer { isArchivingCA = false }
        try await securityPolicy.require(.manageCertificates, scope: scope)
        try Task.checkCancellation()
        return try perform(ProxyCAManager(configDirectory: currentConfig.configDirectory))
    }

    private func checkRunningPolicy(request: UUID, operations: [SecurityOperation]) async -> Bool {
        guard runningRequest == request, process?.isRunning == true else { return false }
        let denial = await securityPolicy.runningDenial(for: operations)
        guard runningRequest == request, process?.isRunning == true, !Task.isCancelled else { return false }
        let message: String
        switch denial {
        case .unreadable:
            message = "The proxy stopped because the security policy could not be read."
        case .denied:
            message = "The proxy stopped because the security policy denied an active operation."
        case nil:
            return true
        }
        // Release the monitor before stopping so the shutdown grace period can still run.
        policyMonitorTask = nil
        lastError = Localization.current.text(message)
        await stop()
        return false
    }

    private func recordUnexpectedExit(request: UUID, status: Int32) {
        guard runningRequest == request, !isStopping else { return }
        runningRequest = nil
        pausedMessages.removeAll()
        commands = nil
        process = nil
        policyMonitorTask?.cancel()
        policyMonitorTask = nil
        lastError = Localization.current.format("mitmdumpが終了しました（終了コード %@）。", String(status))
    }

    @discardableResult
    public func stopAndConfirm() async -> SecurityPolicyEngine.StopPhase {
        startRequest = nil
        runningRequest = nil
        pausedMessages.removeAll()
        commands = nil
        guard !isStopping else { return .unconfirmed }
        isStopping = true
        defer { isStopping = false }
        policyMonitorTask?.cancel()
        policyMonitorTask = nil
        readerTask?.cancel()
        readerTask = nil
        guard let proc = process else { return .succeeded }
        if proc.isRunning {
            proc.terminate()
            let deadline = Date().addingTimeInterval(2.0)
            while proc.isRunning && Date() < deadline {
                try? await Task.sleep(for: .milliseconds(50))
            }
            if proc.isRunning {
                guard kill(proc.processIdentifier, SIGKILL) == 0 || errno == ESRCH else { return .failed }
                // A delivered signal is not an observed exit. Keep ownership until confirmed.
                for _ in 0..<20 where proc.isRunning {
                    try? await Task.sleep(for: .milliseconds(50))
                }
                if !proc.isRunning { process = nil }
                return .timeout
            }
        }
        process = nil
        return .succeeded
    }

    public func stop() async {
        _ = await stopAndConfirm()
    }

    private func applyRetentionIfNeeded(now: Date = Date()) async {
        if let lastRetentionCheck, now.timeIntervalSince(lastRetentionCheck) < 60 { return }
        lastRetentionCheck = now
        do {
            try await database.runAutomaticRetentionIfDue(now: now)
        } catch is CancellationError {
            return
        } catch {
            lastError = Localization.current.text("HTTPフローの自動整理を実行できませんでした。")
        }
    }

    public func ingestLine(_ line: String) async {
        guard let event = MitmproxyEventParser.parseLine(line) else { return }
        do {
            switch event {
            case .flow(let flow):
                await applyRetentionIfNeeded()
                var merged = flow
                if let existing = try await database.fetchFlow(id: flow.id), !existing.webSocketFrames.isEmpty {
                    merged = HTTPFlow(
                        id: flow.id,
                        startedAt: flow.startedAt,
                        durationMs: flow.durationMs,
                        method: flow.method,
                        scheme: flow.scheme,
                        host: flow.host,
                        port: flow.port,
                        path: flow.path,
                        httpVersion: flow.httpVersion,
                        clientAddress: flow.clientAddress,
                        serverAddress: flow.serverAddress,
                        requestHeaders: flow.requestHeaders,
                        requestBody: flow.requestBody,
                        statusCode: flow.statusCode,
                        reasonPhrase: flow.reasonPhrase,
                        responseHeaders: flow.responseHeaders,
                        responseBody: flow.responseBody,
                        tlsState: flow.tlsState,
                        webSocketFrames: existing.webSocketFrames,
                        tags: flow.tags,
                        note: flow.note
                    )
                }
                try await database.upsert(merged)
                capturedCount += 1

            case .webSocketFrame(let frame):
                if let existing = try await database.fetchFlow(id: frame.flowID) {
                    var frames = existing.webSocketFrames
                    frames.append(frame)
                    let updated = HTTPFlow(
                        id: existing.id,
                        startedAt: existing.startedAt,
                        durationMs: existing.durationMs,
                        method: existing.method,
                        scheme: existing.scheme,
                        host: existing.host,
                        port: existing.port,
                        path: existing.path,
                        httpVersion: existing.httpVersion,
                        clientAddress: existing.clientAddress,
                        serverAddress: existing.serverAddress,
                        requestHeaders: existing.requestHeaders,
                        requestBody: existing.requestBody,
                        statusCode: existing.statusCode,
                        reasonPhrase: existing.reasonPhrase,
                        responseHeaders: existing.responseHeaders,
                        responseBody: existing.responseBody,
                        tlsState: existing.tlsState,
                        webSocketFrames: frames,
                        tags: existing.tags,
                        note: existing.note
                    )
                    try await database.upsert(updated)
                }

            case .tlsFailure(let flowID, let host, let reason, let timestamp):
                let failedFlow = HTTPFlow(
                    id: flowID,
                    startedAt: timestamp,
                    durationMs: 0,
                    method: "CONNECT",
                    scheme: "https",
                    host: host,
                    port: 443,
                    path: "/",
                    httpVersion: "TLS",
                    tlsState: .failed(reason: reason),
                    tags: ["tls-failed"]
                )
                try await database.upsert(failedFlow)
                capturedCount += 1
            }
        } catch {
            lastError = error.localizedDescription
        }
    }
}

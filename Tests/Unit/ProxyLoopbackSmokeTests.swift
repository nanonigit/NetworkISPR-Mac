import XCTest
@testable import NetworkISPRCore

final class ProxyLoopbackSmokeTests: XCTestCase {
    private struct Administrator: SecurityPolicyAdminAuthorizing {
        func authorizePolicyChange() async -> Bool { true }
    }

    private struct Ports: Decodable {
        let http: Int
        let https: Int
        let proxy: Int
    }

    func testLocalHTTPAndHTTPSFlowsSurviveProxyStop() async throws {
        guard let executable = ProcessInfo.processInfo.environment["NETWORKISPR_SMOKE_MITMDUMP"] else {
            throw XCTSkip("Set NETWORKISPR_SMOKE_MITMDUMP to run the opt-in loopback test.")
        }
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let ca = directory.appendingPathComponent("origin-ca.pem")
        let key = directory.appendingPathComponent("origin-key.pem")
        let requestConfig = directory.appendingPathComponent("request.cnf")
        try """
        [req]
        distinguished_name = dn
        prompt = no
        x509_extensions = extensions
        [dn]
        CN = 127.0.0.1
        [extensions]
        subjectAltName = IP:127.0.0.1
        basicConstraints = critical,CA:TRUE
        keyUsage = critical,digitalSignature,keyEncipherment,keyCertSign
        """.write(to: requestConfig, atomically: true, encoding: .utf8)
        let openssl = try run("/usr/bin/openssl", [
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-config", requestConfig.path, "-keyout", key.path, "-out", ca.path
        ])
        XCTAssertEqual(openssl.status, 0, openssl.output)
        guard openssl.status == 0 else { return }

        let origin = Process()
        let stdout = Pipe()
        origin.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        origin.arguments = ["-u", "-c", Self.originSource, ca.path, key.path]
        origin.standardOutput = stdout
        try origin.run()
        defer {
            if origin.isRunning { origin.terminate() }
            origin.waitUntilExit()
        }
        let ports = try JSONDecoder().decode(Ports.self, from: stdout.fileHandleForReading.availableData)

        let configDirectory = directory.appendingPathComponent("proxy", isDirectory: true)
        try FileManager.default.createDirectory(at: configDirectory, withIntermediateDirectories: false)
        try "ssl_verify_upstream_trusted_ca: \"\(ca.path)\"\n"
            .write(to: configDirectory.appendingPathComponent("config.yaml"), atomically: true, encoding: .utf8)
        let policy = SecurityPolicyEngine(fileURL: nil, administratorAuthorizer: Administrator())
        try await policy.setActiveProfile(.testing)
        try await policy.setDisposition(.allow, for: .manageCertificates, in: .testing)
        let database = try FlowDatabase(fileURL: directory.appendingPathComponent("flows.sqlite"), securityPolicy: policy)
        let service = MitmproxyService(database: database, securityPolicy: policy)
        try await service.start(config: MitmproxyConfig(
            listenPort: ports.proxy, configDirectory: configDirectory, binaryPathOverride: executable
        ))

        let proxy = ["--proxy", "http://127.0.0.1:\(ports.proxy)", "--noproxy", ""]
        let http = "http://127.0.0.1:\(ports.http)/verify-http"
        let https = "https://127.0.0.1:\(ports.https)/verify-tls"
        let proxyCA = ProxyCAManager(configDirectory: configDirectory).certificatePEMURL

        do {
            var response = (status: Int32(-1), output: "")
            for _ in 0..<50 {
                response = try curl(proxy + [http])
                if response.status == 0 { break }
                try await Task.sleep(for: .milliseconds(100))
            }
            XCTAssertEqual(response.status, 0, response.output)
            XCTAssertEqual(response.output, "NetworkISPR loopback fixture")

            let tlsResponse = try curl(proxy + ["--cacert", proxyCA.path, https])
            XCTAssertEqual(tlsResponse.status, 0, tlsResponse.output)
            XCTAssertEqual(tlsResponse.output, "NetworkISPR loopback fixture")
            var flows: [HTTPFlow] = []
            for _ in 0..<50 {
                flows = try await database.fetchFlows(query: FlowQuery())
                if flows.contains(where: { $0.path == "/verify-tls" }) { break }
                try await Task.sleep(for: .milliseconds(50))
            }
            XCTAssertTrue(flows.contains { $0.path == "/verify-http" && $0.statusCode == 200 })
            let tlsFlow = try XCTUnwrap(flows.first { $0.path == "/verify-tls" })
            XCTAssertEqual(tlsFlow.statusCode, 200)
            switch tlsFlow.tlsState {
            case .decrypted: break
            default: XCTFail("The HTTPS response must be recorded as decrypted.")
            }
        } catch {
            await service.stop()
            throw error
        }
        await service.stop()
        let stopped = await service.status()
        XCTAssertFalse(stopped.isRunning)
        XCTAssertNil(stopped.lastError)
        let persisted = try await database.fetchFlows(query: FlowQuery())
        XCTAssertEqual(Set(persisted.map(\.path)), ["/verify-http", "/verify-tls"])
        XCTAssertEqual(try curl(proxy + [http]).status, 7)
        XCTAssertEqual(try curl(["--proxy", "", "--noproxy", "*", http]).output, "NetworkISPR loopback fixture")
    }

    private func curl(_ arguments: [String]) throws -> (status: Int32, output: String) {
        try run("/usr/bin/curl", ["--disable", "--fail", "--silent", "--show-error", "--max-time", "2"] + arguments)
    }

    private func run(_ executable: String, _ arguments: [String]) throws -> (status: Int32, output: String) {
        let process = Process()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardOutput = output
        process.standardError = output
        try process.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    private static let originSource = """
    import http.server as http_server
    import json, signal, socket, ssl, sys, threading

    class Handler(http_server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"NetworkISPR loopback fixture"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    http = http_server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    https = http_server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(sys.argv[1], sys.argv[2])
    https.socket = context.wrap_socket(https.socket, server_side=True)
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        proxy_port = reserved.getsockname()[1]
    for server in (http, https):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print(json.dumps(dict(http=http.server_port, https=https.server_port, proxy=proxy_port)), flush=True)
    signal.pause()
    """
}

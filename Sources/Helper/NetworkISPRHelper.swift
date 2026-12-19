import Foundation
import Darwin
import NetworkISPRCore

@main
enum NetworkISPRHelper {
    static func main() {
        if CommandLine.arguments.dropFirst() == ["--check-signature"] {
            do { _ = try HelperTrustConfiguration.currentHelper(); exit(0) }
            catch { fail(error.localizedDescription, code: 78) }
        }
        guard CommandLine.arguments.count == 1, geteuid() == 0 else {
            fail("The capture helper requires root and approved launchd registration.", code: 77)
        }
        let trust: HelperTrustConfiguration
        do { trust = try HelperTrustConfiguration.currentHelper() }
        catch { fail(error.localizedDescription, code: 78) }
        let broker = HelperCaptureBroker()
        let delegate = CaptureListenerDelegate(broker: broker)
        let listener = trust.makeHelperListener()
        listener.delegate = delegate
        let leaseMonitor = Task {
            while !Task.isCancelled {
                await broker.expire()
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
            }
        }
        let policyDelegate = PolicyListener()
        let policyListener = trust.makePolicyListener()
        policyListener.delegate = policyDelegate
        policyListener.resume()
        listener.resume()
        withExtendedLifetime((listener, delegate, leaseMonitor, policyListener, policyDelegate)) { dispatchMain() }
    }

    private static func fail(_ message: String, code: Int32) -> Never {
        FileHandle.standardError.write(Data((message + "\n").utf8))
        exit(code)
    }
}

private final class CaptureListenerDelegate: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    private let broker: HelperCaptureBroker
    private let lock = NSLock()
    private var connections = 0
    init(broker: HelperCaptureBroker) { self.broker = broker }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        lock.lock()
        guard connections < 4 else { lock.unlock(); return false }
        connections += 1
        lock.unlock()
        guard let session = try? HelperConnectionSession(broker: broker, callerUID: connection.effectiveUserIdentifier) else {
            releaseConnection()
            return false
        }
        let endpoint = CaptureEndpoint(session: session) { [weak self] in self?.releaseConnection() }
        connection.exportedInterface = NSXPCInterface(with: HelperCaptureXPC.self)
        connection.exportedObject = endpoint
        connection.interruptionHandler = { [weak connection] in
            endpoint.close()
            connection?.invalidate()
        }
        connection.invalidationHandler = { endpoint.close() }
        connection.resume()
        return true
    }

    private func releaseConnection() {
        lock.lock(); connections -= 1; lock.unlock()
    }
}

private final class CaptureEndpoint: NSObject, HelperCaptureXPC, @unchecked Sendable {
    private let gate = HelperRequestGate()
    private let session: HelperConnectionSession
    private let onClose: @Sendable () -> Void
    init(session: HelperConnectionSession, onClose: @escaping @Sendable () -> Void) {
        self.session = session
        self.onClose = onClose
    }

    func perform(_ request: Data, withReply reply: @escaping @Sendable (Data?, NSError?) -> Void) {
        guard gate.begin(byteCount: request.count) else {
            reply(nil, wireError(HelperIPCError.requestInProgress))
            return
        }
        Task {
            defer { gate.finish() }
            do { reply(try await session.handle(request), nil) }
            catch { reply(nil, wireError(error)) }
        }
    }

    func close() {
        guard gate.close() else { return }
        onClose()
        Task { await session.close() }
    }

    private func wireError(_ error: Error) -> NSError {
        let message = (error as? HelperIPCError)?.rawValue
            ?? (error as? HelperCaptureError)?.rawValue ?? error.localizedDescription
        return NSError(domain: HelperTrustConfiguration.helperIdentifier, code: 1,
                       userInfo: [NSLocalizedDescriptionKey: message])
    }
}

import Foundation
import ServiceManagement

public enum HelperRegistrationStatus: Sendable {
    case notRegistered, enabled, requiresApproval, notFound, unknown

    /// Read-only. Creating an SMAppService descriptor and reading status does not register it.
    public static func read() -> HelperRegistrationStatus {
        switch SMAppService.daemon(plistName: HelperTrustConfiguration.helperIdentifier + ".plist").status {
        case .notRegistered: .notRegistered
        case .enabled: .enabled
        case .requiresApproval: .requiresApproval
        case .notFound: .notFound
        @unknown default: .unknown
        }
    }

    public var localizedDescription: String {
        let key: String
        switch self {
        case .notRegistered: key = "未登録（現在の利用者の権限で取得）"
        case .enabled: key = "OS登録は有効（接続時に署名を検証）"
        case .requiresApproval: key = "OSの承認待ち（現在の利用者の権限で取得）"
        case .notFound: key = "ヘルパー構成が見つかりません"
        case .unknown: key = "ヘルパーの登録状態は不明です"
        }
        return Localization.current.text(key)
    }
}

protocol CaptureBackend: Sendable {
    func start(interface: String, directory: URL, authorized: Bool, clientIPv4: String?) async throws
    func stop() async throws
    func status() async -> CaptureStatus
    func setStorageLimitMode(_ mode: PCAPStorageLimitMode) async
}

extension CaptureEngine: CaptureBackend {}
extension HelperCapturePipeline: CaptureBackend {}

/// Routes the app's capture request without installing helpers or changing network settings.
public actor CaptureService {
    static func operations(usesHelper: Bool) -> [SecurityOperation] {
        var operations: [SecurityOperation] = [.selectNetworkInterface, .packetCapture, .trafficAnalysis]
        if usesHelper { operations.append(.usePrivilegedHelper) }
        return operations
    }

    private let local: any CaptureBackend
    private let helper: any CaptureBackend
    private let registration: @Sendable () -> HelperRegistrationStatus
    private let securityPolicy: SecurityPolicyEngine
    private var active: any CaptureBackend
    private var starting = false
    private var generation: UUID?
    private var pendingStart: Task<Void, Error>?
    private var pendingStop: Task<Void, Error>?
    private var policyMonitorTask: Task<Void, Never>?
    private var monitoredCapture: UUID?
    private var policyStopFailure: String?

    public init(securityPolicy: SecurityPolicyEngine = SecurityPolicyEngine(fileURL: SecurityPolicyEngine.defaultFileURL)) {
        let engine = CaptureEngine(securityPolicy: securityPolicy)
        local = engine
        active = engine
        helper = HelperCapturePipeline(securityPolicy: securityPolicy)
        registration = { HelperRegistrationStatus.read() }
        self.securityPolicy = securityPolicy
    }

    init(local: any CaptureBackend, helper: any CaptureBackend,
         registration: @escaping @Sendable () -> HelperRegistrationStatus,
         securityPolicy: SecurityPolicyEngine) {
        self.local = local
        self.helper = helper
        self.active = local
        self.registration = registration
        self.securityPolicy = securityPolicy
    }

    public func setStorageLimitMode(_ mode: PCAPStorageLimitMode) async {
        await local.setStorageLimitMode(mode)
        await helper.setStorageLimitMode(mode)
    }

    public func start(interface: String, directory: URL, authorized: Bool, clientIPv4: String? = nil) async throws {
        try Task.checkCancellation()
        guard authorized else { throw HelperCaptureError.permissionRequired }
        guard !starting, pendingStop == nil else { throw HelperClientError.busy }
        let token = UUID()
        generation = token
        starting = true
        defer { starting = false; pendingStart = nil }
        guard !(await active.status()).isRunning else { throw HelperClientError.busy }
        guard generation == token else { throw CancellationError() }
        try Task.checkCancellation()
        if let clientIPv4 { try CaptureClientFilter.validate(clientIPv4) }
        let usesHelper = registration() == .enabled
        let requirements = Self.operations(usesHelper: usesHelper).map {
            SecurityPolicyRequirement($0, scope: interface)
        }
        try await securityPolicy.requireAll(requirements)
        guard generation == token else { throw CancellationError() }
        try Task.checkCancellation()
        let chosen = usesHelper ? helper : local
        active = chosen
        let operation = Task { try await chosen.start(interface: interface, directory: directory, authorized: true, clientIPv4: clientIPv4) }
        pendingStart = operation
        do {
            try await withTaskCancellationHandler {
                try await operation.value
                try Task.checkCancellation()
                guard generation == token else { throw CancellationError() }
            } onCancel: { operation.cancel() }
        } catch {
            let primary = error
            if Task.isCancelled {
                do { try await chosen.stop() }
                catch { throw CaptureFileError.invalid(primary.localizedDescription + "\n" + error.localizedDescription) }
            }
            throw primary
        }
        policyStopFailure = nil
        policyMonitorTask?.cancel()
        monitoredCapture = token
        let operations = requirements.map(\.operation)
        policyMonitorTask = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
                guard await self?.checkRunningPolicy(capture: token, operations: operations) == true else { return }
            }
        }
    }

    private func checkRunningPolicy(capture: UUID, operations: [SecurityOperation]) async -> Bool {
        guard monitoredCapture == capture, await active.status().isRunning else { return false }
        let denial = await securityPolicy.runningDenial(for: operations)
        guard monitoredCapture == capture, !Task.isCancelled else { return false }
        let message: String
        switch denial {
        case .unreadable: message = "Capture stopped because the security policy could not be read."
        case .denied: message = "Capture stopped because the security policy denied an active operation."
        case nil: return true
        }
        policyMonitorTask = nil
        policyStopFailure = Localization.current.text(message)
        do {
            try await stop()
        } catch {
            policyStopFailure = Localization.current.text(message) + "\n" + error.localizedDescription
        }
        return false
    }

    public func stop() async throws {
        if let pendingStop { return try await pendingStop.value }
        generation = nil
        monitoredCapture = nil
        policyMonitorTask?.cancel()
        policyMonitorTask = nil
        let start = pendingStart
        let backend = active
        start?.cancel()
        let operation = Task {
            var errors: [String] = []
            do { try await backend.stop() }
            catch { errors.append(error.localizedDescription) }
            // Startup failures remain delivered to start()'s caller; joining prevents resurrection after stop.
            if let start {
                _ = await start.result
                // A synchronous backend may finish opening after the first stop was queued.
                do { try await backend.stop() }
                catch { errors.append(error.localizedDescription) }
            }
            if !errors.isEmpty { throw CaptureFileError.invalid(errors.joined(separator: "\n")) }
        }
        pendingStop = operation
        defer { pendingStop = nil }
        try await operation.value
    }

    public func status() async -> CaptureStatus {
        var status = await active.status()
        if let policyStopFailure { status.failure = policyStopFailure }
        return status
    }
}

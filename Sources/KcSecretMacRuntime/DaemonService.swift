#if os(macOS)
import CoreGraphics
import CryptoKit
import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage

/// Checks whether the current macOS GUI console session is locked (`CGSSessionScreenIsLocked`).
/// Fails closed (treats nil/unavailable session dictionary as locked).
public protocol ScreenLockDetector: Sendable {
    func isScreenLocked() -> Bool
}

public struct MacScreenLockDetector: ScreenLockDetector {
    public init() {}

    public func isScreenLocked() -> Bool {
        Self.evaluateSessionDictionary(CGSessionCopyCurrentDictionary() as? [String: Any])
    }

    /// Evaluates a `CGSessionCopyCurrentDictionary()` snapshot safely with fail-closed semantics:
    /// - Missing dictionary, non-console session (`kCGSSessionOnConsoleKey != true`), or incomplete login
    ///   (`kCGSessionLoginDoneKey != true`, note Apple's single-S key name) is treated as locked (`true`).
    /// - When the console session is active and logged in, macOS omits `CGSSessionScreenIsLocked` (`nil`)
    ///   while unlocked and sets it to `true` (`1`) only while locked.
    public static func evaluateSessionDictionary(_ dict: [String: Any]?) -> Bool {
        guard let dict else {
            return true
        }
        guard boolValue(dict[kCGSessionOnConsoleKey as String]) == true,
              boolValue(dict[kCGSessionLoginDoneKey as String]) == true
        else {
            return true
        }
        return boolValue(dict["CGSSessionScreenIsLocked"]) ?? false
    }

    private static func boolValue(_ raw: Any?) -> Bool? {
        if let flag = raw as? Bool {
            return flag
        }
        if let number = raw as? NSNumber {
            return number.boolValue
        }
        return nil
    }
}

/// Interactive UI delegate invoked by `DaemonService` when a CLI/agent requests approval
/// (e.g. `KCSecretMac` menu bar approval card with [Touch ID로 승인] / [5분간 허용] / [거절]).
public protocol InteractiveApprovalHandler: Sendable {
    func requestInteractiveApproval(_ request: ApprovalRequest) -> ApprovalDecision
    func cancelPendingApproval(requestID: UUID)
}

public extension InteractiveApprovalHandler {
    func cancelPendingApproval(requestID: UUID) {}
}

/// Interactive UI delegate for `kc-secret request` secret entry via `KCSecretMac`.
public protocol InteractiveSecretEntryHandler: Sendable {
    func requestSecretEntry(keyName: String, reason: String?, peer: IPCPeerContext) -> String?
}

private final class BoundedRedactedBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    private let limitBytes: Int
    private var truncated = false

    init(limitBytes: Int = 512 * 1024) {
        self.limitBytes = limitBytes
    }

    func append(_ chunk: Data) {
        guard !chunk.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }
        let remaining = limitBytes - data.count
        if remaining > 0 {
            data.append(chunk.prefix(remaining))
        }
        if chunk.count > remaining {
            truncated = true
        }
    }

    func stringValue() -> String {
        lock.lock()
        defer { lock.unlock() }
        var text = String(decoding: data, as: UTF8.self)
        if truncated {
            text += "\n...[truncated]..."
        }
        return text
    }
}

/// Core daemon request handler connecting Unix Domain Socket IPC, Encrypted Vault,
/// Capability Leases, `LoginKeychainBridgeStore`, `SealedDropService`, brokered process/HTTP execution,
/// and local/remote approval orchestration.
public final class DaemonService: @unchecked Sendable {
    public let store: any SecretStore
    public let auditLog: AuditLogStore
    public let cache: SessionApprovalCache
    public let localAuthenticator: any LocalAuthenticator
    public let remoteChannel: (any RemoteApprovalChannel)?
    public let screenLockDetector: any ScreenLockDetector
    public let swiftailProvider: SwiftailTransportProvider?
    public let interactiveApproval: (any InteractiveApprovalHandler)?
    public let interactiveSecretEntry: (any InteractiveSecretEntryHandler)?
    public let leaseRegistry: CapabilityLeaseRegistry
    public let loginBridgeStore: LoginKeychainBridgeStore?
    public let sealedDropService: SealedDropService
    public let processExecutor: (any ProcessExecutor)?
    public let webHTTPClient: any WebHTTPClient
    public let masterKeyringStore: (any MasterKeyringStore)?
    public let remoteWebLauncher: (@Sendable (IPCRemoteWebStartRequest, IPCPeerContext) -> IPCResponseEnvelope)?
    public let baseDropURLProvider: @Sendable () -> String
    /// Invoked after a daemon request that may have mutated the vault (save/delete/migrate/remote entry).
    /// Callers MUST treat it as a hint and coalesce; it can fire on any thread.
    public let onVaultDidMutate: (@Sendable () -> Void)?
    /// Pins `authorize_action`, `consume_action` and `revoke_all_leases` to kernel-attested, Developer-ID-signed
    /// first-party callers. Ad-hoc signed or unknown peers are rejected before any approval UI is shown.
    public let privilegedActionPeerPolicy: @Sendable (IPCPeerContext) -> Bool

    public static let privilegedActionSigningIDs: Set<String> = [
        "com.kakao.mac-cu", "com.oozoofrog.Oozoofrog", "dev.oozoofrog.KCSecretMac",
    ]

    public static let defaultPrivilegedActionPeerPolicy: @Sendable (IPCPeerContext) -> Bool = { peer in
        peer.isAppleGenericSigned
            && !peer.isAdHoc
            && peer.teamIdentifier == "HY47J4787Q"
            && privilegedActionSigningIDs.contains(peer.signingIdentifier ?? "")
    }

    private let settingsLock = NSLock()
    private var settings: RemoteSecuritySettings

    /// Revocation epochs. `authorize_action` snapshots them before approval and refuses to issue a lease if a
    /// revoke happened while the owner was still deciding.
    private let generationLock = NSLock()
    private var revokeAllGeneration: UInt64 = 0
    private var revokeUIAppGeneration: UInt64 = 0

    /// Maps an in-flight `authorize_action` IPC request ID to its `ApprovalRequest.id` so a client disconnect
    /// can cancel the pending approval prompt. `disconnectedRequestIDs` records disconnects that were observed.
    private var inFlightApprovals: [UUID: UUID] = [:]
    private var disconnectedRequestIDs = Set<UUID>()
    private var unlocked: Bool
    private let now: @Sendable () -> Date

    public init(
        store: any SecretStore,
        auditLog: AuditLogStore = AuditLogStore(),
        cache: SessionApprovalCache = SessionApprovalCache(),
        localAuthenticator: any LocalAuthenticator = SystemLocalAuthenticator(),
        remoteChannel: (any RemoteApprovalChannel)? = nil,
        screenLockDetector: any ScreenLockDetector = MacScreenLockDetector(),
        swiftailProvider: SwiftailTransportProvider? = nil,
        interactiveApproval: (any InteractiveApprovalHandler)? = nil,
        interactiveSecretEntry: (any InteractiveSecretEntryHandler)? = nil,
        leaseRegistry: CapabilityLeaseRegistry = CapabilityLeaseRegistry(),
        loginBridgeStore: LoginKeychainBridgeStore? = nil,
        sealedDropService: SealedDropService = SealedDropService(),
        processExecutor: (any ProcessExecutor)? = nil,
        webHTTPClient: any WebHTTPClient = URLSessionWebHTTPClient(),
        masterKeyringStore: (any MasterKeyringStore)? = nil,
        remoteWebLauncher: (@Sendable (IPCRemoteWebStartRequest, IPCPeerContext) -> IPCResponseEnvelope)? = nil,
        baseDropURLProvider: @escaping @Sendable () -> String = { "https://127.0.0.1" },
        settings: RemoteSecuritySettings = RemoteSecuritySettings(),
        initiallyUnlocked: Bool = false,
        now: @escaping @Sendable () -> Date = { Date() },
        onVaultDidMutate: (@Sendable () -> Void)? = nil,
        privilegedActionPeerPolicy: @escaping @Sendable (IPCPeerContext) -> Bool = DaemonService.defaultPrivilegedActionPeerPolicy
    ) {
        self.onVaultDidMutate = onVaultDidMutate
        self.privilegedActionPeerPolicy = privilegedActionPeerPolicy
        self.store = store
        self.auditLog = auditLog
        self.cache = cache
        self.localAuthenticator = localAuthenticator
        self.remoteChannel = remoteChannel
        self.screenLockDetector = screenLockDetector
        self.swiftailProvider = swiftailProvider
        self.interactiveApproval = interactiveApproval
        self.interactiveSecretEntry = interactiveSecretEntry
        self.leaseRegistry = leaseRegistry
        self.loginBridgeStore = loginBridgeStore
        self.sealedDropService = sealedDropService
        self.processExecutor = processExecutor
        self.webHTTPClient = webHTTPClient
        self.masterKeyringStore = masterKeyringStore
        self.remoteWebLauncher = remoteWebLauncher
        self.baseDropURLProvider = baseDropURLProvider
        self.settings = settings
        self.unlocked = initiallyUnlocked
        self.now = now
    }

    public func currentSettings() -> RemoteSecuritySettings {
        settingsLock.lock()
        defer { settingsLock.unlock() }
        return settings
    }

    public func updateSettings(_ next: RemoteSecuritySettings) {
        settingsLock.lock()
        self.settings = next
        settingsLock.unlock()
    }

    public func isUnlocked() -> Bool {
        settingsLock.lock()
        let flag = unlocked
        settingsLock.unlock()
        return flag && !screenLockDetector.isScreenLocked()
    }

    public func setUnlocked(_ value: Bool) {
        settingsLock.lock()
        self.unlocked = value
        settingsLock.unlock()
        if !value {
            bumpGenerations(all: true)
            cache.invalidate()
            leaseRegistry.revokeAll(reason: "daemon_locked")
            masterKeyringStore?.evictCachedKeys()
        }
    }

    /// Reports a committed vault write (save, delete, one-time consumption, expiry purge) to `onVaultDidMutate`.
    private func notifyVaultMutated() {
        onVaultDidMutate?()
    }

    public func handle(_ request: IPCRequestEnvelope, peer: IPCPeerContext) -> IPCResponseEnvelope {
        switch request.method {
        case .ping:
            return IPCResponseEnvelope(id: request.id, ok: true, exitCode: .ok)

        case .status:
            let count = (try? store.list().count) ?? 0
            let current = currentSettings()
            let swiftailSnap = swiftailProvider?.currentSnapshot() ?? SwiftailNodeSnapshot()
            let status = IPCDaemonStatus(
                vaultRecordCount: count,
                isUnlocked: isUnlocked(),
                remoteUnlockAvailable: remoteChannel?.isAvailable ?? false,
                remoteSystemPasswordFallbackEnabled: current.allowRemoteSystemPasswordFallback,
                allowWatchHighRiskApprovals: current.allowWatchHighRiskApprovals,
                cloudKitSyncEnabled: current.cloudKitSyncEnabled,
                activeLeaseCount: leaseRegistry.activeCount(),
                swiftailState: swiftailSnap.state.rawValue,
                swiftailFQDN: swiftailSnap.fqdn
            )
            return IPCResponseEnvelope(id: request.id, ok: true, exitCode: .ok, daemonStatus: status)

        case .listKeys:
            do {
                let items = try store.list().map(IPCKeyMetadataItem.init(from:))
                return IPCResponseEnvelope(id: request.id, ok: true, exitCode: .ok, keys: items)
            } catch {
                return .failure(
                    id: request.id,
                    exitCode: .generalError,
                    errorCode: .internalError,
                    message: String(describing: error),
                    nextAction: "Run 'kc-secret doctor --json' to inspect vault health."
                )
            }

        case .keyStatus:
            guard let keyName = request.keyStatus?.keyName else {
                return .failure(
                    id: request.id,
                    exitCode: .invalidUsage,
                    errorCode: .invalidUsage,
                    message: "Missing key_status payload.",
                    nextAction: "Pass a valid key name to 'kc-secret status <KEY>'."
                )
            }
            return handleKeyStatus(requestID: request.id, keyName: keyName)

        case .requestSecretEntry:
            guard let entryReq = request.secretEntry else {
                return .failure(
                    id: request.id,
                    exitCode: .invalidUsage,
                    errorCode: .invalidUsage,
                    message: "Missing request_secret_entry payload.",
                    nextAction: "Run 'kc-secret request <KEY> --gui'."
                )
            }
            return handleSecretEntry(requestID: request.id, entryReq: entryReq, peer: peer)

        case .runWithBroker:
            guard let req = request.brokerRun else {
                return .failure(
                    id: request.id,
                    exitCode: .invalidUsage,
                    errorCode: .invalidUsage,
                    message: "Missing run_with_broker payload.",
                    nextAction: "Specify at least one secret key for 'kc-secret run'."
                )
            }
            return handleRunWithBroker(requestID: request.id, req: req, peer: peer)

        case .webLoginWithBroker, .webRequestWithBroker:
            return .failure(
                id: request.id,
                exitCode: .invalidUsage,
                errorCode: .invalidUsage,
                message: "Use http_with_lease or CLI standalone web-login/web-request for HTTP delivery.",
                nextAction: "Issue an http_proxy Capability Lease first."
            )

        case .issueLease:
            guard let req = request.leaseIssue else {
                return .failure(
                    id: request.id,
                    exitCode: .invalidUsage,
                    errorCode: .invalidUsage,
                    message: "Missing issue_lease payload.",
                    nextAction: "Provide keys and allowedActions to 'kc-secret lease issue'."
                )
            }
            return handleIssueLease(requestID: request.id, req: req, peer: peer)

        case .delegateLease:
            guard let req = request.leaseDelegate else {
                return .failure(
                    id: request.id,
                    exitCode: .invalidUsage,
                    errorCode: .invalidUsage,
                    message: "Missing delegate_lease payload.",
                    nextAction: "Provide parentLeaseID, keys, and allowedActions."
                )
            }
            return handleDelegateLease(requestID: request.id, req: req, peer: peer)

        case .revokeLease:
            guard let req = request.leaseRevoke else {
                return .failure(
                    id: request.id,
                    exitCode: .invalidUsage,
                    errorCode: .invalidUsage,
                    message: "Missing revoke_lease payload.",
                    nextAction: "Provide leaseID."
                )
            }
            return handleRevokeLease(requestID: request.id, req: req, peer: peer)

        case .execWithLease:
            guard let req = request.execWithLease else {
                return .failure(
                    id: request.id,
                    exitCode: .invalidUsage,
                    errorCode: .invalidUsage,
                    message: "Missing exec_with_lease payload.",
                    nextAction: "Provide leaseID and command."
                )
            }
            return handleExecWithLease(requestID: request.id, req: req, peer: peer)

        case .httpWithLease:
            guard let req = request.httpWithLease else {
                return .failure(
                    id: request.id,
                    exitCode: .invalidUsage,
                    errorCode: .invalidUsage,
                    message: "Missing http_with_lease payload.",
                    nextAction: "Provide leaseID, keyName, domain, and url."
                )
            }
            return handleHTTPWithLease(requestID: request.id, req: req, peer: peer)

        case .createSealedDrop:
            guard let req = request.sealedDropCreate else {
                return .failure(
                    id: request.id,
                    exitCode: .invalidUsage,
                    errorCode: .invalidUsage,
                    message: "Missing create_sealed_drop payload.",
                    nextAction: "Provide keyName and mode."
                )
            }
            return handleCreateSealedDrop(requestID: request.id, req: req, peer: peer)

        case .bridgeKeychain:
            guard let req = request.bridgeAction else {
                return .failure(
                    id: request.id,
                    exitCode: .invalidUsage,
                    errorCode: .invalidUsage,
                    message: "Missing bridge_keychain payload.",
                    nextAction: "Run 'kc-secret bridge list'."
                )
            }
            return handleBridgeKeychain(requestID: request.id, req: req, peer: peer)

        case .startRemoteWebSession:
            guard let req = request.remoteWebStart else {
                return .failure(
                    id: request.id,
                    exitCode: .invalidUsage,
                    errorCode: .invalidUsage,
                    message: "Missing start_remote_web_session payload.",
                    nextAction: "Run 'kc-secret remote-request <KEY>'."
                )
            }
            if let remoteWebLauncher {
                return remoteWebLauncher(req, peer)
            }
            return .failure(
                id: request.id,
                exitCode: .authUnavailable,
                errorCode: .authUnavailable,
                message: "Remote WebAuthn HTTP server is not attached to this DaemonService.",
                keys: [req.keyName],
                nextAction: "Start KCSecretMac with RemoteWebHTTPServer attached."
            )

        case .authorizeAction:
            guard privilegedActionPeerPolicy(peer) else {
                return rejectUnauthorizedPeer(requestID: request.id, method: "authorize_action", peer: peer)
            }
            guard let req = request.authorizeAction else {
                return .failure(
                    id: request.id,
                    exitCode: .invalidUsage,
                    errorCode: .invalidUsage,
                    message: "Missing authorize_action payload.",
                    nextAction: "Provide kind, subject, operation and parametersDigest."
                )
            }
            return handleAuthorizeAction(requestID: request.id, req: req, peer: peer)

        case .consumeAction:
            guard privilegedActionPeerPolicy(peer) else {
                return rejectUnauthorizedPeer(requestID: request.id, method: "consume_action", peer: peer)
            }
            guard let req = request.consumeAction else {
                return .failure(
                    id: request.id,
                    exitCode: .invalidUsage,
                    errorCode: .invalidUsage,
                    message: "Missing consume_action payload.",
                    nextAction: "Provide leaseId, kind, subject and operation."
                )
            }
            return handleConsumeAction(requestID: request.id, req: req, peer: peer)

        case .revokeAllLeases:
            guard privilegedActionPeerPolicy(peer) else {
                return rejectUnauthorizedPeer(requestID: request.id, method: "revoke_all_leases", peer: peer)
            }
            // A missing payload defaults to a full revoke; stopping is always cheap and never needs approval.
            return handleRevokeAllLeases(
                requestID: request.id,
                req: request.revokeAllLeases ?? IPCRevokeAllLeasesRequest(),
                peer: peer
            )
        }
    }

    // MARK: - Non-secret Action Authorization (mac-pilot UI automation / agent tools)

    private static let protectedUIAppBundleIDs: Set<String> = [
        "com.apple.securityagent",
        "com.apple.localauthentication.uiagent",
        "com.apple.coreautha",
        "com.apple.usernotificationcenter",
        "com.apple.notificationcenterui",
        "com.apple.loginwindow",
        "com.apple.systempreferences",
        "com.apple.keychainaccess",
        "com.apple.passwords",
        "com.apple.tcc.authorizationpromptservice",
        "com.apple.coreservices.uiagent",
        "com.apple.accessibility.universalaccessauthwarn",
        "com.apple.security.keychain-circle-notification",
        "com.apple.authenticationservices.helper",
        "com.apple.authenticationservicescore.authenticationservicesagent",
        "com.apple.passwordmanagerbrowserextensionhelper",
        "com.apple.escrowsecurityalert",
        "dev.oozoofrog.kcsecretmac",
        "com.oozoofrog.oozoofrog",
    ]

    /// Case-insensitive prefixes of OS credential / consent surfaces. `com.apple.safari` is exempt.
    private static let protectedUIAppBundleIDPrefixes: [String] = [
        "com.apple.tcc.",
        "com.apple.localauthentication.",
        "com.apple.authenticationservices",
        "com.apple.security.",
    ]

    static func isProtectedUIAppBundleID(_ rawSubject: String) -> Bool {
        let id = rawSubject.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if id == "com.apple.safari" || id.hasPrefix("com.apple.safari.") { return false }
        if protectedUIAppBundleIDs.contains(id) { return true }
        return protectedUIAppBundleIDPrefixes.contains { id.hasPrefix($0) }
    }

    // MARK: - Revocation generations & client disconnect

    private func bumpGenerations(all: Bool) {
        generationLock.lock()
        if all { revokeAllGeneration &+= 1 }
        revokeUIAppGeneration &+= 1
        generationLock.unlock()
    }

    private func generationSnapshot() -> (all: UInt64, ui: UInt64) {
        generationLock.lock()
        defer { generationLock.unlock() }
        return (revokeAllGeneration, revokeUIAppGeneration)
    }

    /// Called by the IPC server when a client disconnects before its response was written.
    /// Cancels a pending interactive / remote approval for an in-flight `authorize_action`.
    public func handleClientDisconnect(_ request: IPCRequestEnvelope) {
        guard request.method == .authorizeAction else { return }
        generationLock.lock()
        if disconnectedRequestIDs.count > 256 { disconnectedRequestIDs.removeAll() }
        disconnectedRequestIDs.insert(request.id)
        let approvalID = inFlightApprovals[request.id]
        generationLock.unlock()
        if let approvalID {
            interactiveApproval?.cancelPendingApproval(requestID: approvalID)
            (remoteChannel as? HybridApprovalOrchestrator)?.cancelPending(requestID: approvalID)
        }
    }

    private func registerInFlightApproval(requestID: UUID, approvalID: UUID) -> Bool {
        generationLock.lock()
        defer { generationLock.unlock() }
        inFlightApprovals[requestID] = approvalID
        return !disconnectedRequestIDs.contains(requestID)
    }

    private func finishInFlightApproval(requestID: UUID) -> Bool {
        generationLock.lock()
        defer { generationLock.unlock() }
        inFlightApprovals[requestID] = nil
        return disconnectedRequestIDs.remove(requestID) != nil
    }

    private func rejectUnauthorizedPeer(requestID: UUID, method: String, peer: IPCPeerContext) -> IPCResponseEnvelope {
        auditLog.record(AuditEntry(
            timestamp: now(),
            action: method,
            keys: [],
            callerProcess: peer.processName,
            commandSummary: "peer rejected",
            outcome: .denied,
            detail: "privileged action peer policy rejected caller"
        ))
        // `AgentErrorCode` has no dedicated peer error; `.leaseDenied` is the closest existing code.
        return .failure(
            id: requestID,
            exitCode: .generalError,
            errorCode: .leaseDenied,
            message: "Caller is not an authorized first-party peer for '\(method)'.",
            nextAction: "Run this request from a signed Oozoofrog, mac-cu or KCSecretMac process."
        )
    }

    private func handleAuthorizeAction(
        requestID: UUID,
        req: IPCAuthorizeActionRequest,
        peer: IPCPeerContext
    ) -> IPCResponseEnvelope {
        let subject = req.subject.trimmingCharacters(in: .whitespacesAndNewlines)
        let operation = req.operation.trimmingCharacters(in: .whitespacesAndNewlines)
        let parametersDigest = req.parametersDigest.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !subject.isEmpty, !operation.isEmpty, !parametersDigest.isEmpty else {
            return .failure(
                id: requestID,
                exitCode: .invalidUsage,
                errorCode: .invalidUsage,
                message: "subject, operation and parametersDigest must be non-empty.",
                nextAction: "Provide the target, the operation name and the SHA-256 digest of the parameters."
            )
        }
        guard req.risk == "standard" || req.risk == "strict" else {
            return .failure(
                id: requestID,
                exitCode: .invalidUsage,
                errorCode: .invalidUsage,
                message: "risk must be 'standard' or 'strict'.",
                nextAction: "Retry with risk set to 'standard' or 'strict'."
            )
        }

        if req.kind == .macUIApp {
            if Self.isProtectedUIAppBundleID(subject) {
                auditLog.record(AuditEntry(
                    timestamp: now(),
                    action: req.kind.rawValue,
                    keys: [],
                    callerProcess: peer.processName,
                    commandSummary: "[\(operation)] protected target \(subject)",
                    outcome: .denied,
                    detail: "protected macOS or self-approval target"
                ))
                return .failure(
                    id: requestID,
                    exitCode: .approvalDenied,
                    errorCode: .leaseDenied,
                    message: "'\(subject)' is a protected system or approval app and cannot be automated.",
                    nextAction: "Ask the owner to perform this step manually."
                )
            }
            if screenLockDetector.isScreenLocked() {
                return .failure(
                    id: requestID,
                    exitCode: .authUnavailable,
                    errorCode: .authUnavailable,
                    message: "Mac screen is locked; UI automation cannot be authorized while locked",
                    nextAction: "Unlock the Mac, then request authorization again."
                )
            }
        }

        let ttlCap = req.kind == .macUIApp ? 1800 : 300
        let ttl = max(1, min(req.requestedTTLSeconds, ttlCap))
        let maxUses = req.risk == "strict" ? 1 : min(max(1, req.requestedMaxUses), 100)
        let scopeMaterial = "\(req.kind.rawValue)|\(subject.lowercased())|\(operation)|\(parametersDigest)|ttl=\(ttl)|uses=\(maxUses)|risk=\(req.risk)"
        let leaseScopeDigest = SHA256.hash(data: Data(scopeMaterial.utf8)).map { String(format: "%02x", $0) }.joined()

        let currentTime = now()
        let currentSettings = currentSettings()
        let isStrict = req.risk == "strict"
        let cmdSummary = "[\(operation)] \(req.summary) [sha256:\(parametersDigest.prefix(12))]"
        let approvalReq = ApprovalRequest(
            keys: [],
            action: req.kind.rawValue,
            domain: subject,
            reason: req.summary,
            commandSummary: cmdSummary,
            callerProcess: req.onBehalfOf ?? peer.processName,
            callerIdentityDigest: peer.identityDigest,
            requiredAuthLevel: isStrict ? .strict : .standard,
            allowRemoteUnlock: req.allowRemoteUnlock && currentSettings.allowRemoteIOSUnlock,
            preferRemoteUnlock: req.preferRemoteUnlock,
            leaseScopeDigest: leaseScopeDigest,
            allowWatchHighRiskApprovals: currentSettings.allowWatchHighRiskApprovals,
            createdAt: currentTime
        )

        var events: [ApprovalEventPayload] = [
            ApprovalEventPayload(
                event: .pending,
                requestID: approvalReq.id,
                keys: [],
                action: req.kind.rawValue,
                commandSummary: cmdSummary,
                authLevel: approvalReq.requiredAuthLevel
            )
        ]

        let generationsBefore = generationSnapshot()
        guard registerInFlightApproval(requestID: requestID, approvalID: approvalReq.id) else {
            _ = finishInFlightApproval(requestID: requestID)
            return supersededResponse(requestID: requestID, reason: "Client disconnected before approval", events: events)
        }
        let decision = evaluateApproval(request: approvalReq, now: currentTime)
        let clientDisconnected = finishInFlightApproval(requestID: requestID)
        guard case let .approved(method, _, _, deviceName) = decision else {
            return makeApprovalFailureResponse(
                requestID: requestID,
                approvalReq: approvalReq,
                decision: decision,
                actionLabel: req.kind.rawValue,
                peer: peer,
                events: &events
            )
        }
        if clientDisconnected {
            return supersededResponse(requestID: requestID, reason: "Client disconnected before approval", events: events)
        }

        events.append(ApprovalEventPayload(
            event: .granted,
            requestID: approvalReq.id,
            keys: [],
            commandSummary: cmdSummary,
            authLevel: approvalReq.requiredAuthLevel,
            method: method,
            deviceName: deviceName
        ))

        let action: CapabilityActionKind = req.kind == .macUIApp
            ? .uiApp(bundleIDs: [subject], operations: [operation], parametersDigest: parametersDigest)
            : .agentTool(tools: [subject], operations: [operation], parametersDigest: parametersDigest)
        do {
            // A revoke that landed while the owner was approving supersedes this approval.
            let generationsNow = generationSnapshot()
            let superseded = generationsNow.all != generationsBefore.all
                || (req.kind == .macUIApp && generationsNow.ui != generationsBefore.ui)
            if superseded {
                return supersededResponse(requestID: requestID, reason: "Authorization superseded by revoke_all_leases", events: events)
            }
            let record = try leaseRegistry.issueLease(
                keys: [],
                allowedActions: [action],
                holderDigest: peer.identityDigest,
                maxUses: maxUses,
                ttlSeconds: ttl,
                maxDepth: 0
            )
            auditLog.record(AuditEntry(
                timestamp: now(),
                action: req.kind.rawValue,
                keys: [],
                callerProcess: req.onBehalfOf ?? peer.processName,
                commandSummary: "lease=\(record.id.uuidString) \(cmdSummary)",
                outcome: .approved,
                authMethod: method,
                deviceName: deviceName
            ))
            return IPCResponseEnvelope(
                id: requestID,
                ok: true,
                exitCode: .ok,
                actionAuthorized: IPCActionAuthorizedResult(
                    leaseId: record.id,
                    kind: req.kind,
                    subject: subject,
                    operation: operation,
                    parametersDigest: parametersDigest,
                    expiresAt: record.expiresAt,
                    remainingUses: record.remainingUses,
                    authMethod: method.rawValue,
                    approvedByDevice: deviceName
                ),
                events: events
            )
        } catch let error as CapabilityLeaseError {
            return leaseFailureResponse(requestID: requestID, error: error, keys: [])
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .internalError,
                message: String(describing: error),
                nextAction: "Retry.",
                events: events
            )
        }
    }

    private func supersededResponse(
        requestID: UUID,
        reason: String,
        events: [ApprovalEventPayload]
    ) -> IPCResponseEnvelope {
        auditLog.record(AuditEntry(
            timestamp: now(),
            action: "authorize_action",
            keys: [],
            callerProcess: "KCSecretMac",
            commandSummary: "authorization superseded",
            outcome: .denied,
            detail: reason
        ))
        return .failure(
            id: requestID,
            exitCode: .approvalDenied,
            errorCode: .approvalDenied,
            message: reason == "Authorization superseded by revoke_all_leases"
                ? reason : "Authorization cancelled: \(reason)",
            nextAction: "Request authorization again if the action is still needed.",
            events: events
        )
    }

    private func handleConsumeAction(
        requestID: UUID,
        req: IPCConsumeActionRequest,
        peer: IPCPeerContext
    ) -> IPCResponseEnvelope {
        if req.kind == .macUIApp, screenLockDetector.isScreenLocked() {
            let revoked = revokeUIAppLeases(reason: "Mac screen locked")
            return .failure(
                id: requestID,
                exitCode: .approvalDenied,
                errorCode: .leaseRevoked,
                message: "Mac screen is locked; UI automation leases were revoked (\(revoked)).",
                nextAction: "Unlock the Mac and request authorization again."
            )
        }
        do {
            let record = try leaseRegistry.consumeForAction(
                leaseID: req.leaseId,
                callerDigest: peer.identityDigest,
                kind: req.kind,
                subject: req.subject,
                operation: req.operation,
                parametersDigest: req.parametersDigest,
                now: now()
            )
            return IPCResponseEnvelope(
                id: requestID,
                ok: true,
                exitCode: .ok,
                actionConsumed: IPCActionConsumedResult(
                    leaseId: record.id,
                    remainingUses: record.remainingUses,
                    expiresAt: record.expiresAt
                )
            )
        } catch let err as CapabilityLeaseError {
            return leaseFailureResponse(requestID: requestID, error: err, keys: [])
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .internalError,
                message: String(describing: error),
                nextAction: "Verify leaseId."
            )
        }
    }

    private func handleRevokeAllLeases(
        requestID: UUID,
        req: IPCRevokeAllLeasesRequest,
        peer: IPCPeerContext
    ) -> IPCResponseEnvelope {
        let reason = req.reason ?? (req.uiOnly ? "owner_revoke_ui_leases" : "owner_revoke_all_leases")
        let revoked: Int
        bumpGenerations(all: !req.uiOnly)
        if req.uiOnly {
            revoked = leaseRegistry.revokeUIAppLeases(reason: reason, now: now())
        } else {
            revoked = leaseRegistry.revokeAll(reason: reason, now: now())
            cache.invalidate()
        }
        auditLog.record(AuditEntry(
            timestamp: now(),
            action: "revoke_all_leases",
            keys: [],
            callerProcess: peer.processName,
            commandSummary: "revoked=\(revoked) uiOnly=\(req.uiOnly)",
            outcome: .approved,
            detail: reason
        ))
        return IPCResponseEnvelope(
            id: requestID,
            ok: true,
            exitCode: .ok,
            revokeAllResult: IPCRevokeAllLeasesResult(revokedCount: revoked, sessionCacheInvalidated: !req.uiOnly)
        )
    }

    /// Revokes only UI automation leases (e.g. on Mac screen lock). Secret, CLI and HTTP leases stay valid.
    @discardableResult
    public func revokeUIAppLeases(reason: String) -> Int {
        bumpGenerations(all: false)
        let revoked = leaseRegistry.revokeUIAppLeases(reason: reason, now: now())
        if revoked > 0 {
            auditLog.record(AuditEntry(
                timestamp: now(),
                action: "revoke_ui_leases",
                keys: [],
                callerProcess: "KCSecretMac",
                commandSummary: "revoked=\(revoked)",
                outcome: .approved,
                detail: reason
            ))
        }
        return revoked
    }

    // MARK: - Broker Execution & Secret Resolution Helpers

    private struct MetadataScanResult {
        let uniqueKeys: [String]
        let missingKeys: [String]
        let expiredKeys: [String]
        let oneTimeKeys: [String]
        let requiresStrict: Bool
    }

    private func scanMetadata(keys: [String], asOf currentTime: Date) throws -> MetadataScanResult {
        var uniqueKeys: [String] = []
        var seen = Set<String>()
        var missingKeys: [String] = []
        var expiredKeys: [String] = []
        var oneTimeKeys: [String] = []
        var requiresStrict = false

        for rawKey in keys where seen.insert(rawKey).inserted {
            uniqueKeys.append(rawKey)
            guard let meta = try store.metadata(name: rawKey) else {
                missingKeys.append(rawKey)
                continue
            }
            if meta.policy.isExpired(asOf: currentTime) {
                _ = try store.delete(name: rawKey)
                notifyVaultMutated()
                expiredKeys.append(rawKey)
                continue
            }
            if meta.policy.oneTime {
                oneTimeKeys.append(rawKey)
            }
            if meta.policy.effectiveAuthLevel == .strict {
                requiresStrict = true
            }
        }
        return MetadataScanResult(
            uniqueKeys: uniqueKeys,
            missingKeys: missingKeys,
            expiredKeys: expiredKeys,
            oneTimeKeys: oneTimeKeys,
            requiresStrict: requiresStrict
        )
    }

    private func makeApprovalFailureResponse(
        requestID: UUID,
        approvalReq: ApprovalRequest,
        decision: ApprovalDecision,
        actionLabel: String,
        peer: IPCPeerContext,
        events: inout [ApprovalEventPayload]
    ) -> IPCResponseEnvelope {
        switch decision {
        case .approved:
            preconditionFailure("Expected non-approved decision.")

        case let .denied(reason):
            events.append(ApprovalEventPayload(
                event: .denied,
                requestID: approvalReq.id,
                keys: approvalReq.keys,
                commandSummary: approvalReq.commandSummary,
                authLevel: approvalReq.requiredAuthLevel,
                reason: reason
            ))
            auditLog.record(AuditEntry(
                timestamp: now(),
                action: actionLabel,
                keys: approvalReq.keys,
                callerProcess: peer.processName,
                commandSummary: approvalReq.commandSummary,
                outcome: .denied,
                detail: reason
            ))
            return .failure(
                id: requestID,
                exitCode: .approvalDenied,
                errorCode: .approvalDenied,
                message: "Secret access denied (\(reason ?? "rejected by owner")).",
                keys: approvalReq.keys,
                nextAction: "Stop and report to the owner that approval was denied.",
                events: events
            )

        case .timedOut:
            events.append(ApprovalEventPayload(
                event: .timedOut,
                requestID: approvalReq.id,
                keys: approvalReq.keys,
                commandSummary: approvalReq.commandSummary,
                authLevel: approvalReq.requiredAuthLevel
            ))
            auditLog.record(AuditEntry(
                timestamp: now(),
                action: actionLabel,
                keys: approvalReq.keys,
                callerProcess: peer.processName,
                commandSummary: approvalReq.commandSummary,
                outcome: .timedOut
            ))
            return .failure(
                id: requestID,
                exitCode: .approvalTimeout,
                errorCode: .approvalTimeout,
                message: "Secret access approval timed out.",
                keys: approvalReq.keys,
                nextAction: "Ask the owner if you should retry.",
                events: events
            )

        case let .unavailable(reason):
            events.append(ApprovalEventPayload(
                event: .unavailable,
                requestID: approvalReq.id,
                keys: approvalReq.keys,
                commandSummary: approvalReq.commandSummary,
                authLevel: approvalReq.requiredAuthLevel,
                reason: reason
            ))
            auditLog.record(AuditEntry(
                timestamp: now(),
                action: actionLabel,
                keys: approvalReq.keys,
                callerProcess: peer.processName,
                commandSummary: approvalReq.commandSummary,
                outcome: .unavailable,
                detail: reason
            ))
            return .failure(
                id: requestID,
                exitCode: .authUnavailable,
                errorCode: .authUnavailable,
                message: "Secret access authorization unavailable: \(reason)",
                keys: approvalReq.keys,
                nextAction: "Run 'kc-secret doctor --json' or pair an iPhone for remote unlock.",
                events: events
            )
        }
    }

    private func handleRunWithBroker(
        requestID: UUID,
        req: IPCBrokerRunRequest,
        peer: IPCPeerContext
    ) -> IPCResponseEnvelope {
        let currentTime = now()
        var requestedKeys = req.envBindings.map(\.keyName) + req.fdBindings.map(\.keyName)
        if let stdinKey = req.stdinKey { requestedKeys.append(stdinKey) }
        guard !requestedKeys.isEmpty else {
            return .failure(
                id: requestID,
                exitCode: .invalidUsage,
                errorCode: .invalidUsage,
                message: "At least one secret binding (--env, --fd, or --stdin) is required.",
                nextAction: "Pass --env VAR=KEY to 'kc-secret run'."
            )
        }

        let scan: MetadataScanResult
        do {
            scan = try scanMetadata(keys: requestedKeys, asOf: currentTime)
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .internalError,
                message: String(describing: error),
                keys: requestedKeys,
                nextAction: "Run 'kc-secret doctor --json'."
            )
        }

        if !scan.expiredKeys.isEmpty {
            auditLog.record(AuditEntry(
                timestamp: currentTime,
                action: "run_with_broker",
                keys: scan.expiredKeys,
                callerProcess: peer.processName,
                commandSummary: req.command,
                outcome: .expired
            ))
            return .failure(
                id: requestID,
                exitCode: .secretExpired,
                errorCode: .secretExpired,
                message: "Expired key(s) purged: \(scan.expiredKeys.joined(separator: ", "))",
                keys: scan.expiredKeys,
                nextAction: "kc-secret request \(scan.expiredKeys[0]) --gui"
            )
        }

        if !scan.missingKeys.isEmpty {
            auditLog.record(AuditEntry(
                timestamp: currentTime,
                action: "run_with_broker",
                keys: scan.missingKeys,
                callerProcess: peer.processName,
                commandSummary: req.command,
                outcome: .missing
            ))
            return .failure(
                id: requestID,
                exitCode: .missingSecret,
                errorCode: .missingSecret,
                message: "Missing key(s): \(scan.missingKeys.joined(separator: ", "))",
                keys: scan.missingKeys,
                nextAction: "kc-secret request \(scan.missingKeys[0]) --gui"
            )
        }

        let classification = ShellExecutionClassifier.classify(command: req.command, arguments: req.arguments)
        let requiredLevel: SecretAuthLevel = (scan.requiresStrict || classification.isPlaintextEquivalentExec) ? .strict : .standard
        let currentSettings = currentSettings()
        let effectiveReason: String?
        if classification.isPlaintextEquivalentExec {
            let tag = "[HIGH-RISK SHELL/INTERPRETER: \(classification.matchedInterpreter ?? classification.executableBasename)]"
            effectiveReason = req.reason.map { "\(tag) \($0)" } ?? tag
        } else {
            effectiveReason = req.reason
        }

        let cmdSummary = ([req.command] + req.arguments).joined(separator: " ")
        let approvalReq = ApprovalRequest(
            keys: scan.uniqueKeys,
            action: "run_with_broker",
            reason: effectiveReason,
            commandSummary: cmdSummary,
            callerProcess: peer.processName,
            callerIdentityDigest: peer.identityDigest,
            workingDirectory: req.workingDirectory,
            requiredAuthLevel: requiredLevel,
            allowRemoteUnlock: req.allowRemoteUnlock && currentSettings.allowRemoteIOSUnlock,
            preferRemoteUnlock: req.preferRemoteUnlock,
            isPlaintextEquivalentExec: classification.isPlaintextEquivalentExec,
            allowWatchHighRiskApprovals: currentSettings.allowWatchHighRiskApprovals,
            createdAt: currentTime
        )

        var events: [ApprovalEventPayload] = [
            ApprovalEventPayload(
                event: .pending,
                requestID: approvalReq.id,
                keys: scan.uniqueKeys,
                action: "run_with_broker",
                commandSummary: cmdSummary,
                authLevel: requiredLevel
            )
        ]

        // Zero-Key-When-Locked path: when Mac is locked & HybridApprovalOrchestrator is present,
        // unwrap ONLY the requested item DEKs via ephemeral X25519 + HPKE from the winning Apple device.
        // If any requested key still lives only in the legacy v0.1 macOS Keychain (not yet migrated to vault.v2.json),
        // it has no wrapped DEK for HPKE: fail cleanly with a migration hint when screen-locked, or fall through to
        // standard Any-One-Device-Wins approval (local Touch ID + remote iPhone/Watch) while the Mac screen is unlocked.
        var hpkePreResolved: [String: String]? = nil
        let decision: ApprovalDecision
        let screenLocked = screenLockDetector.isScreenLocked()
        if (!isUnlocked() || screenLocked),
           req.allowRemoteUnlock,
           currentSettings.allowRemoteIOSUnlock,
           let orchestrator = remoteChannel as? HybridApprovalOrchestrator,
           orchestrator.isAvailable,
           let vault = resolveEncryptedVaultStore() {
            let missingVaultKeys = missingVaultDEKKeys(for: scan.uniqueKeys, in: vault)
            if !missingVaultKeys.isEmpty {
                if screenLocked {
                    let list = missingVaultKeys.joined(separator: ", ")
                    decision = .unavailable(
                        "Legacy v0.1 Keychain key(s) (\(list)) cannot use Locked-Mac HPKE DEK release. Unlock the Mac, run 'kc-secret migrate', and sync CloudKit."
                    )
                } else {
                    decision = evaluateApproval(request: approvalReq, now: currentTime)
                }
            } else {
                do {
                    let lockedRes = try orchestrator.resolveLockedSecretsViaHPKE(
                        keys: scan.uniqueKeys,
                        vault: vault,
                        action: "run_with_broker",
                        reason: effectiveReason,
                        commandSummary: cmdSummary,
                        callerProcess: peer.processName,
                        callerIdentityDigest: peer.identityDigest,
                        workingDirectory: req.workingDirectory,
                        requiredAuthLevel: requiredLevel,
                        isPlaintextEquivalentExec: classification.isPlaintextEquivalentExec,
                        allowWatchHighRiskApprovals: currentSettings.allowWatchHighRiskApprovals
                    )
                    decision = lockedRes.decision
                    if !lockedRes.secrets.isEmpty {
                        hpkePreResolved = lockedRes.secrets
                    }
                } catch {
                    decision = .unavailable("Locked-Mac HPKE DEK release failed: \(error.localizedDescription)")
                }
            }
        } else {
            decision = evaluateApproval(request: approvalReq, now: currentTime)
        }

        guard case let .approved(method, _, _, deviceName) = decision else {
            return makeApprovalFailureResponse(
                requestID: requestID,
                approvalReq: approvalReq,
                decision: decision,
                actionLabel: "run_with_broker",
                peer: peer,
                events: &events
            )
        }

        events.append(ApprovalEventPayload(
            event: .granted,
            requestID: approvalReq.id,
            keys: scan.uniqueKeys,
            commandSummary: cmdSummary,
            authLevel: requiredLevel,
            method: method,
            deviceName: deviceName
        ))

        do {
            let execResult = try executeWithSecretBindings(
                uniqueKeys: scan.uniqueKeys,
                envBindings: req.envBindings,
                fdBindings: req.fdBindings,
                stdinKey: req.stdinKey,
                command: req.command,
                arguments: req.arguments,
                approvedBy: method,
                deviceName: deviceName,
                preResolvedSecrets: hpkePreResolved
            )

            for key in scan.oneTimeKeys {
                _ = try store.delete(name: key)
                notifyVaultMutated()
            }

            auditLog.record(AuditEntry(
                timestamp: now(),
                action: "run_with_broker",
                keys: scan.uniqueKeys,
                callerProcess: peer.processName,
                commandSummary: cmdSummary,
                outcome: .approved,
                authMethod: method,
                deviceName: deviceName
            ))

            return IPCResponseEnvelope(
                id: requestID,
                ok: true,
                exitCode: .ok,
                execResult: execResult,
                events: events
            )
        } catch let missing as BrokerMissingKeyError {
            return .failure(
                id: requestID,
                exitCode: .missingSecret,
                errorCode: .missingSecret,
                message: "Missing key(s): \(missing.keyName)",
                keys: [missing.keyName],
                nextAction: "kc-secret request \(missing.keyName) --gui",
                events: events
            )
        } catch let procErr as ProcessExecutionError {
            return .failure(
                id: requestID,
                exitCode: AgentExitCode(rawValue: procErr.suggestedExitCode) ?? .generalError,
                errorCode: .internalError,
                message: procErr.description,
                keys: scan.uniqueKeys,
                nextAction: "Check target binary path and permissions.",
                events: events
            )
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .internalError,
                message: String(describing: error),
                keys: scan.uniqueKeys,
                nextAction: "Run 'kc-secret doctor --json'.",
                events: events
            )
        }
    }

    private struct BrokerMissingKeyError: Error {
        let keyName: String
    }

    private func executeWithSecretBindings(
        uniqueKeys: [String],
        envBindings: [IPCEnvBinding],
        fdBindings: [IPCFDBinding],
        stdinKey: String?,
        command: String,
        arguments: [String],
        approvedBy: ApprovalAuthMethod?,
        deviceName: String?,
        preResolvedSecrets: [String: String]? = nil
    ) throws -> IPCExecWithLeaseResult {
        var resolved: [String: String] = [:]
        for key in uniqueKeys {
            if let pre = preResolvedSecrets?[key] {
                resolved[key] = pre
            } else if let secret = try store.get(name: key) {
                resolved[key] = secret
            } else {
                throw BrokerMissingKeyError(keyName: key)
            }
        }

        var envMap: [String: String] = [:]
        for binding in envBindings {
            if let val = resolved[binding.keyName] {
                envMap[binding.envVar] = val
            }
        }
        let fdList: [FileDescriptorSecret] = fdBindings.compactMap { binding in
            guard let val = resolved[binding.keyName] else { return nil }
            return FileDescriptorSecret(envVar: binding.envVar, secret: val)
        }
        let stdinSecret = stdinKey.flatMap { resolved[$0] }
        let delivery = SecretDelivery(
            environment: envMap,
            fileDescriptors: fdList,
            stdinSecret: stdinSecret
        )

        if let processExecutor {
            let exitCode = try processExecutor.execute(command: command, arguments: arguments, delivery: delivery)
            return IPCExecWithLeaseResult(
                childExitCode: exitCode,
                redactedStdout: "",
                redactedStderr: "",
                approvedBy: approvedBy,
                deviceName: deviceName
            )
        }

        let stdoutBuf = BoundedRedactedBuffer()
        let stderrBuf = BoundedRedactedBuffer()
        let redactingExec = RedactingProcessExecutor(
            writeStdoutData: { chunk in stdoutBuf.append(chunk) },
            writeStderrData: { chunk in stderrBuf.append(chunk) }
        )
        let exitCode = try redactingExec.execute(command: command, arguments: arguments, delivery: delivery)
        return IPCExecWithLeaseResult(
            childExitCode: exitCode,
            redactedStdout: stdoutBuf.stringValue(),
            redactedStderr: stderrBuf.stringValue(),
            approvedBy: approvedBy,
            deviceName: deviceName
        )
    }

    // MARK: - Capability Lease Handlers

    private func handleIssueLease(
        requestID: UUID,
        req: IPCLeaseIssueRequest,
        peer: IPCPeerContext
    ) -> IPCResponseEnvelope {
        if req.allowedActions.contains(where: \.isNonSecret) {
            return .failure(
                id: requestID,
                exitCode: .invalidUsage,
                errorCode: .invalidUsage,
                message: "Non-secret action leases must be issued via authorize_action.",
                nextAction: "Use authorize_action from a signed first-party caller."
            )
        }
        let currentTime = now()
        let scan: MetadataScanResult
        do {
            scan = try scanMetadata(keys: req.keys, asOf: currentTime)
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .internalError,
                message: String(describing: error),
                keys: req.keys,
                nextAction: "Run 'kc-secret doctor --json'."
            )
        }

        if !scan.expiredKeys.isEmpty {
            return .failure(
                id: requestID,
                exitCode: .secretExpired,
                errorCode: .secretExpired,
                message: "Expired key(s) purged: \(scan.expiredKeys.joined(separator: ", "))",
                keys: scan.expiredKeys,
                nextAction: "kc-secret request \(scan.expiredKeys[0]) --gui"
            )
        }
        if !scan.missingKeys.isEmpty {
            return .failure(
                id: requestID,
                exitCode: .missingSecret,
                errorCode: .missingSecret,
                message: "Missing key(s): \(scan.missingKeys.joined(separator: ", "))",
                keys: scan.missingKeys,
                nextAction: "kc-secret request \(scan.missingKeys[0]) --gui"
            )
        }

        let includesShellExec = req.allowedActions.contains { action in
            if case let .exec(binaryPaths, allowShell) = action {
                if allowShell { return true }
                return binaryPaths.contains { ShellExecutionClassifier.classify(command: $0).isPlaintextEquivalentExec }
            }
            return false
        }
        let requiredLevel: SecretAuthLevel = (scan.requiresStrict || includesShellExec) ? .strict : .standard
        let currentSettings = currentSettings()
        let scopeDesc = req.allowedActions.map(\.summaryDescription).joined(separator: ";")
        let leaseScopeDigest = "\(scopeDesc)|uses=\(req.maxUses)|ttl=\(req.ttlSeconds)|depth=\(req.maxDepth)"
        let cmdSummary = "lease(\(scopeDesc),uses=\(req.maxUses),ttl=\(req.ttlSeconds)s,depth=\(req.maxDepth))"
        let effectiveReason: String? = includesShellExec
            ? ("[HIGH-RISK SHELL/INTERPRETER LEASE] " + (req.reason ?? ""))
            : req.reason

        let approvalReq = ApprovalRequest(
            keys: scan.uniqueKeys,
            action: "issue_lease",
            reason: effectiveReason,
            commandSummary: cmdSummary,
            callerProcess: peer.processName,
            callerIdentityDigest: peer.identityDigest,
            workingDirectory: req.workingDirectory,
            requiredAuthLevel: requiredLevel,
            allowRemoteUnlock: req.allowRemoteUnlock && currentSettings.allowRemoteIOSUnlock,
            preferRemoteUnlock: req.preferRemoteUnlock,
            leaseScopeDigest: leaseScopeDigest,
            isPlaintextEquivalentExec: includesShellExec,
            allowWatchHighRiskApprovals: currentSettings.allowWatchHighRiskApprovals,
            createdAt: currentTime
        )

        var events: [ApprovalEventPayload] = [
            ApprovalEventPayload(
                event: .pending,
                requestID: approvalReq.id,
                keys: scan.uniqueKeys,
                action: "issue_lease",
                commandSummary: cmdSummary,
                authLevel: requiredLevel
            )
        ]

        let decision = evaluateApproval(request: approvalReq, now: currentTime)
        guard case let .approved(method, _, _, deviceName) = decision else {
            return makeApprovalFailureResponse(
                requestID: requestID,
                approvalReq: approvalReq,
                decision: decision,
                actionLabel: "issue_lease",
                peer: peer,
                events: &events
            )
        }

        events.append(ApprovalEventPayload(
            event: .granted,
            requestID: approvalReq.id,
            keys: scan.uniqueKeys,
            commandSummary: cmdSummary,
            authLevel: requiredLevel,
            method: method,
            deviceName: deviceName
        ))

        do {
            let record = try leaseRegistry.issueLease(
                keys: scan.uniqueKeys,
                allowedActions: req.allowedActions,
                holderDigest: req.recipientDigest ?? peer.identityDigest,
                maxUses: req.maxUses,
                ttlSeconds: req.ttlSeconds,
                maxDepth: req.maxDepth
            )
            auditLog.record(AuditEntry(
                timestamp: now(),
                action: "issue_lease",
                keys: scan.uniqueKeys,
                callerProcess: peer.processName,
                commandSummary: record.id.uuidString,
                outcome: .approved,
                authMethod: method,
                deviceName: deviceName
            ))
            return IPCResponseEnvelope(
                id: requestID,
                ok: true,
                exitCode: .ok,
                leaseIssued: IPCLeaseIssuedResult(
                    leaseID: record.id,
                    expiresAt: record.expiresAt,
                    remainingUses: record.remainingUses,
                    maxDepth: record.maxDepth,
                    depth: record.depth,
                    scopeSummary: record.scopeSummary,
                    approvedBy: method,
                    deviceName: deviceName
                ),
                events: events
            )
        } catch let error as CapabilityLeaseError {
            return .failure(
                id: requestID,
                exitCode: .invalidUsage,
                errorCode: .leaseDenied,
                message: error.description,
                keys: scan.uniqueKeys,
                nextAction: "Check lease keys, actions, and limits.",
                events: events
            )
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .internalError,
                message: String(describing: error),
                keys: scan.uniqueKeys,
                nextAction: "Retry.",
                events: events
            )
        }
    }

    private func handleDelegateLease(
        requestID: UUID,
        req: IPCLeaseDelegateRequest,
        peer: IPCPeerContext
    ) -> IPCResponseEnvelope {
        if req.allowedActions.contains(where: { $0.isNonSecret }) {
            return .failure(
                id: requestID,
                exitCode: .invalidUsage,
                errorCode: .invalidUsage,
                message: "Non-secret action leases cannot be delegated.",
                nextAction: "Request an action lease directly via authorize_action."
            )
        }
        do {
            let child = try leaseRegistry.delegateLease(
                parentLeaseID: req.parentLeaseID,
                callerDigest: peer.identityDigest,
                toHolderDigest: req.toHolderDigest,
                keys: req.keys,
                allowedActions: req.allowedActions,
                uses: req.uses,
                ttlSeconds: req.ttlSeconds
            )
            auditLog.record(AuditEntry(
                timestamp: now(),
                action: "delegate_lease",
                keys: Array(child.allowedKeys).sorted(),
                callerProcess: peer.processName,
                commandSummary: "parent=\(req.parentLeaseID.uuidString)->child=\(child.id.uuidString)",
                outcome: .approved
            ))
            return IPCResponseEnvelope(
                id: requestID,
                ok: true,
                exitCode: .ok,
                leaseIssued: IPCLeaseIssuedResult(
                    leaseID: child.id,
                    expiresAt: child.expiresAt,
                    remainingUses: child.remainingUses,
                    maxDepth: child.maxDepth,
                    depth: child.depth,
                    scopeSummary: child.scopeSummary,
                    approvedBy: .cachedSession,
                    deviceName: nil
                )
            )
        } catch let err as CapabilityLeaseError {
            return leaseFailureResponse(requestID: requestID, error: err, keys: req.keys)
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .internalError,
                message: String(describing: error),
                nextAction: "Check parent lease status."
            )
        }
    }

    private func handleRevokeLease(
        requestID: UUID,
        req: IPCLeaseRevokeRequest,
        peer: IPCPeerContext
    ) -> IPCResponseEnvelope {
        do {
            let revokedIDs = try leaseRegistry.revokeLease(leaseID: req.leaseID, callerDigest: peer.identityDigest)
            auditLog.record(AuditEntry(
                timestamp: now(),
                action: "revoke_lease",
                keys: [],
                callerProcess: peer.processName,
                commandSummary: "revoked=\(revokedIDs.count) root=\(req.leaseID.uuidString)",
                outcome: .approved
            ))
            return IPCResponseEnvelope(id: requestID, ok: true, exitCode: .ok)
        } catch let err as CapabilityLeaseError {
            return leaseFailureResponse(requestID: requestID, error: err, keys: [])
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .internalError,
                message: String(describing: error),
                nextAction: "Verify leaseID."
            )
        }
    }

    private func handleExecWithLease(
        requestID: UUID,
        req: IPCExecWithLeaseRequest,
        peer: IPCPeerContext
    ) -> IPCResponseEnvelope {
        var requestedKeys = req.envBindings.map(\.keyName) + req.fdBindings.map(\.keyName)
        if let stdinKey = req.stdinKey { requestedKeys.append(stdinKey) }
        var seen = Set<String>()
        let uniqueKeys = requestedKeys.filter { seen.insert($0).inserted }

        guard !uniqueKeys.isEmpty else {
            return .failure(
                id: requestID,
                exitCode: .invalidUsage,
                errorCode: .invalidUsage,
                message: "exec_with_lease requires at least one env, fd, or stdin key binding.",
                nextAction: "Pass --env VAR=KEY."
            )
        }

        do {
            _ = try leaseRegistry.consumeForExecution(
                leaseID: req.leaseID,
                callerDigest: peer.identityDigest,
                command: req.command,
                arguments: req.arguments,
                requestedKeys: uniqueKeys
            )
        } catch let err as CapabilityLeaseError {
            return leaseFailureResponse(requestID: requestID, error: err, keys: uniqueKeys)
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .internalError,
                message: String(describing: error),
                nextAction: "Check lease state."
            )
        }

        do {
            let execResult = try executeWithSecretBindings(
                uniqueKeys: uniqueKeys,
                envBindings: req.envBindings,
                fdBindings: req.fdBindings,
                stdinKey: req.stdinKey,
                command: req.command,
                arguments: req.arguments,
                approvedBy: .cachedSession,
                deviceName: nil
            )
            auditLog.record(AuditEntry(
                timestamp: now(),
                action: "exec_with_lease",
                keys: uniqueKeys,
                callerProcess: peer.processName,
                commandSummary: "lease=\(req.leaseID.uuidString) cmd=\(req.command)",
                outcome: .approved
            ))
            return IPCResponseEnvelope(
                id: requestID,
                ok: true,
                exitCode: .ok,
                execResult: execResult
            )
        } catch let missing as BrokerMissingKeyError {
            return .failure(
                id: requestID,
                exitCode: .missingSecret,
                errorCode: .missingSecret,
                message: "Missing key(s): \(missing.keyName)",
                keys: [missing.keyName],
                nextAction: "kc-secret request \(missing.keyName) --gui"
            )
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .internalError,
                message: String(describing: error),
                keys: uniqueKeys,
                nextAction: "Verify executable and arguments."
            )
        }
    }

    private func handleHTTPWithLease(
        requestID: UUID,
        req: IPCHTTPWithLeaseRequest,
        peer: IPCPeerContext
    ) -> IPCResponseEnvelope {
        let targetURL: URL
        do {
            targetURL = try WebDomainPolicy.validateTargetURL(
                req.url,
                expectedDomain: req.domain,
                allowInsecureLoopback: req.allowInsecureLoopback
            )
        } catch let err as WebDomainError {
            return .failure(
                id: requestID,
                exitCode: .invalidUsage,
                errorCode: .domainMismatch,
                message: err.description,
                keys: [req.keyName],
                nextAction: "Check URL scheme and bound domain."
            )
        } catch {
            return .failure(
                id: requestID,
                exitCode: .invalidUsage,
                errorCode: .domainMismatch,
                message: String(describing: error),
                keys: [req.keyName],
                nextAction: "Check URL."
            )
        }

        let urlPath = targetURL.path.isEmpty ? "/" : targetURL.path
        do {
            _ = try leaseRegistry.consumeForHTTP(
                leaseID: req.leaseID,
                callerDigest: peer.identityDigest,
                keyName: req.keyName,
                domain: req.domain,
                method: req.method,
                path: urlPath
            )
        } catch let err as CapabilityLeaseError {
            return leaseFailureResponse(requestID: requestID, error: err, keys: [req.keyName])
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .internalError,
                message: String(describing: error),
                nextAction: "Retry."
            )
        }

        do {
            guard let secret = try store.get(name: req.keyName) else {
                return .failure(
                    id: requestID,
                    exitCode: .missingSecret,
                    errorCode: .missingSecret,
                    message: "Missing key: \(req.keyName)",
                    keys: [req.keyName],
                    nextAction: "kc-secret request \(req.keyName) --gui"
                )
            }
            var headers = req.extraHeaders
            if let headerName = req.injectHeaderName, !headerName.isEmpty {
                headers[headerName] = req.injectBearerPrefix ? "Bearer \(secret)" : secret
            }
            let bodyData = req.bodyBase64.flatMap { Data(base64Encoded: $0) }
            let httpResp = try webHTTPClient.perform(WebHTTPRequest(
                method: req.method,
                url: targetURL,
                expectedDomain: req.domain,
                allowInsecureLoopback: req.allowInsecureLoopback,
                headers: headers,
                body: bodyData
            ))

            let redactor = SecretRedactor(secrets: [secret] + httpResp.setCookies.map(\.value))
            var sanitizedHeaders: [String: String] = [:]
            for (k, v) in httpResp.headers {
                let lower = k.lowercased()
                if lower == "set-cookie" || lower == "authorization" || lower == "cookie" {
                    continue
                }
                sanitizedHeaders[k] = redactor.redact(v)
            }

            auditLog.record(AuditEntry(
                timestamp: now(),
                action: "http_with_lease",
                keys: [req.keyName],
                callerProcess: peer.processName,
                commandSummary: "\(req.method) \(req.domain)\(urlPath)",
                outcome: .approved
            ))

            return IPCResponseEnvelope(
                id: requestID,
                ok: true,
                exitCode: .ok,
                httpResult: IPCHTTPWithLeaseResult(
                    statusCode: httpResp.statusCode,
                    finalURL: httpResp.finalURL.absoluteString,
                    headers: sanitizedHeaders,
                    redactedBody: redactor.redact(httpResp.bodyText)
                )
            )
        } catch let WebHTTPClientError.domainViolation(domainErr) {
            return .failure(
                id: requestID,
                exitCode: .invalidUsage,
                errorCode: .domainMismatch,
                message: domainErr.description,
                keys: [req.keyName],
                nextAction: "Use a URL within the leased domain."
            )
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .webRequestFailed,
                message: String(describing: error),
                keys: [req.keyName],
                nextAction: "Inspect target endpoint."
            )
        }
    }

    private func leaseFailureResponse(
        requestID: UUID,
        error: CapabilityLeaseError,
        keys: [String]
    ) -> IPCResponseEnvelope {
        let code: AgentErrorCode
        let exit: AgentExitCode
        switch error {
        case .leaseExpired:
            code = .leaseExpired
            exit = .approvalDenied
        case .leaseRevoked:
            code = .leaseRevoked
            exit = .approvalDenied
        case .leaseExhausted:
            code = .leaseExhausted
            exit = .approvalDenied
        case .invalidRequest:
            code = .invalidUsage
            exit = .invalidUsage
        case .leaseNotFound, .callerIdentityMismatch, .depthLimitExceeded, .scopeEscalation, .shellExecutionRequiresStrictPolicy:
            code = .leaseDenied
            exit = .approvalDenied
        }
        return .failure(
            id: requestID,
            exitCode: exit,
            errorCode: code,
            message: error.description,
            keys: keys,
            nextAction: "Request a fresh Capability Lease if needed."
        )
    }

    // MARK: - Sealed Drop & Login Keychain Bridge Handlers

    private func handleCreateSealedDrop(
        requestID: UUID,
        req: IPCSealedDropCreateRequest,
        peer: IPCPeerContext
    ) -> IPCResponseEnvelope {
        let currentTime = now()
        do {
            guard let meta = try store.metadata(name: req.keyName) else {
                return .failure(
                    id: requestID,
                    exitCode: .missingSecret,
                    errorCode: .missingSecret,
                    message: "Key not found: \(req.keyName)",
                    keys: [req.keyName],
                    nextAction: "kc-secret request \(req.keyName) --gui"
                )
            }
            if meta.policy.isExpired(asOf: currentTime) {
                _ = try store.delete(name: req.keyName)
                notifyVaultMutated()
                return .failure(
                    id: requestID,
                    exitCode: .secretExpired,
                    errorCode: .secretExpired,
                    message: "Key expired and purged: \(req.keyName)",
                    keys: [req.keyName],
                    nextAction: "kc-secret request \(req.keyName) --gui"
                )
            }

            let currentSettings = currentSettings()
            let cmdSummary = "sealed_drop(\(req.mode.rawValue),hint=\(req.recipientHint ?? "none"),ttl=\(req.ttlSeconds)s)"
            let approvalReq = ApprovalRequest(
                keys: [req.keyName],
                action: "create_sealed_drop",
                reason: req.reason,
                commandSummary: cmdSummary,
                callerProcess: peer.processName,
                callerIdentityDigest: peer.identityDigest,
                requiredAuthLevel: .strict,
                allowRemoteUnlock: req.allowRemoteUnlock && currentSettings.allowRemoteIOSUnlock,
                preferRemoteUnlock: req.preferRemoteUnlock,
                allowWatchHighRiskApprovals: currentSettings.allowWatchHighRiskApprovals,
                createdAt: currentTime
            )

            var events: [ApprovalEventPayload] = [
                ApprovalEventPayload(
                    event: .pending,
                    requestID: approvalReq.id,
                    keys: [req.keyName],
                    action: "create_sealed_drop",
                    commandSummary: cmdSummary,
                    authLevel: .strict
                )
            ]

            var hpkePreResolved: [String: String]? = nil
            let decision: ApprovalDecision
            let screenLocked = screenLockDetector.isScreenLocked()
            if (!isUnlocked() || screenLocked),
               req.allowRemoteUnlock,
               currentSettings.allowRemoteIOSUnlock,
               let orchestrator = remoteChannel as? HybridApprovalOrchestrator,
               orchestrator.isAvailable,
               let vault = resolveEncryptedVaultStore() {
                let missingVaultKeys = missingVaultDEKKeys(for: [req.keyName], in: vault)
                if !missingVaultKeys.isEmpty {
                    if screenLocked {
                        decision = .unavailable(
                            "Legacy v0.1 Keychain key (\(req.keyName)) cannot use Locked-Mac HPKE DEK release. Unlock the Mac, run 'kc-secret migrate', and sync CloudKit."
                        )
                    } else {
                        decision = evaluateApproval(request: approvalReq, now: currentTime)
                    }
                } else {
                    let lockedRes = try orchestrator.resolveLockedSecretsViaHPKE(
                        keys: [req.keyName],
                        vault: vault,
                        action: "create_sealed_drop",
                        reason: req.reason,
                        commandSummary: cmdSummary,
                        callerProcess: peer.processName,
                        callerIdentityDigest: peer.identityDigest,
                        requiredAuthLevel: .strict,
                        allowWatchHighRiskApprovals: currentSettings.allowWatchHighRiskApprovals
                    )
                    decision = lockedRes.decision
                    if !lockedRes.secrets.isEmpty {
                        hpkePreResolved = lockedRes.secrets
                    }
                }
            } else {
                decision = evaluateApproval(request: approvalReq, now: currentTime)
            }

            guard case let .approved(method, _, _, deviceName) = decision else {
                return makeApprovalFailureResponse(
                    requestID: requestID,
                    approvalReq: approvalReq,
                    decision: decision,
                    actionLabel: "create_sealed_drop",
                    peer: peer,
                    events: &events
                )
            }

            events.append(ApprovalEventPayload(
                event: .granted,
                requestID: approvalReq.id,
                keys: [req.keyName],
                commandSummary: cmdSummary,
                authLevel: .strict,
                method: method,
                deviceName: deviceName
            ))

            let secretOpt: String?
            if let pre = hpkePreResolved?[req.keyName] {
                secretOpt = pre
            } else {
                secretOpt = try store.get(name: req.keyName)
            }
            guard let secret = secretOpt else {
                return .failure(
                    id: requestID,
                    exitCode: .missingSecret,
                    errorCode: .missingSecret,
                    message: "Key not found: \(req.keyName)",
                    keys: [req.keyName],
                    nextAction: "kc-secret request \(req.keyName) --gui",
                    events: events
                )
            }

            var secretBytes = Data(secret.utf8)
            defer { MemoryZeroizer.zeroize(&secretBytes) }

            let dropResult = try sealedDropService.createDrop(
                keyName: req.keyName,
                secretData: secretBytes,
                mode: req.mode,
                recipientPublicKeyBase64: req.recipientPublicKeyBase64,
                recipientHint: req.recipientHint,
                ttlSeconds: req.ttlSeconds,
                baseURLString: baseDropURLProvider(),
                approvedBy: method,
                deviceName: deviceName
            )

            if meta.policy.oneTime {
                _ = try store.delete(name: req.keyName)
                notifyVaultMutated()
            }

            auditLog.record(AuditEntry(
                timestamp: now(),
                action: "create_sealed_drop",
                keys: [req.keyName],
                callerProcess: peer.processName,
                commandSummary: dropResult.descriptor.dropID.uuidString,
                outcome: .approved,
                authMethod: method,
                deviceName: deviceName
            ))

            return IPCResponseEnvelope(
                id: requestID,
                ok: true,
                exitCode: .ok,
                sealedDropResult: dropResult,
                events: events
            )
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .internalError,
                message: String(describing: error),
                keys: [req.keyName],
                nextAction: "Check recipient key / mode and retry."
            )
        }
    }

    private func handleBridgeKeychain(
        requestID: UUID,
        req: IPCBridgeActionRequest,
        peer: IPCPeerContext
    ) -> IPCResponseEnvelope {
        guard isUnlocked() else {
            return .failure(
                id: requestID,
                exitCode: .authUnavailable,
                errorCode: .bridgeDenied,
                message: "Mac is locked; login.keychain-db bridge is disabled while locked.",
                nextAction: "Unlock this Mac to access bridged login.keychain-db items."
            )
        }
        guard let bridgeStore = loginBridgeStore else {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .bridgeDenied,
                message: "LoginKeychainBridgeStore is not configured.",
                nextAction: "Attach LoginKeychainBridgeStore to DaemonService."
            )
        }
        guard let vaultStore = resolveEncryptedVaultStore() else {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .bridgeDenied,
                message: "No EncryptedVaultStore backing store available for bridge.",
                nextAction: "Configure EncryptedVaultStore."
            )
        }

        do {
            switch req.operation {
            case .list:
                let items = bridgeStore.list().map { $0.toIPCView() }
                return IPCResponseEnvelope(
                    id: requestID,
                    ok: true,
                    exitCode: .ok,
                    bridgeResult: IPCBridgeActionResult(items: items)
                )

            case .enroll:
                guard let keyName = req.vaultKeyName,
                      let service = req.service,
                      let account = req.account else {
                    return .failure(
                        id: requestID,
                        exitCode: .invalidUsage,
                        errorCode: .invalidUsage,
                        message: "bridge enroll requires vaultKeyName, service, and account.",
                        nextAction: "Pass --key, --service, and --account."
                    )
                }
                _ = try bridgeStore.enroll(
                    vaultKeyName: keyName,
                    service: service,
                    account: account,
                    itemClass: req.itemClass ?? "genp",
                    vaultStore: vaultStore,
                    isUnlocked: true
                )
                let items = bridgeStore.list().map { $0.toIPCView() }
                auditLog.record(AuditEntry(
                    timestamp: now(),
                    action: "bridge_enroll",
                    keys: [keyName],
                    callerProcess: peer.processName,
                    commandSummary: "\(service)/\(account)",
                    outcome: .saved
                ))
                return IPCResponseEnvelope(
                    id: requestID,
                    ok: true,
                    exitCode: .ok,
                    bridgeResult: IPCBridgeActionResult(items: items, syncedCount: 1, driftCount: 0)
                )

            case .remove:
                guard let keyName = req.vaultKeyName else {
                    return .failure(
                        id: requestID,
                        exitCode: .invalidUsage,
                        errorCode: .invalidUsage,
                        message: "bridge remove requires vaultKeyName.",
                        nextAction: "Pass --key <VAULT_KEY>."
                    )
                }
                try bridgeStore.remove(vaultKeyName: keyName)
                let items = bridgeStore.list().map { $0.toIPCView() }
                return IPCResponseEnvelope(
                    id: requestID,
                    ok: true,
                    exitCode: .ok,
                    bridgeResult: IPCBridgeActionResult(items: items)
                )

            case .syncDrift:
                let result = try bridgeStore.detectAndSyncDrift(vaultStore: vaultStore, isUnlocked: true)
                return IPCResponseEnvelope(
                    id: requestID,
                    ok: true,
                    exitCode: .ok,
                    bridgeResult: result
                )
            }
        } catch let err as LoginKeychainBridgeError {
            return .failure(
                id: requestID,
                exitCode: .authUnavailable,
                errorCode: .bridgeDenied,
                message: err.description,
                nextAction: "Verify Mac unlock state and allowlist arguments."
            )
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .internalError,
                message: String(describing: error),
                nextAction: "Check bridge store permissions."
            )
        }
    }

    private func resolveEncryptedVaultStore() -> EncryptedVaultStore? {
        if let vault = store as? EncryptedVaultStore {
            return vault
        }
        if let migrating = store as? MigratingSecretStore {
            return migrating.primary
        }
        return nil
    }

    private func handleKeyStatus(requestID: UUID, keyName: String) -> IPCResponseEnvelope {
        do {
            guard let meta = try store.metadata(name: keyName) else {
                return .failure(
                    id: requestID,
                    exitCode: .missingSecret,
                    errorCode: .missingSecret,
                    message: "Key not found: \(keyName)",
                    keys: [keyName],
                    nextAction: "kc-secret request \(keyName) --gui"
                )
            }
            if meta.policy.isExpired(asOf: now()) {
                _ = try store.delete(name: keyName)
                notifyVaultMutated()
                return .failure(
                    id: requestID,
                    exitCode: .secretExpired,
                    errorCode: .secretExpired,
                    message: "Key expired and purged: \(keyName)",
                    keys: [keyName],
                    nextAction: "kc-secret request \(keyName) --gui"
                )
            }
            return IPCResponseEnvelope(
                id: requestID,
                ok: true,
                exitCode: .ok,
                keyMetadata: IPCKeyMetadataItem(from: meta)
            )
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .internalError,
                message: String(describing: error),
                nextAction: "Run 'kc-secret doctor --json'."
            )
        }
    }

    private func evaluateApproval(request: ApprovalRequest, now currentTime: Date) -> ApprovalDecision {
        // 1. Short-lived session cache (only when unlocked, `.standard`, non-shell, and scoped to caller).
        if isUnlocked(),
           !request.keys.isEmpty,
           !request.requiresHighAssuranceApproval,
           cache.isAllApproved(for: request, asOf: currentTime) {
            return .approved(method: .cachedSession, cacheEligible: true, grantedAt: currentTime, deviceName: nil)
        }

        // 1b. If remote unlock is explicitly requested (`--remote`), route directly to remote channel.
        if request.preferRemoteUnlock {
            if request.allowRemoteUnlock, let remote = remoteChannel, remote.isAvailable {
                if let decision = try? remote.requestApproval(request) {
                    recordCacheIfEligible(decision: decision, request: request)
                    return decision
                }
            }
            return .unavailable("Remote unlock was requested (--remote), but no remote approval channel is available.")
        }

        // 2. If Mac screen is locked, route to remote unlock channel if available.
        if screenLockDetector.isScreenLocked() {
            if request.allowRemoteUnlock, let remote = remoteChannel, remote.isAvailable {
                if let decision = try? remote.requestApproval(request) {
                    recordCacheIfEligible(decision: decision, request: request)
                    return decision
                }
            }
            return .unavailable("Mac screen is locked and no remote unlock channel is available.")
        }

        // 3. Interactive menu bar approval card (KCSecretMac UI) if attached.
        // When paired remote Apple devices are available and remote unlock is allowed, race local Mac
        // approval and remote iPhone/Watch approval simultaneously (Any-One-Device-Wins).
        if let interactiveApproval {
            let activeSettings = currentSettings()
            if request.allowRemoteUnlock,
               activeSettings.allowRemoteIOSUnlock,
               let remote = remoteChannel,
               remote.isAvailable {
                let decision = raceLocalAndRemoteApproval(
                    request: request,
                    interactiveApproval: interactiveApproval,
                    remote: remote
                )
                recordCacheIfEligible(decision: decision, request: request)
                return decision
            }
            let decision = interactiveApproval.requestInteractiveApproval(request)
            recordCacheIfEligible(decision: decision, request: request)
            return decision
        }

        // 4. Fallback to UnlockCoordinator (LocalAuthentication + remote channel, auto-cache disabled by default).
        let coordinator = UnlockCoordinator(
            localAuthenticator: localAuthenticator,
            remoteChannel: remoteChannel,
            cache: cache,
            autoCacheLocalStandardAuth: false,
            now: now
        )
        return (try? coordinator.authorize(request)) ?? .unavailable("Authorization failed unexpectedly.")
    }

    private func missingVaultDEKKeys(for keys: [String], in vault: EncryptedVaultStore) -> [String] {
        keys.filter { (try? vault.wrappedDEKDescriptor(forLookupName: $0)) == nil }
    }

    private func raceLocalAndRemoteApproval(
        request: ApprovalRequest,
        interactiveApproval: any InteractiveApprovalHandler,
        remote: any RemoteApprovalChannel
    ) -> ApprovalDecision {
        final class RaceState: @unchecked Sendable {
            let lock = NSLock()
            var winner: ApprovalDecision?
            var fallback: ApprovalDecision?
            var completedCount = 0
        }
        let state = RaceState()
        let sem = DispatchSemaphore(value: 0)
        let orchestrator = remote as? HybridApprovalOrchestrator
        let reqID = request.id

        let finish: @Sendable (ApprovalDecision, Bool) -> Void = { decision, fromLocal in
            var shouldSignal = false
            var cancelOther = false
            state.lock.lock()
            state.completedCount += 1
            if state.winner == nil {
                switch decision {
                case .approved, .denied:
                    state.winner = decision
                    shouldSignal = true
                    cancelOther = true
                case .timedOut, .unavailable:
                    if state.fallback == nil {
                        state.fallback = decision
                    }
                    if state.completedCount >= 2 {
                        state.winner = state.fallback ?? decision
                        shouldSignal = true
                    }
                }
            }
            state.lock.unlock()

            if cancelOther {
                if fromLocal {
                    orchestrator?.cancelPending(requestID: reqID)
                } else {
                    interactiveApproval.cancelPendingApproval(requestID: reqID)
                }
            }
            if shouldSignal {
                sem.signal()
            }
        }

        DispatchQueue.global(qos: .userInitiated).async {
            let localDecision = interactiveApproval.requestInteractiveApproval(request)
            finish(localDecision, true)
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let remoteDecision = (try? remote.requestApproval(request)) ?? .unavailable("Remote approval channel error.")
            finish(remoteDecision, false)
        }

        sem.wait()
        state.lock.lock()
        let result = state.winner ?? state.fallback ?? .timedOut
        state.lock.unlock()
        return result
    }

    private func recordCacheIfEligible(decision: ApprovalDecision, request: ApprovalRequest) {
        guard !request.requiresHighAssuranceApproval else { return }
        if case let .approved(_, cacheEligible, grantedAt, _) = decision, cacheEligible {
            cache.recordApproval(for: request, grantedAt: grantedAt)
        }
    }

    private func handleSecretEntry(
        requestID: UUID,
        entryReq: IPCSecretEntryRequest,
        peer: IPCPeerContext
    ) -> IPCResponseEnvelope {
        let currentSettings = currentSettings()
        let screenLocked = screenLockDetector.isScreenLocked()

        // iPhone Face ID / FIDO E2EE secret entry path: works with zero Mac auth code/password
        // when requested remotely, when Mac is locked, or when no local GUI prompt handler is attached.
        if (entryReq.preferRemote || screenLocked || interactiveSecretEntry == nil),
           currentSettings.allowRemoteIOSUnlock,
           let orchestrator = remoteChannel as? HybridApprovalOrchestrator,
           orchestrator.isAvailable {
            let macEphemeralPrivate = E2EEChannelCrypto.generateKeyPair()
            let approvalReq = ApprovalRequest(
                keys: [entryReq.keyName],
                action: "request_secret_entry",
                domain: entryReq.domain,
                reason: entryReq.reason,
                commandSummary: "iPhone Face ID로 시크릿 입력: \(entryReq.keyName)",
                callerProcess: peer.processName,
                callerIdentityDigest: peer.identityDigest,
                requiredAuthLevel: .strict,
                allowRemoteUnlock: true,
                preferRemoteUnlock: true,
                requesterDeviceID: orchestrator.requesterDeviceID,
                macEphemeralPublicKey: macEphemeralPrivate.publicKey.rawRepresentation,
                allowWatchHighRiskApprovals: false
            )
            do {
                let (decision, signedResponse) = try orchestrator.requestApprovalWithSignedResponse(approvalReq)
                guard decision.isApproved,
                      let signedResponse,
                      let sealedBox = signedResponse.encryptedSecret else {
                    var events: [ApprovalEventPayload] = []
                    return makeApprovalFailureResponse(
                        requestID: requestID,
                        approvalReq: approvalReq,
                        decision: decision.isApproved
                            ? .denied(reason: "iPhone response did not include an E2EE secret payload.")
                            : decision,
                        actionLabel: "request_secret_entry",
                        peer: peer,
                        events: &events
                    )
                }

                var secretData = try E2EEChannelCrypto.openFromPeer(
                    sealedBox,
                    recipientPrivateKey: macEphemeralPrivate,
                    contextInfo: Data("kc-secret-ios-handoff-v3".utf8),
                    aad: Data(approvalReq.id.uuidString.utf8)
                )
                defer { MemoryZeroizer.zeroize(&secretData) }
                guard let remoteSecret = String(data: secretData, encoding: .utf8), !remoteSecret.isEmpty else {
                    return .failure(
                        id: requestID,
                        exitCode: .approvalDenied,
                        errorCode: .approvalDenied,
                        message: "Submitted secret from iPhone was empty or invalid UTF-8.",
                        keys: [entryReq.keyName],
                        nextAction: "Re-submit a non-empty secret value from iPhone."
                    )
                }

                let expiresAt = entryReq.ttlSeconds.map { now().addingTimeInterval(TimeInterval($0)) }
                let policy = SecretPolicy(expiresAt: expiresAt, oneTime: entryReq.oneTime)
                try store.set(
                    name: entryReq.keyName,
                    secret: remoteSecret,
                    policy: policy,
                    domain: entryReq.domain,
                    username: entryReq.username
                )
                notifyVaultMutated()
                auditLog.record(AuditEntry(
                    timestamp: now(),
                    action: "request_secret_entry",
                    keys: [entryReq.keyName],
                    callerProcess: peer.processName,
                    outcome: .saved,
                    authMethod: .remoteIOSDeviceKey,
                    deviceName: signedResponse.deviceID.uuidString
                ))
                return IPCResponseEnvelope(
                    id: requestID,
                    ok: true,
                    exitCode: .ok,
                    entryResult: IPCSecretEntryResult(
                        keyName: entryReq.keyName,
                        maskedPreview: maskSecret(remoteSecret),
                        byteCount: remoteSecret.utf8.count,
                        policy: policy
                    )
                )
            } catch {
                return .failure(
                    id: requestID,
                    exitCode: .generalError,
                    errorCode: .internalError,
                    message: "Remote iPhone secret entry failed: \(error.localizedDescription)",
                    keys: [entryReq.keyName],
                    nextAction: "Approve and enter \(entryReq.keyName) in KCSecretIOS on iPhone."
                )
            }
        }

        guard !screenLocked else {
            return .failure(
                id: requestID,
                exitCode: .authUnavailable,
                errorCode: .authUnavailable,
                message: "Mac screen is locked; cannot open local secret entry sheet.",
                keys: [entryReq.keyName],
                nextAction: "Pair iPhone via CloudKit or unlock the Mac."
            )
        }
        guard let handler = interactiveSecretEntry,
              let secret = handler.requestSecretEntry(keyName: entryReq.keyName, reason: entryReq.reason, peer: peer),
              !secret.isEmpty else {
            auditLog.record(AuditEntry(
                timestamp: now(),
                action: "request_secret_entry",
                keys: [entryReq.keyName],
                callerProcess: peer.processName,
                outcome: .denied,
                detail: "Cancelled or empty entry"
            ))
            return .failure(
                id: requestID,
                exitCode: .approvalDenied,
                errorCode: .approvalDenied,
                message: "Secret entry was cancelled by the user.",
                keys: [entryReq.keyName],
                nextAction: "Confirm with the owner whether to provide \(entryReq.keyName)."
            )
        }

        let expiresAt = entryReq.ttlSeconds.map { now().addingTimeInterval(TimeInterval($0)) }
        let policy = SecretPolicy(expiresAt: expiresAt, oneTime: entryReq.oneTime)
        do {
            try store.set(
                name: entryReq.keyName,
                secret: secret,
                policy: policy,
                domain: entryReq.domain,
                username: entryReq.username
            )
            notifyVaultMutated()
            auditLog.record(AuditEntry(
                timestamp: now(),
                action: "request_secret_entry",
                keys: [entryReq.keyName],
                callerProcess: peer.processName,
                outcome: .saved
            ))
            return IPCResponseEnvelope(
                id: requestID,
                ok: true,
                exitCode: .ok,
                entryResult: IPCSecretEntryResult(
                    keyName: entryReq.keyName,
                    maskedPreview: maskSecret(secret),
                    byteCount: secret.utf8.count,
                    policy: policy
                )
            )
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .internalError,
                message: String(describing: error),
                keys: [entryReq.keyName],
                nextAction: "Run 'kc-secret doctor --json'."
            )
        }
    }
}
#endif

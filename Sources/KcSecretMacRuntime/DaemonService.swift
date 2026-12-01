#if os(macOS)
import CoreGraphics
import Foundation
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage

/// Checks whether the current macOS GUI console session is locked (`CGSSessionScreenIsLocked`).
public protocol ScreenLockDetector: Sendable {
    func isScreenLocked() -> Bool
}

public struct MacScreenLockDetector: ScreenLockDetector {
    public init() {}

    public func isScreenLocked() -> Bool {
        guard let dict = CGSessionCopyCurrentDictionary() as? [String: Any] else {
            return false
        }
        return (dict["CGSSessionScreenIsLocked"] as? Bool) ?? false
    }
}

/// Interactive UI delegate invoked by `DaemonService` when a CLI/agent requests approval
/// (e.g. `KCSecretMac` menu bar approval card with [Touch ID로 승인] / [5분간 허용] / [거절]).
public protocol InteractiveApprovalHandler: Sendable {
    func requestInteractiveApproval(_ request: ApprovalRequest) -> ApprovalDecision
}

/// Interactive UI delegate for `kc-secret request` secret entry via `KCSecretMac`.
public protocol InteractiveSecretEntryHandler: Sendable {
    func requestSecretEntry(keyName: String, reason: String?, peer: IPCPeerContext) -> String?
}

/// Core daemon request handler connecting Unix Domain Socket IPC, `MigratingSecretStore`,
/// `UnlockCoordinator` / interactive approval UI, `AuditLogStore`, and `SwiftailTransportProvider`.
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

    private let settingsLock = NSLock()
    private var settings: RemoteSecuritySettings
    private var unlocked: Bool = true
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
        settings: RemoteSecuritySettings = RemoteSecuritySettings(),
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.store = store
        self.auditLog = auditLog
        self.cache = cache
        self.localAuthenticator = localAuthenticator
        self.remoteChannel = remoteChannel
        self.screenLockDetector = screenLockDetector
        self.swiftailProvider = swiftailProvider
        self.interactiveApproval = interactiveApproval
        self.interactiveSecretEntry = interactiveSecretEntry
        self.settings = settings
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
        defer { settingsLock.unlock() }
        return unlocked
    }

    public func setUnlocked(_ value: Bool) {
        settingsLock.lock()
        self.unlocked = value
        settingsLock.unlock()
        if !value {
            cache.invalidate()
        }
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

        case .leaseSecrets:
            guard let lease = request.lease else {
                return .failure(
                    id: request.id,
                    exitCode: .invalidUsage,
                    errorCode: .invalidUsage,
                    message: "Missing lease_secrets payload.",
                    nextAction: "Specify at least one secret key for 'kc-secret run'."
                )
            }
            return handleLeaseSecrets(requestID: request.id, lease: lease, peer: peer)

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
        }
    }

    // MARK: - Private Handlers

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

    private func handleLeaseSecrets(
        requestID: UUID,
        lease: IPCLeaseRequest,
        peer: IPCPeerContext
    ) -> IPCResponseEnvelope {
        let currentTime = now()
        var missingKeys: [String] = []
        var expiredKeys: [String] = []
        var oneTimeKeys: [String] = []
        var requiresStrict = false

        do {
            for key in lease.keys {
                guard let meta = try store.metadata(name: key) else {
                    missingKeys.append(key)
                    continue
                }
                if meta.policy.isExpired(asOf: currentTime) {
                    _ = try store.delete(name: key)
                    expiredKeys.append(key)
                    continue
                }
                if meta.policy.oneTime {
                    oneTimeKeys.append(key)
                }
                if meta.policy.effectiveAuthLevel == .strict {
                    requiresStrict = true
                }
            }
        } catch {
            return .failure(
                id: requestID,
                exitCode: .generalError,
                errorCode: .internalError,
                message: String(describing: error),
                keys: lease.keys,
                nextAction: "Run 'kc-secret doctor --json'."
            )
        }

        if !expiredKeys.isEmpty {
            auditLog.record(AuditEntry(
                timestamp: currentTime,
                action: "lease_secrets",
                keys: expiredKeys,
                callerProcess: peer.processName,
                commandSummary: lease.commandSummary,
                outcome: .expired
            ))
            return .failure(
                id: requestID,
                exitCode: .secretExpired,
                errorCode: .secretExpired,
                message: "Expired key(s) purged: \(expiredKeys.joined(separator: ", "))",
                keys: expiredKeys,
                nextAction: "kc-secret request \(expiredKeys[0]) --gui"
            )
        }

        if !missingKeys.isEmpty {
            auditLog.record(AuditEntry(
                timestamp: currentTime,
                action: "lease_secrets",
                keys: missingKeys,
                callerProcess: peer.processName,
                commandSummary: lease.commandSummary,
                outcome: .missing
            ))
            return .failure(
                id: requestID,
                exitCode: .missingSecret,
                errorCode: .missingSecret,
                message: "Missing key(s): \(missingKeys.joined(separator: ", "))",
                keys: missingKeys,
                nextAction: "kc-secret request \(missingKeys[0]) --gui"
            )
        }

        let requiredLevel: SecretAuthLevel = requiresStrict ? .strict : .standard
        let currentSettings = currentSettings()
        let approvalReq = ApprovalRequest(
            keys: lease.keys,
            action: lease.action,
            domain: lease.domain,
            reason: lease.reason,
            commandSummary: lease.commandSummary,
            callerProcess: peer.processName,
            workingDirectory: lease.workingDirectory,
            requiredAuthLevel: requiredLevel,
            allowRemoteUnlock: lease.allowRemoteUnlock && currentSettings.allowRemoteIOSUnlock,
            preferRemoteUnlock: lease.preferRemoteUnlock,
            createdAt: currentTime
        )

        var events: [ApprovalEventPayload] = [
            ApprovalEventPayload(
                event: .pending,
                requestID: approvalReq.id,
                keys: lease.keys,
                action: lease.action,
                domain: lease.domain,
                commandSummary: lease.commandSummary,
                authLevel: requiredLevel
            )
        ]

        let decision = evaluateApproval(request: approvalReq, now: currentTime)

        switch decision {
        case let .approved(method, _, _, deviceName):
            events.append(ApprovalEventPayload(
                event: .granted,
                requestID: approvalReq.id,
                keys: lease.keys,
                commandSummary: lease.commandSummary,
                authLevel: requiredLevel,
                method: method,
                deviceName: deviceName
            ))

            do {
                var resolved: [String: String] = [:]
                for key in lease.keys {
                    guard let secret = try store.get(name: key) else {
                        missingKeys.append(key)
                        continue
                    }
                    resolved[key] = secret
                }
                if !missingKeys.isEmpty {
                    return .failure(
                        id: requestID,
                        exitCode: .missingSecret,
                        errorCode: .missingSecret,
                        message: "Missing key(s): \(missingKeys.joined(separator: ", "))",
                        keys: missingKeys,
                        nextAction: "kc-secret request \(missingKeys[0]) --gui",
                        events: events
                    )
                }
                // Consume one-time keys only after approval succeeds.
                for key in oneTimeKeys {
                    _ = try store.delete(name: key)
                }

                auditLog.record(AuditEntry(
                    timestamp: now(),
                    action: "lease_secrets",
                    keys: lease.keys,
                    callerProcess: peer.processName,
                    commandSummary: lease.commandSummary,
                    outcome: .approved,
                    authMethod: method,
                    deviceName: deviceName
                ))

                return IPCResponseEnvelope(
                    id: requestID,
                    ok: true,
                    exitCode: .ok,
                    leaseResult: IPCLeaseResult(
                        secrets: resolved,
                        approvedBy: method,
                        deviceName: deviceName
                    ),
                    events: events
                )
            } catch {
                return .failure(
                    id: requestID,
                    exitCode: .generalError,
                    errorCode: .internalError,
                    message: String(describing: error),
                    keys: lease.keys,
                    nextAction: "Run 'kc-secret doctor --json'.",
                    events: events
                )
            }

        case let .denied(reason):
            events.append(ApprovalEventPayload(
                event: .denied,
                requestID: approvalReq.id,
                keys: lease.keys,
                commandSummary: lease.commandSummary,
                authLevel: requiredLevel,
                reason: reason
            ))
            auditLog.record(AuditEntry(
                timestamp: now(),
                action: "lease_secrets",
                keys: lease.keys,
                callerProcess: peer.processName,
                commandSummary: lease.commandSummary,
                outcome: .denied,
                detail: reason
            ))
            return .failure(
                id: requestID,
                exitCode: .approvalDenied,
                errorCode: .approvalDenied,
                message: "Secret access denied (\(reason ?? "rejected by owner")).",
                keys: lease.keys,
                nextAction: "Stop and report to the owner that approval was denied.",
                events: events
            )

        case .timedOut:
            events.append(ApprovalEventPayload(
                event: .timedOut,
                requestID: approvalReq.id,
                keys: lease.keys,
                commandSummary: lease.commandSummary,
                authLevel: requiredLevel
            ))
            auditLog.record(AuditEntry(
                timestamp: now(),
                action: "lease_secrets",
                keys: lease.keys,
                callerProcess: peer.processName,
                commandSummary: lease.commandSummary,
                outcome: .timedOut
            ))
            return .failure(
                id: requestID,
                exitCode: .approvalTimeout,
                errorCode: .approvalTimeout,
                message: "Secret access approval timed out.",
                keys: lease.keys,
                nextAction: "Ask the owner if you should retry the command.",
                events: events
            )

        case let .unavailable(reason):
            events.append(ApprovalEventPayload(
                event: .unavailable,
                requestID: approvalReq.id,
                keys: lease.keys,
                commandSummary: lease.commandSummary,
                authLevel: requiredLevel,
                reason: reason
            ))
            auditLog.record(AuditEntry(
                timestamp: now(),
                action: "lease_secrets",
                keys: lease.keys,
                callerProcess: peer.processName,
                commandSummary: lease.commandSummary,
                outcome: .unavailable,
                detail: reason
            ))
            return .failure(
                id: requestID,
                exitCode: .authUnavailable,
                errorCode: .authUnavailable,
                message: "Secret access authorization unavailable: \(reason)",
                keys: lease.keys,
                nextAction: "Run 'kc-secret doctor --json' or pair an iPhone for remote unlock.",
                events: events
            )
        }
    }

    private func evaluateApproval(request: ApprovalRequest, now currentTime: Date) -> ApprovalDecision {
        // 1. Short-lived session cache (only when unlocked and `.standard`).
        if isUnlocked(),
           request.requiredAuthLevel == .standard,
           cache.isAllApproved(keys: request.keys, asOf: currentTime) {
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

        // 2. If Mac screen is locked, route to remote iPhone unlock channel if available.
        if screenLockDetector.isScreenLocked() {
            if request.allowRemoteUnlock, let remote = remoteChannel, remote.isAvailable {
                if let decision = try? remote.requestApproval(request) {
                    recordCacheIfEligible(decision: decision, request: request)
                    return decision
                }
            }
            return .unavailable("Mac screen is locked and no remote iPhone unlock channel is available.")
        }

        // 3. Interactive menu bar approval card (KCSecretMac UI) if attached.
        if let interactiveApproval {
            let decision = interactiveApproval.requestInteractiveApproval(request)
            recordCacheIfEligible(decision: decision, request: request)
            return decision
        }

        // 4. Fallback to UnlockCoordinator (LocalAuthentication + remote channel).
        let coordinator = UnlockCoordinator(
            localAuthenticator: localAuthenticator,
            remoteChannel: remoteChannel,
            cache: cache,
            now: now
        )
        return (try? coordinator.authorize(request)) ?? .unavailable("Authorization failed unexpectedly.")
    }

    private func recordCacheIfEligible(decision: ApprovalDecision, request: ApprovalRequest) {
        guard request.requiredAuthLevel == .standard else { return }
        if case let .approved(_, cacheEligible, grantedAt, _) = decision, cacheEligible {
            cache.recordApproval(keys: request.keys, grantedAt: grantedAt)
        }
    }

    private func handleSecretEntry(
        requestID: UUID,
        entryReq: IPCSecretEntryRequest,
        peer: IPCPeerContext
    ) -> IPCResponseEnvelope {
        guard !screenLockDetector.isScreenLocked() else {
            return .failure(
                id: requestID,
                exitCode: .authUnavailable,
                errorCode: .authUnavailable,
                message: "Mac screen is locked; cannot open local secret entry sheet.",
                keys: [entryReq.keyName],
                nextAction: "Use remote handoff or unlock the Mac."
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

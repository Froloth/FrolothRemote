import Foundation
import KcSecretDomain

/// Method that authorized an unlock or secret execution request.
public enum ApprovalAuthMethod: String, Codable, Equatable, Sendable {
    case localBiometrics = "local_biometrics"
    case localPasscode = "local_passcode"
    case remoteIOSDeviceKey = "remote_ios_device_key"
    case remotePasskey = "remote_passkey"
    case remoteSystemPassword = "remote_system_password"
    case cachedSession = "cached_session"
}

/// Capabilities reported by the local device authenticator (`LocalAuthentication`).
public struct LocalAuthAvailability: Equatable, Sendable, Codable {
    public let canAuthenticate: Bool
    public let biometryKind: String
    public let passcodeFallbackAvailable: Bool
    public let unavailableReason: String?

    public init(
        canAuthenticate: Bool,
        biometryKind: String,
        passcodeFallbackAvailable: Bool,
        unavailableReason: String? = nil
    ) {
        self.canAuthenticate = canAuthenticate
        self.biometryKind = biometryKind
        self.passcodeFallbackAvailable = passcodeFallbackAvailable
        self.unavailableReason = unavailableReason
    }
}

/// A single or batched secret access / unlock request evaluated by `ApprovalAuthorizer`.
public struct ApprovalRequest: Equatable, Sendable, Codable {
    public let id: UUID
    public let keys: [String]
    public let action: String?
    public let domain: String?
    public let reason: String?
    public let commandSummary: String?
    public let callerProcess: String?
    public let workingDirectory: String?
    public let requiredAuthLevel: SecretAuthLevel
    public let allowRemoteUnlock: Bool
    public let preferRemoteUnlock: Bool
    public let createdAt: Date
    public let expiresAt: Date

    public init(
        id: UUID = UUID(),
        keys: [String],
        action: String? = nil,
        domain: String? = nil,
        reason: String? = nil,
        commandSummary: String? = nil,
        callerProcess: String? = nil,
        workingDirectory: String? = nil,
        requiredAuthLevel: SecretAuthLevel = .standard,
        allowRemoteUnlock: Bool = true,
        preferRemoteUnlock: Bool = false,
        createdAt: Date = Date(),
        timeoutSeconds: TimeInterval = 120
    ) {
        self.id = id
        self.keys = keys
        self.action = action
        self.domain = domain
        self.reason = reason
        self.commandSummary = commandSummary
        self.callerProcess = callerProcess
        self.workingDirectory = workingDirectory
        self.requiredAuthLevel = requiredAuthLevel
        self.allowRemoteUnlock = allowRemoteUnlock
        self.preferRemoteUnlock = preferRemoteUnlock
        self.createdAt = createdAt
        self.expiresAt = createdAt.addingTimeInterval(timeoutSeconds)
    }

    public var displayReason: String {
        let keyList = keys.joined(separator: ", ")
        var prefix = "Approve"
        if let action, !action.isEmpty {
            prefix += " \(action)"
        } else {
            prefix += " access"
        }
        prefix += " for \(keyList)"
        if let domain, !domain.isEmpty {
            prefix += " on \(domain)"
        }
        if let reason, !reason.isEmpty {
            return "\(prefix): \(reason)"
        }
        if let commandSummary, !commandSummary.isEmpty {
            return "\(prefix) ('\(commandSummary)')"
        }
        return prefix
    }
}

/// Outcome of an authorization attempt (local or remote).
public enum ApprovalDecision: Equatable, Sendable, Codable {
    case approved(method: ApprovalAuthMethod, cacheEligible: Bool, grantedAt: Date, deviceName: String?)
    case denied(reason: String?)
    case timedOut
    case unavailable(String)

    public var isApproved: Bool {
        if case .approved = self {
            return true
        }
        return false
    }
}

/// Local device owner authenticator (e.g. macOS Touch ID / Watch / system password via `LocalAuthentication`).
public protocol LocalAuthenticator: Sendable {
    func availability() -> LocalAuthAvailability
    func authenticate(reason: String) throws -> ApprovalAuthMethod
}

public enum LocalAuthError: Error, Equatable, CustomStringConvertible {
    case cancelled
    case unavailable(String)
    case failed(String)

    public var description: String {
        switch self {
        case .cancelled:
            return "Local authentication was cancelled by the user."
        case let .unavailable(reason):
            return "Local authentication is unavailable: \(reason)"
        case let .failed(reason):
            return "Local authentication failed: \(reason)"
        }
    }
}

/// First-class remote approval & unlock channel (e.g. iPhone Face ID via Secure Enclave Device Key or WebAuthn Passkey).
/// Phase 2~4 implementations plug directly into this protocol without modifying CLI or core logic.
public protocol RemoteApprovalChannel: Sendable {
    var channelName: String { get }
    var isAvailable: Bool { get }
    func requestApproval(_ request: ApprovalRequest) throws -> ApprovalDecision
}

/// Unified authorizer interface used by CLI, Mac daemon, and future remote handlers.
public protocol ApprovalAuthorizer: Sendable {
    func authorize(_ request: ApprovalRequest) throws -> ApprovalDecision
}

/// Thread-safe short-lived approval session cache (default 5 minutes for `.standard` keys).
/// `.strict` and `--once` keys never read from or write to this cache.
public final class SessionApprovalCache: @unchecked Sendable {
    public static let defaultTTL: TimeInterval = 300

    private let lock = NSLock()
    private var expirations: [String: Date] = [:]
    public let ttl: TimeInterval

    public init(ttl: TimeInterval = SessionApprovalCache.defaultTTL) {
        self.ttl = ttl
    }

    public func isAllApproved(keys: [String], asOf now: Date) -> Bool {
        guard !keys.isEmpty else { return false }
        lock.lock()
        defer { lock.unlock() }
        pruneExpiredLocked(asOf: now)
        for key in keys {
            guard let expiresAt = expirations[key], now < expiresAt else {
                return false
            }
        }
        return true
    }

    public func recordApproval(keys: [String], grantedAt: Date) {
        lock.lock()
        defer { lock.unlock() }
        let expiresAt = grantedAt.addingTimeInterval(ttl)
        for key in keys {
            expirations[key] = expiresAt
        }
    }

    public func invalidate(keys: [String]? = nil) {
        lock.lock()
        defer { lock.unlock() }
        if let keys {
            for key in keys {
                expirations.removeValue(forKey: key)
            }
        } else {
            expirations.removeAll()
        }
    }

    private func pruneExpiredLocked(asOf now: Date) {
        expirations = expirations.filter { _, expiresAt in now < expiresAt }
    }
}

/// Bidirectional local + remote unlock coordinator.
/// - Evaluates short-lived session cache for `.standard` keys (bypassed for `.strict` / `--once`).
/// - Batches multi-key requests into a single owner prompt.
/// - Supports local macOS authentication (Touch ID / Apple Watch / system password) AND
///   remote iPhone Face ID / Passkey unlock via `RemoteApprovalChannel`.
public final class UnlockCoordinator: ApprovalAuthorizer, @unchecked Sendable {
    public let localAuthenticator: any LocalAuthenticator
    public let remoteChannel: (any RemoteApprovalChannel)?
    public let cache: SessionApprovalCache
    private let now: @Sendable () -> Date

    public init(
        localAuthenticator: any LocalAuthenticator,
        remoteChannel: (any RemoteApprovalChannel)? = nil,
        cache: SessionApprovalCache = SessionApprovalCache(),
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.localAuthenticator = localAuthenticator
        self.remoteChannel = remoteChannel
        self.cache = cache
        self.now = now
    }

    public func authorize(_ request: ApprovalRequest) throws -> ApprovalDecision {
        let currentTime = now()

        // 1. Check short-lived session cache for `.standard` requests only.
        if request.requiredAuthLevel == .standard,
           cache.isAllApproved(keys: request.keys, asOf: currentTime) {
            return .approved(
                method: .cachedSession,
                cacheEligible: true,
                grantedAt: currentTime,
                deviceName: nil
            )
        }

        // 2. If remote unlock is explicitly preferred and available, route directly to iPhone/remote channel.
        if request.preferRemoteUnlock, request.allowRemoteUnlock,
           let remote = remoteChannel, remote.isAvailable {
            let decision = try remote.requestApproval(request)
            recordCacheIfEligible(decision: decision, request: request)
            return decision
        }

        // 3. Attempt local device owner authentication (Touch ID / Watch / system password).
        let localAvail = localAuthenticator.availability()
        if localAvail.canAuthenticate {
            do {
                let method = try localAuthenticator.authenticate(reason: request.displayReason)
                let grantedAt = now()
                let decision = ApprovalDecision.approved(
                    method: method,
                    cacheEligible: request.requiredAuthLevel == .standard,
                    grantedAt: grantedAt,
                    deviceName: nil
                )
                recordCacheIfEligible(decision: decision, request: request)
                return decision
            } catch LocalAuthError.cancelled {
                return .denied(reason: LocalAuthError.cancelled.description)
            } catch LocalAuthError.unavailable(let reason) {
                // Fall through to remote iPhone unlock if permitted.
                if request.allowRemoteUnlock, let remote = remoteChannel, remote.isAvailable {
                    let decision = try remote.requestApproval(request)
                    recordCacheIfEligible(decision: decision, request: request)
                    return decision
                }
                return .unavailable(reason)
            } catch {
                return .denied(reason: String(describing: error))
            }
        }

        // 4. Local authentication unavailable (e.g. locked screen / headless Mac) -> remote iPhone unlock fallback.
        if request.allowRemoteUnlock, let remote = remoteChannel, remote.isAvailable {
            let decision = try remote.requestApproval(request)
            recordCacheIfEligible(decision: decision, request: request)
            return decision
        }

        return .unavailable(localAvail.unavailableReason ?? "No local or remote approval channel is available.")
    }

    private func recordCacheIfEligible(decision: ApprovalDecision, request: ApprovalRequest) {
        guard request.requiredAuthLevel == .standard else { return }
        if case let .approved(_, cacheEligible, grantedAt, _) = decision, cacheEligible {
            cache.recordApproval(keys: request.keys, grantedAt: grantedAt)
        }
    }
}

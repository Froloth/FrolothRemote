#if os(macOS)
import Foundation
import KcSecretCrypto
import KcSecretProtocol
import OpenDirectory

/// Verifies a macOS login password for the current local user.
public protocol SystemPasswordVerifier: Sendable {
    func verifyCurrentUserPassword(_ password: String) -> Bool
}

/// macOS OpenDirectory implementation (`ODSession.default()` -> `kODNodeTypeLocalNodes` -> `ODRecord.verifyPassword`).
public struct OpenDirectoryPasswordVerifier: SystemPasswordVerifier {
    public init() {}

    public func verifyCurrentUserPassword(_ password: String) -> Bool {
        do {
            let session = ODSession.default()
            let node = try ODNode(session: session, type: ODNodeType(kODNodeTypeLocalNodes))
            let record = try node.record(
                withRecordType: kODRecordTypeUsers,
                name: NSUserName(),
                attributes: nil
            )
            try record.verifyPassword(password)
            return true
        } catch {
            return false
        }
    }
}

public enum RemotePasswordAttemptResult: Equatable, Sendable {
    case verified
    case disabled
    case backoffActive(retryAfterSeconds: Int)
    case failed(remainingAttempts: Int, nextBackoffSeconds: Int)
    case lockedOut(unlockAt: Date)
}

/// Enforces all brute-force protections for optional remote macOS system password fallback:
/// - Default OFF (opt-in toggle from `RemoteSecuritySettings`)
/// - Exponential backoff: 2s -> 5s -> 15s -> 30s
/// - 5 consecutive failures -> immediate 15-minute global lockout (burn session + require local Touch ID to clear early)
/// - Zero-secret audit logging + `memset_s` zeroization of decrypted password bytes
public final class RemotePasswordFallbackGuard: @unchecked Sendable {
    public static let maxConsecutiveFailures = 5
    public static let lockoutDurationSeconds: TimeInterval = 15 * 60
    public static let backoffScheduleSeconds: [TimeInterval] = [2, 5, 15, 30]

    private let lock = NSLock()
    private let verifier: any SystemPasswordVerifier
    private let auditLog: AuditLogStore?
    private let isEnabledProvider: @Sendable () -> Bool
    private let now: @Sendable () -> Date

    private var consecutiveFailures: Int = 0
    private var nextAllowedAttemptAt: Date?
    private var lockedUntil: Date?

    public init(
        verifier: any SystemPasswordVerifier = OpenDirectoryPasswordVerifier(),
        auditLog: AuditLogStore? = nil,
        isEnabled: @escaping @Sendable () -> Bool = { false },
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.verifier = verifier
        self.auditLog = auditLog
        self.isEnabledProvider = isEnabled
        self.now = now
    }

    public var isEnabled: Bool {
        isEnabledProvider()
    }

    public func currentLockoutExpiration(asOf date: Date? = nil) -> Date? {
        let current = date ?? now()
        lock.lock()
        defer { lock.unlock() }
        if let lockedUntil, current < lockedUntil {
            return lockedUntil
        }
        return nil
    }

    /// Verifies decrypted UTF-8 password bytes and immediately zeroizes `passwordUTF8` before returning.
    public func verify(
        passwordUTF8: inout Data,
        callerLabel: String,
        keys: [String]
    ) -> RemotePasswordAttemptResult {
        defer { MemoryZeroizer.zeroize(&passwordUTF8) }

        guard isEnabledProvider() else {
            auditLog?.record(AuditEntry(
                timestamp: now(),
                action: "remote_password_fallback",
                keys: keys,
                callerProcess: callerLabel,
                outcome: .denied,
                detail: "Remote system password fallback is OFF"
            ))
            return .disabled
        }

        let current = now()
        lock.lock()
        if let until = lockedUntil {
            if current < until {
                lock.unlock()
                return .lockedOut(unlockAt: until)
            } else {
                // Cooldown elapsed
                lockedUntil = nil
                consecutiveFailures = 0
                nextAllowedAttemptAt = nil
            }
        }
        if let nextAllowed = nextAllowedAttemptAt, current < nextAllowed {
            let remaining = max(1, Int(ceil(nextAllowed.timeIntervalSince(current))))
            lock.unlock()
            return .backoffActive(retryAfterSeconds: remaining)
        }
        lock.unlock()

        guard let password = String(data: passwordUTF8, encoding: .utf8), !password.isEmpty else {
            return recordFailure(at: current, callerLabel: callerLabel, keys: keys)
        }

        let ok = verifier.verifyCurrentUserPassword(password)
        if ok {
            lock.lock()
            consecutiveFailures = 0
            nextAllowedAttemptAt = nil
            lockedUntil = nil
            lock.unlock()

            auditLog?.record(AuditEntry(
                timestamp: current,
                action: "remote_password_fallback",
                keys: keys,
                callerProcess: callerLabel,
                outcome: .approved,
                authMethod: .remoteSystemPassword
            ))
            return .verified
        }

        return recordFailure(at: current, callerLabel: callerLabel, keys: keys)
    }

    /// Clears a global 15-minute lockout immediately after local Mac Touch ID / system authentication.
    public func unlockEarlyWithLocalAuth(using authenticator: any LocalAuthenticator) throws {
        _ = try authenticator.authenticate(reason: "Clear remote system password lockout")
        lock.lock()
        consecutiveFailures = 0
        nextAllowedAttemptAt = nil
        lockedUntil = nil
        lock.unlock()

        auditLog?.record(AuditEntry(
            timestamp: now(),
            action: "remote_password_lockout_cleared",
            keys: [],
            callerProcess: "KCSecretMac",
            outcome: .approved,
            authMethod: .localBiometrics
        ))
    }

    private func recordFailure(
        at current: Date,
        callerLabel: String,
        keys: [String]
    ) -> RemotePasswordAttemptResult {
        lock.lock()
        consecutiveFailures += 1
        let failures = consecutiveFailures

        if failures >= Self.maxConsecutiveFailures {
            let until = current.addingTimeInterval(Self.lockoutDurationSeconds)
            lockedUntil = until
            nextAllowedAttemptAt = until
            lock.unlock()

            auditLog?.record(AuditEntry(
                timestamp: current,
                action: "remote_password_fallback",
                keys: keys,
                callerProcess: callerLabel,
                outcome: .denied,
                detail: "5 consecutive failures — 15m global lockout activated"
            ))
            return .lockedOut(unlockAt: until)
        }

        let backoff = Self.backoffScheduleSeconds[min(failures - 1, Self.backoffScheduleSeconds.count - 1)]
        nextAllowedAttemptAt = current.addingTimeInterval(backoff)
        let remaining = Self.maxConsecutiveFailures - failures
        lock.unlock()

        auditLog?.record(AuditEntry(
            timestamp: current,
            action: "remote_password_fallback",
            keys: keys,
            callerProcess: callerLabel,
            outcome: .denied,
            detail: "Invalid password (\(remaining) attempt(s) left, backoff \(Int(backoff))s)"
        ))
        return .failed(remainingAttempts: remaining, nextBackoffSeconds: Int(backoff))
    }
}
#endif

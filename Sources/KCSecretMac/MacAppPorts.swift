import Foundation
import KcSecretAppCore
import KcSecretMacRuntime
import KcSecretProtocol

// Mac adapters for the `KcSecretAppCore` ports. They are the only place where Mac-only
// runtime types (`SystemLocalAuthenticator`, `AutoClearingClipboardManager`, UserDefaults)
// meet the shared core.

/// User-facing local-auth failure with a Korean message, so core error surfaces stay readable.
struct MacAuthError: LocalizedError {
    let message: String
    let isCancellation: Bool

    var errorDescription: String? { message }

    init(_ error: LocalAuthError) {
        switch error {
        case .cancelled:
            message = "Mac 인증이 취소되었습니다."
            isCancellation = true
        case .unavailable(let reason):
            message = "Mac 인증을 사용할 수 없습니다: \(reason)"
            isCancellation = false
        case .failed(let reason):
            message = "Mac 인증에 실패했습니다: \(reason)"
            isCancellation = false
        }
    }

    init(screenLocked: Void) {
        message = "Mac 화면이 잠겨 있어 인증할 수 없습니다."
        isCancellation = true
    }

    init(remoteMessage: String, isCancellation: Bool) {
        self.message = remoteMessage
        self.isCancellation = isCancellation
    }
}

/// Remembers the last method used by `MacUserPresenceAuthenticator` so Mac-only audit entries stay truthful.
final class MacAuthMethodRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var method: ApprovalAuthMethod?
    private var preferLocalNext = false

    func reset() {
        lock.withLock { method = nil }
    }

    func markPreferLocalNext() {
        lock.withLock { preferLocalNext = true }
    }

    func consumePreferLocalNext() -> Bool {
        lock.withLock {
            let value = preferLocalNext
            preferLocalNext = false
            return value
        }
    }

    func record(_ value: ApprovalAuthMethod) {
        lock.withLock { method = value }
    }

    var last: ApprovalAuthMethod? {
        lock.withLock { method }
    }
}

/// Bridges the blocking `LAContext` authenticator (and optional iPhone Face ID remote approval)
/// to the async core port without occupying a cooperative thread.
struct MacUserPresenceAuthenticator: UserPresenceAuthenticator {
    let local: any LocalAuthenticator
    let recorder: MacAuthMethodRecorder
    let isScreenLocked: @Sendable () -> Bool
    let remoteApproval: (@Sendable (_ reason: String) async throws -> ApprovalDecision)?

    func authenticate(reason: String) async throws -> ApprovalAuthMethod {
        let preferLocal = recorder.consumePreferLocalNext()
        if !preferLocal, let remoteApproval {
            let decision = try await remoteApproval(reason)
            switch decision {
            case let .approved(method, _, _, _):
                recorder.record(method)
                return method
            case .denied(let detail):
                throw MacAuthError(
                    remoteMessage: "iPhone에서 인증이 거절되었습니다: \(detail ?? "사용자 취소")",
                    isCancellation: true
                )
            case .timedOut:
                throw MacAuthError(
                    remoteMessage: "iPhone Face ID 승인 대기 시간이 초과되었습니다.",
                    isCancellation: false
                )
            case .unavailable:
                // Fall back to local Mac auth when no paired iPhone / CloudKit relay is currently available.
                break
            }
        }

        guard !isScreenLocked() else { throw MacAuthError(screenLocked: ()) }
        let local = self.local
        let method: ApprovalAuthMethod
        do {
            method = try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<ApprovalAuthMethod, Error>) in
                DispatchQueue.global(qos: .userInitiated).async {
                    do {
                        continuation.resume(returning: try local.authenticate(reason: reason))
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
            }
        } catch let error as LocalAuthError {
            throw MacAuthError(error)
        }
        guard !isScreenLocked() else { throw MacAuthError(screenLocked: ()) }
        recorder.record(method)
        return method
    }
}

struct MacSecretClipboard: SecretClipboard {
    let manager: AutoClearingClipboardManager

    /// The Mac manager owns a fixed auto-clear delay (30 s); `clearAfterSeconds` matches the core default.
    func copy(_ secret: String, clearAfterSeconds: Int) {
        manager.copySecret(secret)
    }

    func clear() {
        manager.clearNow()
    }
}

/// Persists `DeviceSettings` in the existing `RemoteSecuritySettings` UserDefaults payload, so upgrades keep
/// user choices and the daemon keeps reading the same shape.
struct MacDeviceSettingsStore: DeviceSettingsStore {
    static let defaultsKey = "io.kc-secret.remote-settings.v3"

    func load() -> DeviceSettings {
        let stored = UserDefaults.standard.data(forKey: Self.defaultsKey)
            .flatMap { try? JSONDecoder().decode(RemoteSecuritySettings.self, from: $0) }
        return Self.deviceSettings(from: stored ?? RemoteSecuritySettings())
    }

    func save(_ settings: DeviceSettings) {
        if let encoded = try? JSONEncoder().encode(Self.remoteSecuritySettings(from: settings)) {
            UserDefaults.standard.set(encoded, forKey: Self.defaultsKey)
        }
    }

    static func deviceSettings(from remote: RemoteSecuritySettings) -> DeviceSettings {
        DeviceSettings(
            cloudKitSyncEnabled: remote.cloudKitSyncEnabled,
            allowRemoteIOSUnlock: remote.allowRemoteIOSUnlock,
            allowWatchHighRiskApprovals: remote.allowWatchHighRiskApprovals,
            allowRemoteSystemPasswordFallback: remote.allowRemoteSystemPasswordFallback,
            standardSessionCacheSeconds: Int(remote.standardSessionCacheTTL),
            allowDesignStudioPairingApprovals: remote.allowDesignStudioPairingApprovals,
            designStudioApproverPin: remote.designStudioApproverPin
        )
    }

    static func remoteSecuritySettings(from settings: DeviceSettings) -> RemoteSecuritySettings {
        RemoteSecuritySettings(
            allowRemoteSystemPasswordFallback: settings.allowRemoteSystemPasswordFallback,
            allowRemoteIOSUnlock: settings.allowRemoteIOSUnlock,
            allowWatchHighRiskApprovals: settings.allowWatchHighRiskApprovals,
            cloudKitSyncEnabled: settings.cloudKitSyncEnabled,
            standardSessionCacheTTL: TimeInterval(settings.standardSessionCacheSeconds),
            allowDesignStudioPairingApprovals: settings.allowDesignStudioPairingApprovals,
            designStudioApproverPin: settings.designStudioApproverPin
        )
    }
}

/// Lets `@Sendable` runtime callbacks (daemon vault mutations) reach the model without a global singleton.
final class MacWeakBox<Object: AnyObject>: @unchecked Sendable {
    weak var object: Object?
}

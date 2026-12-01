import Foundation
import KcSecretProtocol
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif

/// macOS/iOS LocalAuthentication implementation using `LAPolicy.deviceOwnerAuthentication`.
/// Automatically supports Touch ID / Face ID / Apple Watch with OS-managed system password fallback.
public struct SystemLocalAuthenticator: LocalAuthenticator {
    public init() {}

    public func availability() -> LocalAuthAvailability {
        #if canImport(LocalAuthentication)
        let context = LAContext()
        var error: NSError?
        let canEvaluate = context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
        let biometryKind: String
        switch context.biometryType {
        case .touchID:
            biometryKind = "touch_id"
        case .faceID:
            biometryKind = "face_id"
        case .opticID:
            biometryKind = "optic_id"
        case .none:
            biometryKind = "none"
        @unknown default:
            biometryKind = "unknown"
        }
        return LocalAuthAvailability(
            canAuthenticate: canEvaluate,
            biometryKind: biometryKind,
            passcodeFallbackAvailable: canEvaluate,
            unavailableReason: canEvaluate ? nil : error?.localizedDescription
        )
        #else
        return LocalAuthAvailability(
            canAuthenticate: false,
            biometryKind: "none",
            passcodeFallbackAvailable: false,
            unavailableReason: "LocalAuthentication is not available on this platform."
        )
        #endif
    }

    public func authenticate(reason: String) throws -> ApprovalAuthMethod {
        #if canImport(LocalAuthentication)
        let context = LAContext()
        var availabilityError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &availabilityError) else {
            throw LocalAuthError.unavailable(
                availabilityError?.localizedDescription ?? "Device owner authentication is unavailable."
            )
        }

        let hasBiometry = context.biometryType != .none
        let semaphore = DispatchSemaphore(value: 0)
        final class AuthBox: @unchecked Sendable {
            var success = false
            var error: Error?
        }
        let box = AuthBox()

        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, err in
            box.success = ok
            box.error = err
            semaphore.signal()
        }
        semaphore.wait()

        if box.success {
            return hasBiometry ? .localBiometrics : .localPasscode
        }

        if let laError = box.error as? LAError {
            switch laError.code {
            case .userCancel, .systemCancel, .appCancel:
                throw LocalAuthError.cancelled
            case .biometryNotAvailable, .passcodeNotSet:
                throw LocalAuthError.unavailable(laError.localizedDescription)
            default:
                throw LocalAuthError.failed(laError.localizedDescription)
            }
        }
        throw LocalAuthError.failed(box.error?.localizedDescription ?? "Authentication failed.")
        #else
        throw LocalAuthError.unavailable("LocalAuthentication is not available on this platform.")
        #endif
    }
}

import Foundation

/// Default Keychain and Vault service namespace helpers shared across modules.
public enum KcSecretServiceDefaults {
    public static let defaultService = "io.kc-secret.cli"

    public static func resolvedService(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> String {
        if let override = environment["KC_SECRET_SERVICE"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !override.isEmpty {
            return override
        }
        return defaultService
    }
}

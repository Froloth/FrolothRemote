import Foundation
import KcSecretDomain

/// Summary of a v0.1 Legacy Keychain -> v2 Encrypted Vault migration run.
public struct VaultMigrationReport: Equatable, Sendable {
    public let migratedKeys: [String]
    public let skippedExistingKeys: [String]
    public let expiredPurgedKeys: [String]
    public let deletedLegacyKeys: [String]

    public init(
        migratedKeys: [String],
        skippedExistingKeys: [String],
        expiredPurgedKeys: [String],
        deletedLegacyKeys: [String]
    ) {
        self.migratedKeys = migratedKeys
        self.skippedExistingKeys = skippedExistingKeys
        self.expiredPurgedKeys = expiredPurgedKeys
        self.deletedLegacyKeys = deletedLegacyKeys
    }
}

/// Composite `SecretStore` backed primarily by `EncryptedVaultStore` with transparent
/// read fallback to a legacy v0.1.0 `KeychainSecretStore` and explicit migration support.
public final class MigratingSecretStore: SecretStore {
    public let primary: EncryptedVaultStore
    public let legacy: any SecretStore
    private let now: () -> Date

    public init(
        primary: EncryptedVaultStore,
        legacy: any SecretStore,
        now: @escaping () -> Date = { Date() }
    ) {
        self.primary = primary
        self.legacy = legacy
        self.now = now
    }

    /// Builds a migrating store whose legacy side searches every known kc-secret Keychain
    /// service (resolved override, `io.kc-secret.cli`, `dev.oozoofrog.kc-secret`) in order.
    public static func withDefaultLegacyFallback(
        primary: EncryptedVaultStore,
        environment: [String: String] = ProcessInfo.processInfo.environment,
        now: @escaping () -> Date = { Date() }
    ) -> MigratingSecretStore {
        MigratingSecretStore(
            primary: primary,
            legacy: MultiServiceKeychainStore(
                services: KcSecretServiceDefaults.resolvedLegacyServices(environment: environment)
            ),
            now: now
        )
    }

    public func set(name: String, secret: String, policy: SecretPolicy) throws {
        try primary.set(name: name, secret: secret, policy: policy)
    }

    public func set(name: String, secret: String, policy: SecretPolicy, domain: String?, username: String?) throws {
        try primary.set(name: name, secret: secret, policy: policy, domain: domain, username: username)
    }

    public func get(name: String) throws -> String? {
        if let value = try primary.get(name: name) {
            return value
        }
        return try legacy.get(name: name)
    }

    public func metadata(name: String) throws -> SecretMetadata? {
        if let meta = try primary.metadata(name: name) {
            return meta
        }
        return try legacy.metadata(name: name)
    }

    public func list() throws -> [SecretMetadata] {
        let primaryItems = try primary.list()
        let primaryNames = Set(primaryItems.map(\.name))
        let legacyItems = try legacy.list().filter { !primaryNames.contains($0.name) }
        return (primaryItems + legacyItems).sorted { $0.name < $1.name }
    }

    @discardableResult
    public func delete(name: String) throws -> Bool {
        let deletedPrimary = try primary.delete(name: name)
        let deletedLegacy = try legacy.delete(name: name)
        return deletedPrimary || deletedLegacy
    }

    /// Returns metadata for v0.1 legacy Keychain items not yet present in the v2 Vault.
    public func legacyPendingKeys() throws -> [SecretMetadata] {
        let primaryNames = Set(try primary.list().map(\.name))
        return try legacy.list().filter { !primaryNames.contains($0.name) }
    }

    /// Migrates all pending legacy Keychain items into the v2 Encrypted Vault.
    public func migrateFromLegacy(deleteLegacy: Bool = false) throws -> VaultMigrationReport {
        let currentTime = now()
        let primaryNames = Set(try primary.list().map(\.name))
        let legacyItems = try legacy.list()

        var migrated: [String] = []
        var skipped: [String] = []
        var expired: [String] = []
        var deleted: [String] = []

        for item in legacyItems {
            if primaryNames.contains(item.name) {
                skipped.append(item.name)
                if deleteLegacy, try legacy.delete(name: item.name) {
                    deleted.append(item.name)
                }
                continue
            }

            if item.policy.isExpired(asOf: currentTime) {
                _ = try legacy.delete(name: item.name)
                expired.append(item.name)
                continue
            }

            guard let secret = try legacy.get(name: item.name) else {
                continue
            }

            try primary.set(name: item.name, secret: secret, policy: item.policy)
            migrated.append(item.name)

            if deleteLegacy, try legacy.delete(name: item.name) {
                deleted.append(item.name)
            }
        }

        return VaultMigrationReport(
            migratedKeys: migrated,
            skippedExistingKeys: skipped,
            expiredPurgedKeys: expired,
            deletedLegacyKeys: deleted
        )
    }
}

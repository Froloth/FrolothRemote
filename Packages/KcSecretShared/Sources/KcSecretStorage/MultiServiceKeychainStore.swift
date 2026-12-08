import Foundation
import KcSecretDomain

/// Read-through composite over several legacy `SecretStore`s (typically one `KeychainSecretStore`
/// per Keychain service: resolved service, `io.kc-secret.cli`, `dev.oozoofrog.kc-secret`).
///
/// - Reads (`get`, `metadata`) return the first non-nil hit in priority order.
/// - `list()` merges all stores; on a name collision the earlier (higher-priority) store wins.
/// - Writes go to `stores[0]` only; legacy services are never written.
/// - `delete` removes the item from every store so a stale lower-priority copy cannot resurface.
public final class MultiServiceKeychainStore: SecretStore {
    public let stores: [any SecretStore]

    /// - Parameter stores: Priority-ordered stores. An empty array falls back to one
    ///   `KeychainSecretStore` per `KcSecretServiceDefaults.resolvedLegacyServices()`.
    public init(stores: [any SecretStore]) {
        if stores.isEmpty {
            self.stores = KcSecretServiceDefaults.resolvedLegacyServices().map { KeychainSecretStore(service: $0) }
        } else {
            self.stores = stores
        }
    }

    public convenience init(services: [String] = KcSecretServiceDefaults.resolvedLegacyServices()) {
        self.init(stores: services.map { KeychainSecretStore(service: $0) })
    }

    public func set(name: String, secret: String, policy: SecretPolicy) throws {
        try stores[0].set(name: name, secret: secret, policy: policy)
    }

    public func set(name: String, secret: String, policy: SecretPolicy, domain: String?, username: String?) throws {
        try stores[0].set(name: name, secret: secret, policy: policy, domain: domain, username: username)
    }

    public func get(name: String) throws -> String? {
        for store in stores {
            if let value = try store.get(name: name) {
                return value
            }
        }
        return nil
    }

    public func metadata(name: String) throws -> SecretMetadata? {
        for store in stores {
            if let meta = try store.metadata(name: name) {
                return meta
            }
        }
        return nil
    }

    public func list() throws -> [SecretMetadata] {
        var seen = Set<String>()
        var merged: [SecretMetadata] = []
        for store in stores {
            for item in try store.list() where seen.insert(item.name).inserted {
                merged.append(item)
            }
        }
        return merged.sorted { $0.name < $1.name }
    }

    @discardableResult
    public func delete(name: String) throws -> Bool {
        var deletedAny = false
        for store in stores {
            if try store.delete(name: name) {
                deletedAny = true
            }
        }
        return deletedAny
    }
}

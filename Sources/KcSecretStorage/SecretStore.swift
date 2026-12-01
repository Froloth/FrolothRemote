import Foundation
import KcSecretDomain
import Security

public enum SecretStoreError: Error, Equatable, CustomStringConvertible {
    case keychainError(operation: String, status: Int32, message: String)
    case invalidUTF8(name: String)
    case vaultIOError(String)
    case vaultCorrupted(String)
    case cryptoError(String)

    public var description: String {
        switch self {
        case let .keychainError(operation, status, message):
            return "Keychain \(operation) failed (OSStatus \(status)): \(message)"
        case let .invalidUTF8(name):
            return "Stored secret for '\(name)' is not valid UTF-8 data."
        case let .vaultIOError(reason):
            return "Vault storage I/O error: \(reason)"
        case let .vaultCorrupted(reason):
            return "Vault storage appears corrupted: \(reason)"
        case let .cryptoError(reason):
            return "Vault cryptography error: \(reason)"
        }
    }
}

public protocol SecretStore {
    func set(name: String, secret: String, policy: SecretPolicy) throws
    func set(name: String, secret: String, policy: SecretPolicy, domain: String?, username: String?) throws
    func get(name: String) throws -> String?
    func metadata(name: String) throws -> SecretMetadata?
    func list() throws -> [SecretMetadata]
    @discardableResult
    func delete(name: String) throws -> Bool
}

public extension SecretStore {
    func set(name: String, secret: String) throws {
        try set(name: name, secret: secret, policy: .persistent)
    }

    func set(name: String, secret: String, policy: SecretPolicy, domain: String?, username: String?) throws {
        try set(name: name, secret: secret, policy: policy)
    }
}

/// Legacy v0.1.0 macOS/iOS Keychain-backed store (`io.kc-secret.cli`).
/// Kept for backward compatibility and v0.1 -> v2 Vault migration.
public final class KeychainSecretStore: SecretStore {
    public static let defaultService = KcSecretServiceDefaults.defaultService

    public static func resolvedDefaultService(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> String {
        KcSecretServiceDefaults.resolvedService(environment: environment)
    }

    public let service: String

    public init(service: String = KeychainSecretStore.resolvedDefaultService()) {
        self.service = service
    }

    public func set(name: String, secret: String, policy: SecretPolicy) throws {
        let data = Data(secret.utf8)
        let comment = policy.encodeMetadataComment() ?? ""
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: name,
        ]

        var addQuery = baseQuery
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        addQuery[kSecAttrComment as String] = comment

        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecSuccess {
            return
        }

        if addStatus == errSecDuplicateItem {
            let attributesToUpdate: [String: Any] = [
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                kSecAttrComment as String: comment,
            ]
            let updateStatus = SecItemUpdate(
                baseQuery as CFDictionary,
                attributesToUpdate as CFDictionary
            )
            guard updateStatus == errSecSuccess else {
                throw Self.makeError(operation: "update", status: updateStatus)
            }
            return
        }

        throw Self.makeError(operation: "add", status: addStatus)
    }

    public func get(name: String) throws -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: name,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw Self.makeError(operation: "read", status: status)
        }
        guard let data = item as? Data, let value = String(data: data, encoding: .utf8) else {
            throw SecretStoreError.invalidUTF8(name: name)
        }
        return value
    }

    public func metadata(name: String) throws -> SecretMetadata? {
        // Deliberately omits kSecReturnData so metadata lookup never touches secret payloads.
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: name,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw Self.makeError(operation: "metadata lookup", status: status)
        }
        guard let attributes = item as? [String: Any] else {
            return nil
        }
        let account = (attributes[kSecAttrAccount as String] as? String) ?? name
        let modifiedAt = attributes[kSecAttrModificationDate as String] as? Date
        let createdAt = attributes[kSecAttrCreationDate as String] as? Date
        let policy = SecretPolicy.decodeMetadataComment(attributes[kSecAttrComment as String] as? String)

        return SecretMetadata(
            name: account,
            byteCount: nil,
            modifiedAt: modifiedAt,
            createdAt: createdAt,
            policy: policy
        )
    }

    public func list() throws -> [SecretMetadata] {
        // Deliberately omits kSecReturnData so listing keys never touches secret payloads.
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return []
        }
        guard status == errSecSuccess else {
            throw Self.makeError(operation: "list", status: status)
        }
        guard let rawItems = item as? [[String: Any]] else {
            return []
        }

        return rawItems
            .compactMap { attributes -> SecretMetadata? in
                guard let account = attributes[kSecAttrAccount as String] as? String else {
                    return nil
                }
                let policy = SecretPolicy.decodeMetadataComment(
                    attributes[kSecAttrComment as String] as? String
                )
                return SecretMetadata(
                    name: account,
                    byteCount: nil,
                    modifiedAt: attributes[kSecAttrModificationDate as String] as? Date,
                    createdAt: attributes[kSecAttrCreationDate as String] as? Date,
                    policy: policy
                )
            }
            .sorted { $0.name < $1.name }
    }

    @discardableResult
    public func delete(name: String) throws -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: name,
        ]

        let status = SecItemDelete(query as CFDictionary)
        if status == errSecSuccess {
            return true
        }
        if status == errSecItemNotFound {
            return false
        }
        throw Self.makeError(operation: "delete", status: status)
    }

    private static func makeError(operation: String, status: OSStatus) -> SecretStoreError {
        let message = (SecCopyErrorMessageString(status, nil) as String?) ?? "Unknown Keychain error"
        return .keychainError(operation: operation, status: status, message: message)
    }
}

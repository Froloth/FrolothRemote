import CryptoKit
import Foundation
import KcSecretCrypto
import KcSecretDomain
import Security

/// Isolated storage for the 256-bit Vault Master Key.
/// Stored in Keychain under `<service>.vault-master` so normal secret listing never exposes it.
public protocol MasterKeyStore: Sendable {
    func loadMasterKey() throws -> SymmetricKey?
    func loadOrCreateMasterKey() throws -> SymmetricKey
    func hasMasterKey() throws -> Bool
    @discardableResult
    func deleteMasterKey() throws -> Bool
}

public final class KeychainMasterKeyStore: MasterKeyStore, @unchecked Sendable {
    public static let defaultAccount = "vault-master-key-v2"

    public let service: String
    public let account: String
    public let preferDataProtectionKeychain: Bool

    public init(
        service: String = "\(KcSecretServiceDefaults.resolvedService()).vault-master",
        account: String = KeychainMasterKeyStore.defaultAccount,
        preferDataProtectionKeychain: Bool = false
    ) {
        self.service = service
        self.account = account
        self.preferDataProtectionKeychain = preferDataProtectionKeychain
    }

    public func loadMasterKey() throws -> SymmetricKey? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        if preferDataProtectionKeychain {
            query[kSecUseDataProtectionKeychain as String] = true
        }

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        if status == errSecMissingEntitlement, preferDataProtectionKeychain {
            // Graceful fallback for unsigned/ad-hoc CLI builds without keychain-access-groups entitlement.
            query.removeValue(forKey: kSecUseDataProtectionKeychain as String)
            let fallbackStatus = SecItemCopyMatching(query as CFDictionary, &item)
            if fallbackStatus == errSecItemNotFound { return nil }
            guard fallbackStatus == errSecSuccess else {
                throw Self.makeError(operation: "master-key read", status: fallbackStatus)
            }
            guard let data = item as? Data else {
                throw SecretStoreError.cryptoError("Master key data missing from Keychain.")
            }
            return try EnvelopeCrypto.masterKey(from: data)
        }
        guard status == errSecSuccess else {
            throw Self.makeError(operation: "master-key read", status: status)
        }
        guard let data = item as? Data else {
            throw SecretStoreError.cryptoError("Master key data missing from Keychain.")
        }
        return try EnvelopeCrypto.masterKey(from: data)
    }

    public func loadOrCreateMasterKey() throws -> SymmetricKey {
        if let existing = try loadMasterKey() {
            return existing
        }
        let generated = EnvelopeCrypto.generateMasterKey()
        var keyData = EnvelopeCrypto.exportMasterKey(generated)
        defer { MemoryZeroizer.zeroize(&keyData) }

        var addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: keyData,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        if preferDataProtectionKeychain {
            addQuery[kSecUseDataProtectionKeychain as String] = true
        }

        var status = SecItemAdd(addQuery as CFDictionary, nil)
        if status == errSecMissingEntitlement, preferDataProtectionKeychain {
            addQuery.removeValue(forKey: kSecUseDataProtectionKeychain as String)
            status = SecItemAdd(addQuery as CFDictionary, nil)
        }
        if status == errSecDuplicateItem, let existing = try loadMasterKey() {
            return existing
        }
        guard status == errSecSuccess else {
            throw Self.makeError(operation: "master-key create", status: status)
        }
        return generated
    }

    public func hasMasterKey() throws -> Bool {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        if preferDataProtectionKeychain {
            query[kSecUseDataProtectionKeychain as String] = true
        }
        var status = SecItemCopyMatching(query as CFDictionary, nil)
        if status == errSecMissingEntitlement, preferDataProtectionKeychain {
            query.removeValue(forKey: kSecUseDataProtectionKeychain as String)
            status = SecItemCopyMatching(query as CFDictionary, nil)
        }
        if status == errSecSuccess { return true }
        if status == errSecItemNotFound { return false }
        throw Self.makeError(operation: "master-key status", status: status)
    }

    @discardableResult
    public func deleteMasterKey() throws -> Bool {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if preferDataProtectionKeychain {
            query[kSecUseDataProtectionKeychain as String] = true
        }
        var status = SecItemDelete(query as CFDictionary)
        if status == errSecMissingEntitlement, preferDataProtectionKeychain {
            query.removeValue(forKey: kSecUseDataProtectionKeychain as String)
            status = SecItemDelete(query as CFDictionary)
        }
        if status == errSecSuccess { return true }
        if status == errSecItemNotFound { return false }
        throw Self.makeError(operation: "master-key delete", status: status)
    }

    private static func makeError(operation: String, status: OSStatus) -> SecretStoreError {
        let message = (SecCopyErrorMessageString(status, nil) as String?) ?? "Unknown Keychain error"
        return .keychainError(operation: operation, status: status, message: message)
    }
}

/// Thread-safe in-memory master key store for unit tests and ephemeral sessions.
public final class InMemoryMasterKeyStore: MasterKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var keyData: Data?

    public init(initialKey: SymmetricKey? = nil) {
        if let initialKey {
            self.keyData = EnvelopeCrypto.exportMasterKey(initialKey)
        }
    }

    public func loadMasterKey() throws -> SymmetricKey? {
        lock.lock()
        defer { lock.unlock() }
        guard let keyData else { return nil }
        return try EnvelopeCrypto.masterKey(from: keyData)
    }

    public func loadOrCreateMasterKey() throws -> SymmetricKey {
        lock.lock()
        defer { lock.unlock() }
        if let keyData {
            return try EnvelopeCrypto.masterKey(from: keyData)
        }
        let generated = EnvelopeCrypto.generateMasterKey()
        self.keyData = EnvelopeCrypto.exportMasterKey(generated)
        return generated
    }

    public func hasMasterKey() throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return keyData != nil
    }

    @discardableResult
    public func deleteMasterKey() throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        let existed = keyData != nil
        if var existing = keyData {
            MemoryZeroizer.zeroize(&existing)
        }
        keyData = nil
        return existed
    }
}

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

/// Append-only UUID-keyed Master Keyring preventing iCloud Keychain first-launch split-brain.
/// Keys are stored individually under `vault-mk.<keyID>` with `kSecAttrSynchronizable = true`
/// and are never overwritten by concurrent device initialization.
public protocol MasterKeyringStore: MasterKeyStore, Sendable {
    func activeMasterKey() throws -> (id: UUID, key: SymmetricKey)
    func loadMasterKey(id: UUID) throws -> SymmetricKey?
    func allKeyIDs() throws -> [UUID]
    func importMasterKey(id: UUID, key: SymmetricKey) throws
    func evictCachedKeys()
}

public extension MasterKeyringStore {
    func loadMasterKey() throws -> SymmetricKey? {
        guard let first = try allKeyIDs().first else { return nil }
        return try loadMasterKey(id: first)
    }

    func loadOrCreateMasterKey() throws -> SymmetricKey {
        try activeMasterKey().key
    }

    func hasMasterKey() throws -> Bool {
        !(try allKeyIDs()).isEmpty
    }

    @discardableResult
    func deleteMasterKey() throws -> Bool {
        false
    }
}

/// Adapts a legacy single-key `MasterKeyStore` into `MasterKeyringStore` with a fixed deterministic UUID.
public final class LegacyMasterKeyStoreAdapter: MasterKeyringStore, @unchecked Sendable {
    public static let legacyNamespaceID = UUID(uuidString: "00000000-0000-4000-8000-000000000001")!
    private let legacy: any MasterKeyStore

    public init(legacy: any MasterKeyStore) {
        self.legacy = legacy
    }

    public func activeMasterKey() throws -> (id: UUID, key: SymmetricKey) {
        let key = try legacy.loadOrCreateMasterKey()
        return (Self.legacyNamespaceID, key)
    }

    public func loadMasterKey(id: UUID) throws -> SymmetricKey? {
        try legacy.loadMasterKey()
    }

    public func allKeyIDs() throws -> [UUID] {
        (try legacy.hasMasterKey()) ? [Self.legacyNamespaceID] : []
    }

    public func importMasterKey(id: UUID, key: SymmetricKey) throws {}
    public func evictCachedKeys() {}

    public func loadMasterKey() throws -> SymmetricKey? { try legacy.loadMasterKey() }
    public func loadOrCreateMasterKey() throws -> SymmetricKey { try legacy.loadOrCreateMasterKey() }
    public func hasMasterKey() throws -> Bool { try legacy.hasMasterKey() }
    public func deleteMasterKey() throws -> Bool { try legacy.deleteMasterKey() }
}

/// iCloud Keychain + Data Protection Keychain append-only Keyring (`vault-mk.<keyID>`).
public final class KeychainMasterKeyringStore: MasterKeyringStore, @unchecked Sendable {
    public static let activeIDAccount = "active-master-key-id"
    public static let keyAccountPrefix = "vault-mk."

    public static func resolveAccessGroup(bundle: Bundle = .main) -> String? {
        guard let raw = bundle.object(forInfoDictionaryKey: "KCSecretKeychainAccessGroup") as? String else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("$(") else { return nil }
        return trimmed
    }

    public let service: String
    public let accessGroup: String?
    public let synchronizable: Bool
    public let allowLocalOSSFallback: Bool
    private let legacyFallbackStore: (any MasterKeyStore)?

    private let lock = NSLock()
    private var cachedKeys: [UUID: Data] = [:]
    private var cachedActiveID: UUID?

    public convenience init(
        service: String = "\(KcSecretServiceDefaults.resolvedService()).vault-keyring",
        accessGroup: String? = nil,
        synchronizable: Bool = true,
        allowLocalOSSFallback: Bool = true
    ) {
        self.init(
            service: service,
            accessGroup: accessGroup,
            synchronizable: synchronizable,
            allowLocalOSSFallback: allowLocalOSSFallback,
            legacyFallbackStore: KeychainMasterKeyStore(service: Self.deriveLegacyService(from: service))
        )
    }

    public init(
        service: String = "\(KcSecretServiceDefaults.resolvedService()).vault-keyring",
        accessGroup: String? = nil,
        synchronizable: Bool = true,
        allowLocalOSSFallback: Bool = true,
        legacyFallbackStore: (any MasterKeyStore)?
    ) {
        self.service = service
        self.accessGroup = accessGroup
        self.synchronizable = synchronizable
        self.allowLocalOSSFallback = allowLocalOSSFallback
        self.legacyFallbackStore = legacyFallbackStore
    }

    private static func deriveLegacyService(from service: String) -> String {
        let suffix = ".vault-keyring"
        let base = service.hasSuffix(suffix) ? String(service.dropLast(suffix.count)) : service
        return "\(base).vault-master"
    }

    deinit {
        evictCachedKeys()
    }

    public func evictCachedKeys() {
        lock.lock()
        for key in cachedKeys.keys {
            if var data = cachedKeys[key] {
                MemoryZeroizer.zeroize(&data)
            }
        }
        cachedKeys.removeAll()
        cachedActiveID = nil
        lock.unlock()
    }

    public func activeMasterKey() throws -> (id: UUID, key: SymmetricKey) {
        let legacyID = LegacyMasterKeyStoreAdapter.legacyNamespaceID
        if let activeID = try readActiveKeyID(),
           activeID != legacyID,
           let existing = try loadMasterKey(id: activeID) {
            return (activeID, existing)
        }
        for id in try allKeyIDs() where id != legacyID {
            if let existing = try loadMasterKey(id: id) {
                try? writeActiveKeyID(id)
                return (id, existing)
            }
        }
        let newID = UUID()
        let generated = EnvelopeCrypto.generateMasterKey()
        try importMasterKey(id: newID, key: generated)
        try? writeActiveKeyID(newID)
        return (newID, generated)
    }

    public func loadMasterKey(id: UUID) throws -> SymmetricKey? {
        lock.lock()
        if let cached = cachedKeys[id] {
            lock.unlock()
            return try EnvelopeCrypto.masterKey(from: cached)
        }
        lock.unlock()

        let account = "\(Self.keyAccountPrefix)\(id.uuidString)"
        var query = baseKeychainQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = copyMatchingWithFallback(query, result: &item)
        if status == errSecItemNotFound {
            guard id == LegacyMasterKeyStoreAdapter.legacyNamespaceID,
                  let legacyKey = try legacyFallbackStore?.loadMasterKey() else {
                return nil
            }
            lock.withLock { cachedKeys[id] = EnvelopeCrypto.exportMasterKey(legacyKey) }
            try? importMasterKey(id: id, key: legacyKey)
            return legacyKey
        }
        guard status == errSecSuccess else {
            throw Self.makeError(operation: "keyring read", status: status)
        }
        guard var data = item as? Data else {
            throw SecretStoreError.cryptoError("Master key data missing from Keychain.")
        }
        defer { MemoryZeroizer.zeroize(&data) }

        let key = try EnvelopeCrypto.masterKey(from: data)
        lock.lock()
        cachedKeys[id] = data
        lock.unlock()
        return key
    }

    public func allKeyIDs() throws -> [UUID] {
        var query = baseKeychainQuery(account: nil)
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll

        var item: CFTypeRef?
        let status = copyMatchingWithFallback(query, result: &item)
        if status == errSecItemNotFound {
            return []
        }
        guard status == errSecSuccess else {
            throw Self.makeError(operation: "keyring list", status: status)
        }
        guard let rows = item as? [[String: Any]] else {
            return []
        }
        return rows.compactMap { attrs -> UUID? in
            guard let account = attrs[kSecAttrAccount as String] as? String,
                  account.hasPrefix(Self.keyAccountPrefix) else {
                return nil
            }
            return UUID(uuidString: String(account.dropFirst(Self.keyAccountPrefix.count)))
        }
        .sorted { $0.uuidString < $1.uuidString }
    }

    public func importMasterKey(id: UUID, key: SymmetricKey) throws {
        var keyData = EnvelopeCrypto.exportMasterKey(key)
        defer { MemoryZeroizer.zeroize(&keyData) }

        let account = "\(Self.keyAccountPrefix)\(id.uuidString)"
        var addQuery = baseKeychainQuery(account: account)
        addQuery[kSecValueData as String] = keyData
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlocked

        var status = SecItemAdd(addQuery as CFDictionary, nil)
        if shouldFallbackFromMissingEntitlement(status) {
            addQuery = fallbackLocalQuery(from: addQuery)
            status = SecItemAdd(addQuery as CFDictionary, nil)
        }
        // Append-only: never overwrite an existing key entry with the same UUID
        if status == errSecDuplicateItem {
            lock.lock()
            cachedKeys[id] = keyData
            lock.unlock()
            return
        }
        guard status == errSecSuccess else {
            throw Self.makeError(operation: "keyring import", status: status)
        }
        lock.lock()
        cachedKeys[id] = keyData
        lock.unlock()
    }

    private func readActiveKeyID() throws -> UUID? {
        lock.lock()
        if let cachedActiveID {
            lock.unlock()
            return cachedActiveID
        }
        lock.unlock()

        var query = baseKeychainQuery(account: Self.activeIDAccount)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = copyMatchingWithFallback(query, result: &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess,
              let data = item as? Data,
              let raw = String(data: data, encoding: .utf8),
              let id = UUID(uuidString: raw.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            return nil
        }
        lock.lock()
        cachedActiveID = id
        lock.unlock()
        return id
    }

    private func writeActiveKeyID(_ id: UUID) throws {
        let data = Data(id.uuidString.utf8)
        var addQuery = baseKeychainQuery(account: Self.activeIDAccount)
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlocked

        var status = SecItemAdd(addQuery as CFDictionary, nil)
        if shouldFallbackFromMissingEntitlement(status) {
            addQuery = fallbackLocalQuery(from: addQuery)
            status = SecItemAdd(addQuery as CFDictionary, nil)
        }
        if status == errSecDuplicateItem {
            // Preserve first writer if another synced device already created active-master-key-id
            return
        }
        guard status == errSecSuccess else {
            throw Self.makeError(operation: "keyring active-id", status: status)
        }
        lock.lock()
        cachedActiveID = id
        lock.unlock()
    }

    private func baseKeychainQuery(account: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let account {
            query[kSecAttrAccount as String] = account
        }
        if synchronizable {
            query[kSecAttrSynchronizable as String] = true
        }
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    private func fallbackLocalQuery(from query: [String: Any]) -> [String: Any] {
        var copy = query
        copy.removeValue(forKey: kSecUseDataProtectionKeychain as String)
        copy.removeValue(forKey: kSecAttrSynchronizable as String)
        copy.removeValue(forKey: kSecAttrAccessGroup as String)
        if copy[kSecAttrAccessible as String] != nil {
            copy[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }
        return copy
    }

    private func shouldFallbackFromMissingEntitlement(_ status: OSStatus) -> Bool {
        status == errSecMissingEntitlement && allowLocalOSSFallback
    }

    private func copyMatchingWithFallback(_ query: [String: Any], result: inout CFTypeRef?) -> OSStatus {
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if shouldFallbackFromMissingEntitlement(status) || (status == errSecItemNotFound && allowLocalOSSFallback) {
            let fallback = fallbackLocalQuery(from: query)
            return SecItemCopyMatching(fallback as CFDictionary, &result)
        }
        return status
    }

    private static func makeError(operation: String, status: OSStatus) -> SecretStoreError {
        let message = (SecCopyErrorMessageString(status, nil) as String?) ?? "Unknown Keychain error"
        return .keychainError(operation: operation, status: status, message: message)
    }
}

/// Legacy/single-key Keychain Master Key store (`<service>.vault-master`).
public final class KeychainMasterKeyStore: MasterKeyStore, @unchecked Sendable {
    public static let defaultAccount = "vault-master-key-v2"

    public let service: String
    public let account: String
    public let preferDataProtectionKeychain: Bool
    public let accessGroup: String?
    public let allowLocalOSSFallback: Bool

    public init(
        service: String = "\(KcSecretServiceDefaults.resolvedService()).vault-master",
        account: String = KeychainMasterKeyStore.defaultAccount,
        preferDataProtectionKeychain: Bool = false,
        accessGroup: String? = nil,
        allowLocalOSSFallback: Bool = true
    ) {
        self.service = service
        self.account = account
        self.preferDataProtectionKeychain = preferDataProtectionKeychain
        self.accessGroup = accessGroup
        self.allowLocalOSSFallback = allowLocalOSSFallback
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
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        if status == errSecMissingEntitlement, preferDataProtectionKeychain, allowLocalOSSFallback {
            query.removeValue(forKey: kSecUseDataProtectionKeychain as String)
            query.removeValue(forKey: kSecAttrAccessGroup as String)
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
        if let accessGroup {
            addQuery[kSecAttrAccessGroup as String] = accessGroup
        }

        var status = SecItemAdd(addQuery as CFDictionary, nil)
        if status == errSecMissingEntitlement, preferDataProtectionKeychain, allowLocalOSSFallback {
            addQuery.removeValue(forKey: kSecUseDataProtectionKeychain as String)
            addQuery.removeValue(forKey: kSecAttrAccessGroup as String)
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
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        var status = SecItemCopyMatching(query as CFDictionary, nil)
        if status == errSecMissingEntitlement, preferDataProtectionKeychain, allowLocalOSSFallback {
            query.removeValue(forKey: kSecUseDataProtectionKeychain as String)
            query.removeValue(forKey: kSecAttrAccessGroup as String)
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
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        var status = SecItemDelete(query as CFDictionary)
        if status == errSecMissingEntitlement, preferDataProtectionKeychain, allowLocalOSSFallback {
            query.removeValue(forKey: kSecUseDataProtectionKeychain as String)
            query.removeValue(forKey: kSecAttrAccessGroup as String)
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

/// Thread-safe in-memory multi-key `MasterKeyringStore` supporting lock simulation (`setLocked(_:)`)
/// and split-brain-free key merging in tests.
public final class InMemoryMasterKeyringStore: MasterKeyringStore, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [UUID: Data] = [:]
    private var orderedIDs: [UUID] = []
    private var activeID: UUID?
    private var locked: Bool = false

    public init(initialKeyID: UUID? = nil, initialKey: SymmetricKey? = nil) {
        if let initialKey {
            let id = initialKeyID ?? UUID()
            self.keys[id] = EnvelopeCrypto.exportMasterKey(initialKey)
            self.orderedIDs.append(id)
            self.activeID = id
        }
    }

    public func setLocked(_ value: Bool) {
        lock.lock()
        self.locked = value
        lock.unlock()
    }

    public func isLocked() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return locked
    }

    public func evictCachedKeys() {
        // Test keyring simulates lock via `setLocked(true)` without destroying test fixtures.
    }

    public func activeMasterKey() throws -> (id: UUID, key: SymmetricKey) {
        lock.lock()
        defer { lock.unlock() }
        guard !locked else {
            throw SecretStoreError.cryptoError("Keyring is locked (Zero-Key-When-Locked).")
        }
        if let activeID, let data = keys[activeID] {
            return (activeID, try EnvelopeCrypto.masterKey(from: data))
        }
        let newID = UUID()
        let generated = EnvelopeCrypto.generateMasterKey()
        keys[newID] = EnvelopeCrypto.exportMasterKey(generated)
        orderedIDs.append(newID)
        activeID = newID
        return (newID, generated)
    }

    public func loadMasterKey(id: UUID) throws -> SymmetricKey? {
        lock.lock()
        defer { lock.unlock() }
        guard !locked else { return nil }
        guard let data = keys[id] else { return nil }
        return try EnvelopeCrypto.masterKey(from: data)
    }

    public func allKeyIDs() throws -> [UUID] {
        lock.lock()
        defer { lock.unlock() }
        guard !locked else { return [] }
        return orderedIDs
    }

    public func importMasterKey(id: UUID, key: SymmetricKey) throws {
        lock.lock()
        defer { lock.unlock() }
        guard keys[id] == nil else { return } // Append-only: never overwrite
        keys[id] = EnvelopeCrypto.exportMasterKey(key)
        orderedIDs.append(id)
        if activeID == nil {
            activeID = id
        }
    }

    public func merge(from other: InMemoryMasterKeyringStore) throws {
        let otherIDs = try other.allKeyIDs()
        for id in otherIDs {
            if let key = try other.loadMasterKey(id: id) {
                try importMasterKey(id: id, key: key)
            }
        }
    }
}

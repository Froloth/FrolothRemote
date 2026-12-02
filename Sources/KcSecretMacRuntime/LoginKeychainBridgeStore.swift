import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
#if os(macOS)
import LocalAuthentication
import Security
#endif

public struct MacLoginKeychainItemDescriptor: Codable, Equatable, Sendable {
    public let service: String
    public let account: String
    public let itemClass: String
    public let label: String?
    public let modifiedAt: Date?
    public let creationDate: Date?

    public init(
        service: String,
        account: String,
        itemClass: String,
        label: String? = nil,
        modifiedAt: Date? = nil,
        creationDate: Date? = nil
    ) {
        self.service = service
        self.account = account
        self.itemClass = itemClass
        self.label = label
        self.modifiedAt = modifiedAt
        self.creationDate = creationDate
    }
}

public protocol MacLoginKeychainBackend: Sendable {
    /// Reads only item attributes (without requesting secret data) so drift checks never trigger ACL popups.
    func fetchAttributes(service: String, account: String, itemClass: String) throws -> MacLoginKeychainItemDescriptor?
    /// Reads both attributes and raw secret bytes during explicit owner enrollment or drift re-mirror.
    func fetchSecretData(service: String, account: String, itemClass: String) throws -> (descriptor: MacLoginKeychainItemDescriptor, secretData: Data)?
}

public enum LoginKeychainBridgeError: Error, Equatable, CustomStringConvertible {
    case macLocked
    case notAllowlisted(String)
    case itemNotFound(service: String, account: String)
    case unsupportedItemClass(String)
    case backendFailed(OSStatus)

    public var description: String {
        switch self {
        case .macLocked:
            return "Mac screen is locked; login.keychain-db access is refused while locked."
        case let .notAllowlisted(name):
            return "Item '\(name)' is not in the login.keychain-db bridge allowlist."
        case let .itemNotFound(service, account):
            return "login.keychain-db item not found for service=\(service), account=\(account)."
        case let .unsupportedItemClass(cls):
            return "Unsupported keychain item class '\(cls)'. Use 'genp' or 'inet'."
        case let .backendFailed(status):
            return "macOS login.keychain-db lookup failed with OSStatus \(status)."
        }
    }
}

#if os(macOS)
public final class SystemMacLoginKeychainBackend: MacLoginKeychainBackend, @unchecked Sendable {
    public init() {}

    public func fetchAttributes(
        service: String,
        account: String,
        itemClass: String
    ) throws -> MacLoginKeychainItemDescriptor? {
        var query = try baseQuery(service: service, account: account, itemClass: itemClass)
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        query[kSecReturnAttributes as String] = kCFBooleanTrue
        query[kSecReturnData as String] = kCFBooleanFalse

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let attrs = result as? [String: Any] else {
            throw LoginKeychainBridgeError.backendFailed(status)
        }
        return parseDescriptor(attrs: attrs, service: service, account: account, itemClass: itemClass)
    }

    public func fetchSecretData(
        service: String,
        account: String,
        itemClass: String
    ) throws -> (descriptor: MacLoginKeychainItemDescriptor, secretData: Data)? {
        var query = try baseQuery(service: service, account: account, itemClass: itemClass)
        query[kSecReturnAttributes as String] = kCFBooleanTrue
        query[kSecReturnData as String] = kCFBooleanTrue

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess,
              let dict = result as? [String: Any],
              let data = dict[kSecValueData as String] as? Data else {
            throw LoginKeychainBridgeError.backendFailed(status)
        }
        let desc = parseDescriptor(attrs: dict, service: service, account: account, itemClass: itemClass)
        return (desc, data)
    }

    private func baseQuery(service: String, account: String, itemClass: String) throws -> [String: Any] {
        var query: [String: Any] = [
            kSecAttrAccount as String: account,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        switch itemClass.lowercased() {
        case "genp", "generic":
            query[kSecClass as String] = kSecClassGenericPassword
            query[kSecAttrService as String] = service
        case "inet", "internet":
            query[kSecClass as String] = kSecClassInternetPassword
            query[kSecAttrServer as String] = service
        default:
            throw LoginKeychainBridgeError.unsupportedItemClass(itemClass)
        }
        return query
    }

    private func parseDescriptor(
        attrs: [String: Any],
        service: String,
        account: String,
        itemClass: String
    ) -> MacLoginKeychainItemDescriptor {
        MacLoginKeychainItemDescriptor(
            service: service,
            account: account,
            itemClass: itemClass.lowercased() == "inet" ? "inet" : "genp",
            label: attrs[kSecAttrLabel as String] as? String,
            modifiedAt: attrs[kSecAttrModificationDate as String] as? Date,
            creationDate: attrs[kSecAttrCreationDate as String] as? Date
        )
    }
}
#endif

/// Deterministic in-memory login.keychain-db backend for tests (tracks zero-popup attribute lookups vs secret reads).
public final class InMemoryMacLoginKeychainBackend: MacLoginKeychainBackend, @unchecked Sendable {
    public struct StoredItem: Sendable {
        public var descriptor: MacLoginKeychainItemDescriptor
        public var secretData: Data
        public init(descriptor: MacLoginKeychainItemDescriptor, secretData: Data) {
            self.descriptor = descriptor
            self.secretData = secretData
        }
    }

    private let lock = NSLock()
    private var items: [String: StoredItem] = [:]
    public private(set) var attributeLookupCount: Int = 0
    public private(set) var secretReadCount: Int = 0

    public init() {}

    private func key(service: String, account: String, itemClass: String) -> String {
        "\(itemClass.lowercased())::\(service)::\(account)"
    }

    public func putItem(service: String, account: String, itemClass: String = "genp", label: String? = nil, value: String, modifiedAt: Date = Date()) {
        lock.lock()
        defer { lock.unlock() }
        let desc = MacLoginKeychainItemDescriptor(
            service: service,
            account: account,
            itemClass: itemClass.lowercased(),
            label: label,
            modifiedAt: modifiedAt,
            creationDate: modifiedAt
        )
        items[key(service: service, account: account, itemClass: itemClass)] = StoredItem(
            descriptor: desc,
            secretData: Data(value.utf8)
        )
    }

    public func fetchAttributes(service: String, account: String, itemClass: String) throws -> MacLoginKeychainItemDescriptor? {
        lock.lock()
        defer { lock.unlock() }
        attributeLookupCount += 1
        return items[key(service: service, account: account, itemClass: itemClass)]?.descriptor
    }

    public func fetchSecretData(service: String, account: String, itemClass: String) throws -> (descriptor: MacLoginKeychainItemDescriptor, secretData: Data)? {
        lock.lock()
        defer { lock.unlock() }
        secretReadCount += 1
        guard let item = items[key(service: service, account: account, itemClass: itemClass)] else {
            return nil
        }
        return (item.descriptor, item.secretData)
    }
}

public struct LoginKeychainBridgeEntry: Codable, Equatable, Sendable {
    public let id: UUID
    public let vaultKeyName: String
    public let service: String
    public let account: String
    public let itemClass: String
    public var lastObservedModifiedAt: Date?
    public var mirroredAt: Date
    public var driftDetected: Bool

    public init(
        id: UUID = UUID(),
        vaultKeyName: String,
        service: String,
        account: String,
        itemClass: String,
        lastObservedModifiedAt: Date? = nil,
        mirroredAt: Date = Date(),
        driftDetected: Bool = false
    ) {
        self.id = id
        self.vaultKeyName = vaultKeyName
        self.service = service
        self.account = account
        self.itemClass = itemClass
        self.lastObservedModifiedAt = lastObservedModifiedAt
        self.mirroredAt = mirroredAt
        self.driftDetected = driftDetected
    }

    public func toIPCView() -> IPCBridgedItemView {
        IPCBridgedItemView(
            id: id,
            vaultKeyName: vaultKeyName,
            service: service,
            account: account,
            itemClass: itemClass,
            lastObservedModifiedAt: lastObservedModifiedAt,
            mirroredAt: mirroredAt,
            driftDetected: driftDetected
        )
    }
}

/// Manages explicit owner-approved mirroring of `login.keychain-db` items into the E2EE Vault.
/// Strictly refuses keychain queries when the Mac is locked and performs attribute-only drift scans without popups.
public final class LoginKeychainBridgeStore: @unchecked Sendable {
    public let allowlistFileURL: URL
    private let backend: MacLoginKeychainBackend
    private let lock = NSLock()
    private var entries: [LoginKeychainBridgeEntry] = []

    public init(allowlistFileURL: URL, backend: MacLoginKeychainBackend) {
        self.allowlistFileURL = allowlistFileURL
        self.backend = backend
        self.entries = Self.loadFromDisk(allowlistFileURL)
    }

    public static func defaultAllowlistURL() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return appSupport
            .appendingPathComponent("kc-secret", isDirectory: true)
            .appendingPathComponent("login-keychain-bridge.json", isDirectory: false)
    }

    public func list() -> [LoginKeychainBridgeEntry] {
        lock.lock()
        defer { lock.unlock() }
        return entries
    }

    public func isAllowlisted(vaultKeyName: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return entries.contains { $0.vaultKeyName == vaultKeyName }
    }

    @discardableResult
    public func enroll(
        vaultKeyName: String,
        service: String,
        account: String,
        itemClass: String = "genp",
        vaultStore: EncryptedVaultStore,
        isUnlocked: Bool,
        policy: SecretPolicy = .persistent
    ) throws -> LoginKeychainBridgeEntry {
        guard isUnlocked else {
            throw LoginKeychainBridgeError.macLocked
        }
        guard let fetched = try backend.fetchSecretData(service: service, account: account, itemClass: itemClass) else {
            throw LoginKeychainBridgeError.itemNotFound(service: service, account: account)
        }
        var mutableData = fetched.secretData
        defer { MemoryZeroizer.zeroize(&mutableData) }
        guard let value = String(data: mutableData, encoding: .utf8) else {
            throw LoginKeychainBridgeError.backendFailed(errSecDecode)
        }

        let normalizedClass = itemClass.lowercased() == "inet" ? "inet" : "genp"
        let domain = normalizedClass == "inet" ? service : nil
        try vaultStore.putRecord(
            title: fetched.descriptor.label ?? vaultKeyName,
            envKey: vaultKeyName,
            secret: value,
            domain: domain,
            username: account,
            tags: ["login-keychain-bridge", normalizedClass],
            policy: policy,
            origin: .loginKeychainBridge(
                service: service,
                account: account,
                itemClass: normalizedClass,
                lastModified: fetched.descriptor.modifiedAt
            )
        )

        let now = Date()
        let entry = LoginKeychainBridgeEntry(
            vaultKeyName: vaultKeyName,
            service: service,
            account: account,
            itemClass: normalizedClass,
            lastObservedModifiedAt: fetched.descriptor.modifiedAt,
            mirroredAt: now,
            driftDetected: false
        )

        lock.lock()
        entries.removeAll { $0.vaultKeyName == vaultKeyName }
        entries.append(entry)
        try saveLocked()
        lock.unlock()
        return entry
    }

    public func remove(vaultKeyName: String) throws {
        lock.lock()
        let had = entries.contains { $0.vaultKeyName == vaultKeyName }
        entries.removeAll { $0.vaultKeyName == vaultKeyName }
        if had {
            try saveLocked()
        }
        lock.unlock()
        guard had else {
            throw LoginKeychainBridgeError.notAllowlisted(vaultKeyName)
        }
    }

    public func detectAndSyncDrift(
        vaultStore: EncryptedVaultStore,
        isUnlocked: Bool
    ) throws -> IPCBridgeActionResult {
        guard isUnlocked else {
            throw LoginKeychainBridgeError.macLocked
        }

        lock.lock()
        var snapshot = entries
        lock.unlock()

        var driftCount = 0
        var syncedCount = 0

        for idx in snapshot.indices {
            var entry = snapshot[idx]
            guard let attrs = try backend.fetchAttributes(
                service: entry.service,
                account: entry.account,
                itemClass: entry.itemClass
            ) else {
                continue
            }

            let drifted: Bool
            if let observed = attrs.modifiedAt {
                if let previous = entry.lastObservedModifiedAt {
                    drifted = abs(observed.timeIntervalSince(previous)) > 0.5
                } else {
                    drifted = true
                }
            } else {
                drifted = false
            }

            if drifted {
                driftCount += 1
                entry.driftDetected = true
                if let refreshed = try? backend.fetchSecretData(
                    service: entry.service,
                    account: entry.account,
                    itemClass: entry.itemClass
                ) {
                    var refreshedData = refreshed.secretData
                    defer { MemoryZeroizer.zeroize(&refreshedData) }
                    if let strValue = String(data: refreshedData, encoding: .utf8) {
                        try vaultStore.putRecord(
                            title: refreshed.descriptor.label ?? entry.vaultKeyName,
                            envKey: entry.vaultKeyName,
                            secret: strValue,
                            domain: entry.itemClass == "inet" ? entry.service : nil,
                            username: entry.account,
                            tags: ["login-keychain-bridge", entry.itemClass],
                            origin: .loginKeychainBridge(
                                service: entry.service,
                                account: entry.account,
                                itemClass: entry.itemClass,
                                lastModified: refreshed.descriptor.modifiedAt
                            )
                        )
                        entry.lastObservedModifiedAt = refreshed.descriptor.modifiedAt
                        entry.mirroredAt = Date()
                        entry.driftDetected = false
                        syncedCount += 1
                    }
                }
                snapshot[idx] = entry
            }
        }

        lock.lock()
        entries = snapshot
        try saveLocked()
        let views = entries.map { $0.toIPCView() }
        lock.unlock()

        return IPCBridgeActionResult(items: views, syncedCount: syncedCount, driftCount: driftCount)
    }

    private static func loadFromDisk(_ url: URL) -> [LoginKeychainBridgeEntry] {
        guard let data = try? Data(contentsOf: url) else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try? decoder.decode([LoginKeychainBridgeEntry].self, from: data)) ?? []
    }

    private func saveLocked() throws {
        let dir = allowlistFileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(entries)
        try data.write(to: allowlistFileURL, options: [.atomic])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: allowlistFileURL.path)
    }
}

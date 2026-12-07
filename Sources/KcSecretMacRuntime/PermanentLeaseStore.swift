import CryptoKit
import Foundation
import KcSecretDomain
import KcSecretProtocol
#if os(macOS)
import Security
#endif

/// Persisted metadata for an approved permanent (standing) capability lease.
/// Strictly metadata-only: NEVER contains plaintext secret bytes.
public struct PersistedPermanentLease: Codable, Equatable, Sendable {
    public let id: UUID
    public let keys: [String]
    public let allowedActions: [CapabilityActionKind]
    public let holderDigest: String
    public let maxDepth: Int
    public let createdAt: Date
    public let usedCount: Int
    public let callerProcess: String?
    public let reason: String?

    public init(
        id: UUID,
        keys: [String],
        allowedActions: [CapabilityActionKind],
        holderDigest: String,
        maxDepth: Int,
        createdAt: Date,
        usedCount: Int = 0,
        callerProcess: String? = nil,
        reason: String? = nil
    ) {
        self.id = id
        self.keys = keys
        self.allowedActions = allowedActions
        self.holderDigest = holderDigest
        self.maxDepth = maxDepth
        self.createdAt = createdAt
        self.usedCount = usedCount
        self.callerProcess = callerProcess
        self.reason = reason
    }
}

public enum PermanentLeaseStoreError: Error, Equatable, CustomStringConvertible {
    case keychainFailure(OSStatus)
    case missingIntegrityKey
    case unsupportedVersion(Int)
    case corruptedPayload(String)
    case integrityCheckFailed
    case ioFailure(String)

    public var description: String {
        switch self {
        case let .keychainFailure(status):
            return "Permanent lease key storage failed (OSStatus \(status))."
        case .missingIntegrityKey:
            return "Permanent lease store exists on disk but its integrity key is missing; refusing to load."
        case let .unsupportedVersion(version):
            return "Unsupported permanent lease store format version \(version)."
        case let .corruptedPayload(detail):
            return "Corrupted permanent lease store payload: \(detail)"
        case .integrityCheckFailed:
            return "Permanent lease store failed AES-GCM integrity verification (possible tampering)."
        case let .ioFailure(detail):
            return "Failed to read or write permanent lease store: \(detail)"
        }
    }
}

/// Provides the 256-bit local-device symmetric key protecting `permanent-leases.v2.json`.
public protocol PermanentLeaseKeyProvider: Sendable {
    func loadKey() throws -> SymmetricKey?
    func loadOrCreateKey() throws -> SymmetricKey
}

/// Deterministic in-memory key provider for unit tests.
public final class InMemoryPermanentLeaseKeyProvider: PermanentLeaseKeyProvider, @unchecked Sendable {
    private let lock = NSLock()
    private var key: SymmetricKey?

    public init(key: SymmetricKey? = nil) {
        self.key = key
    }

    public func loadKey() throws -> SymmetricKey? {
        lock.lock()
        defer { lock.unlock() }
        return key
    }

    public func loadOrCreateKey() throws -> SymmetricKey {
        lock.lock()
        defer { lock.unlock() }
        if let existing = key { return existing }
        let fresh = SymmetricKey(size: .bits256)
        key = fresh
        return fresh
    }
}

#if os(macOS)
/// Local-device-only Keychain storage for the permanent lease store AEAD key.
/// Never synced to iCloud because capability leases are bound to local binaries and caller lineages.
public final class KeychainPermanentLeaseKeyProvider: PermanentLeaseKeyProvider, @unchecked Sendable {
    public let service: String
    public let account: String
    public let accessGroup: String?
    private let lock = NSLock()

    public init(
        service: String = "\(KcSecretServiceDefaults.resolvedService()).permanent-leases",
        account: String = "lease-store-aead-key-v2",
        accessGroup: String? = nil
    ) {
        self.service = service
        self.account = account
        self.accessGroup = accessGroup
    }

    public func loadKey() throws -> SymmetricKey? {
        lock.lock()
        defer { lock.unlock() }
        if let data = try readKeyData(useDataProtection: true) {
            return SymmetricKey(data: data)
        }
        if let data = try readKeyData(useDataProtection: false) {
            return SymmetricKey(data: data)
        }
        return nil
    }

    public func loadOrCreateKey() throws -> SymmetricKey {
        lock.lock()
        defer { lock.unlock() }
        if let data = try readKeyData(useDataProtection: true) {
            return SymmetricKey(data: data)
        }
        if let data = try readKeyData(useDataProtection: false) {
            return SymmetricKey(data: data)
        }
        let fresh = SymmetricKey(size: .bits256)
        let raw = fresh.withUnsafeBytes { Data($0) }
        do {
            try storeKeyData(raw, useDataProtection: true)
        } catch PermanentLeaseStoreError.keychainFailure(errSecMissingEntitlement) {
            try storeKeyData(raw, useDataProtection: false)
        }
        return fresh
    }

    private func baseQuery(useDataProtection: Bool) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        if useDataProtection {
            query[kSecUseDataProtectionKeychain as String] = kCFBooleanTrue
            if let accessGroup, !accessGroup.isEmpty {
                query[kSecAttrAccessGroup as String] = accessGroup
            }
        }
        return query
    }

    private func readKeyData(useDataProtection: Bool) throws -> Data? {
        var query = baseQuery(useDataProtection: useDataProtection)
        query[kSecReturnData as String] = kCFBooleanTrue
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        if useDataProtection && status == errSecMissingEntitlement { return nil }
        guard status == errSecSuccess, let data = result as? Data, data.count == 32 else {
            throw PermanentLeaseStoreError.keychainFailure(status)
        }
        return data
    }

    private func storeKeyData(_ raw: Data, useDataProtection: Bool) throws {
        var attrs = baseQuery(useDataProtection: useDataProtection)
        attrs[kSecValueData as String] = raw
        attrs[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(attrs as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw PermanentLeaseStoreError.keychainFailure(status)
        }
    }
}
#endif

/// Persistence contract for standing permanent capability leases.
public protocol PermanentLeaseStoring: Sendable {
    func load() throws -> [PersistedPermanentLease]
    func save(_ leases: [PersistedPermanentLease]) throws
}

/// Encrypted and integrity-protected (`AES-256-GCM`) 0600 file store for permanent capability leases.
/// Zero plaintext secret bytes are ever written here. Any tampering fails closed.
public final class EncryptedPermanentLeaseStore: PermanentLeaseStoring, @unchecked Sendable {
    public static let formatVersion = 2
    public static let aadString = "kc-secret:permanent-leases:v2"

    private struct Envelope: Codable {
        let version: Int
        let algorithm: String
        let sealedPayloadBase64: String
    }

    public let fileURL: URL
    private let keyProvider: any PermanentLeaseKeyProvider
    private let lock = NSLock()

    public static func defaultURL() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return appSupport
            .appendingPathComponent("kc-secret", isDirectory: true)
            .appendingPathComponent("permanent-leases.v2.json", isDirectory: false)
    }

    public init(
        fileURL: URL = EncryptedPermanentLeaseStore.defaultURL(),
        keyProvider: any PermanentLeaseKeyProvider
    ) {
        self.fileURL = fileURL
        self.keyProvider = keyProvider
    }

    public func load() throws -> [PersistedPermanentLease] {
        lock.lock()
        defer { lock.unlock() }

        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return []
        }

        let raw: Data
        do {
            raw = try Data(contentsOf: fileURL)
        } catch {
            throw PermanentLeaseStoreError.ioFailure(error.localizedDescription)
        }

        let envelope: Envelope
        do {
            envelope = try JSONDecoder().decode(Envelope.self, from: raw)
        } catch {
            throw PermanentLeaseStoreError.corruptedPayload("Invalid envelope JSON")
        }

        guard envelope.version == Self.formatVersion else {
            throw PermanentLeaseStoreError.unsupportedVersion(envelope.version)
        }
        guard envelope.algorithm == "AES-256-GCM" else {
            throw PermanentLeaseStoreError.corruptedPayload("Unsupported algorithm '\(envelope.algorithm)'")
        }
        guard let combined = Data(base64Encoded: envelope.sealedPayloadBase64) else {
            throw PermanentLeaseStoreError.corruptedPayload("Invalid base64 ciphertext")
        }
        guard let key = try keyProvider.loadKey() else {
            throw PermanentLeaseStoreError.missingIntegrityKey
        }

        let plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(combined: combined)
            plaintext = try AES.GCM.open(box, using: key, authenticating: Data(Self.aadString.utf8))
        } catch {
            throw PermanentLeaseStoreError.integrityCheckFailed
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try decoder.decode([PersistedPermanentLease].self, from: plaintext)
        } catch {
            throw PermanentLeaseStoreError.corruptedPayload("Failed to decode permanent lease records")
        }
    }

    public func save(_ leases: [PersistedPermanentLease]) throws {
        lock.lock()
        defer { lock.unlock() }

        let key = try keyProvider.loadOrCreateKey()

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]

        let plaintext: Data
        do {
            plaintext = try encoder.encode(leases)
        } catch {
            throw PermanentLeaseStoreError.ioFailure("Failed to encode leases: \(error.localizedDescription)")
        }

        let sealedBox: AES.GCM.SealedBox
        do {
            sealedBox = try AES.GCM.seal(plaintext, using: key, authenticating: Data(Self.aadString.utf8))
        } catch {
            throw PermanentLeaseStoreError.ioFailure("AES-GCM seal failed: \(error.localizedDescription)")
        }
        guard let combined = sealedBox.combined else {
            throw PermanentLeaseStoreError.ioFailure("Missing AES-GCM combined representation")
        }

        let envelope = Envelope(
            version: Self.formatVersion,
            algorithm: "AES-256-GCM",
            sealedPayloadBase64: combined.base64EncodedString()
        )
        let envelopeEncoder = JSONEncoder()
        envelopeEncoder.outputFormatting = [.prettyPrinted, .sortedKeys]

        let encodedEnvelope: Data
        do {
            encodedEnvelope = try envelopeEncoder.encode(envelope)
        } catch {
            throw PermanentLeaseStoreError.ioFailure("Failed to encode envelope: \(error.localizedDescription)")
        }

        let dir = fileURL.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(
                at: dir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            try encodedEnvelope.write(to: fileURL, options: [.atomic])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
        } catch {
            throw PermanentLeaseStoreError.ioFailure(error.localizedDescription)
        }
    }
}

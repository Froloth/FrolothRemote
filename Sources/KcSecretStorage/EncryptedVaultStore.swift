import CryptoKit
import Foundation
import KcSecretCrypto
import KcSecretDomain

/// On-disk record stored in the v2 Encrypted Vault.
/// Metadata is stored separately from `encryptedPayload` so listing, searching,
/// and status inspection never decrypt secret values.
public struct EncryptedVaultRecord: Codable, Equatable, Sendable {
    public let metadata: SecretRecordMetadata
    public let encryptedPayload: EncryptedEnvelope

    public init(metadata: SecretRecordMetadata, encryptedPayload: EncryptedEnvelope) {
        self.metadata = metadata
        self.encryptedPayload = encryptedPayload
    }
}

struct EncryptedVaultDocument: Codable, Equatable, Sendable {
    static let currentSchemaVersion = 2

    let schemaVersion: Int
    var records: [EncryptedVaultRecord]

    init(schemaVersion: Int = EncryptedVaultDocument.currentSchemaVersion, records: [EncryptedVaultRecord] = []) {
        self.schemaVersion = schemaVersion
        self.records = records
    }
}

/// Encrypted Vault backed by an atomic 0600 file + Keychain Master Key with per-item AES-256-GCM envelope encryption.
/// Conforms to `SecretStore` for seamless CLI drop-in compatibility while supporting rich v2 metadata.
public final class EncryptedVaultStore: SecretStore, @unchecked Sendable {
    public let vaultURL: URL
    public let masterKeyStore: any MasterKeyStore
    private let now: () -> Date
    private let lock = NSLock()

    /// Count of payload decryptions performed by this instance (used in tests and telemetry
    /// to verify metadata/list/status paths never decrypt secret payloads).
    public private(set) var decryptionCount: Int = 0

    public static func defaultVaultURL(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> URL {
        if let customPath = environment["KC_SECRET_VAULT_PATH"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !customPath.isEmpty {
            return URL(fileURLWithPath: customPath)
        }
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return appSupport
            .appendingPathComponent("kc-secret", isDirectory: true)
            .appendingPathComponent("vault.v2.json", isDirectory: false)
    }

    public init(
        vaultURL: URL = EncryptedVaultStore.defaultVaultURL(),
        masterKeyStore: any MasterKeyStore = KeychainMasterKeyStore(),
        now: @escaping () -> Date = { Date() }
    ) {
        self.vaultURL = vaultURL
        self.masterKeyStore = masterKeyStore
        self.now = now
    }

    // MARK: - Rich Vault API

    @discardableResult
    public func putRecord(
        title: String,
        envKey: String? = nil,
        secret: String,
        domain: String? = nil,
        username: String? = nil,
        tags: [String] = [],
        notes: String? = nil,
        policy: SecretPolicy = .persistent,
        preservingID existingID: UUID? = nil
    ) throws -> SecretRecordMetadata {
        lock.lock()
        defer { lock.unlock() }

        var doc = try loadDocumentLocked()
        let timestamp = now()
        let masterKey = try masterKeyStore.loadOrCreateMasterKey()

        let existingIndex = doc.records.firstIndex { record in
            if let existingID, record.metadata.id == existingID {
                return true
            }
            if let envKey, record.metadata.envKey == envKey {
                return true
            }
            return record.metadata.title == title && record.metadata.envKey == envKey
        }

        let id: UUID
        let createdAt: Date
        let version: Int
        let resolvedDomain: String?
        let resolvedUsername: String?
        if let idx = existingIndex {
            let old = doc.records[idx].metadata
            id = old.id
            createdAt = old.createdAt
            version = old.version + 1
            resolvedDomain = domain ?? old.domain
            resolvedUsername = username ?? old.username
        } else {
            id = existingID ?? UUID()
            createdAt = timestamp
            version = 1
            resolvedDomain = domain
            resolvedUsername = username
        }

        let normalizedDomain = resolvedDomain.flatMap { WebDomainPolicy.normalizeDomain($0, extractFromURL: true) } ?? resolvedDomain

        let metadata = SecretRecordMetadata(
            id: id,
            title: title,
            envKey: envKey,
            domain: normalizedDomain,
            username: resolvedUsername,
            tags: tags,
            notes: notes,
            policy: policy,
            byteCount: secret.utf8.count,
            maskedPreview: maskSecret(secret),
            version: version,
            createdAt: createdAt,
            updatedAt: timestamp
        )

        var plaintext = Data(secret.utf8)
        defer { MemoryZeroizer.zeroize(&plaintext) }

        let aad = Self.makeAAD(for: metadata)
        let envelope: EncryptedEnvelope
        do {
            envelope = try EnvelopeCrypto.seal(plaintext: plaintext, masterKey: masterKey, aad: aad)
        } catch {
            throw SecretStoreError.cryptoError(String(describing: error))
        }

        let record = EncryptedVaultRecord(metadata: metadata, encryptedPayload: envelope)
        if let idx = existingIndex {
            doc.records[idx] = record
        } else {
            doc.records.append(record)
        }

        try saveDocumentLocked(doc)
        return metadata
    }

    public func listRecords() throws -> [SecretRecordMetadata] {
        lock.lock()
        defer { lock.unlock() }
        let doc = try loadDocumentLocked()
        return doc.records
            .map(\.metadata)
            .sorted { $0.primaryLookupName < $1.primaryLookupName }
    }

    public func searchRecords(query: String, tag: String? = nil) throws -> [SecretRecordMetadata] {
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let records = try listRecords()
        return records.filter { meta in
            if let tag, !meta.tags.contains(where: { $0.caseInsensitiveCompare(tag) == .orderedSame }) {
                return false
            }
            guard !needle.isEmpty else { return true }
            if meta.title.lowercased().contains(needle) { return true }
            if let envKey = meta.envKey, envKey.lowercased().contains(needle) { return true }
            if let domain = meta.domain, domain.lowercased().contains(needle) { return true }
            if let username = meta.username, username.lowercased().contains(needle) { return true }
            if meta.tags.contains(where: { $0.lowercased().contains(needle) }) { return true }
            if let notes = meta.notes, notes.lowercased().contains(needle) { return true }
            return false
        }
    }

    public func recordMetadata(forLookupName name: String) throws -> SecretRecordMetadata? {
        lock.lock()
        defer { lock.unlock() }
        let doc = try loadDocumentLocked()
        return doc.records.first { $0.metadata.envKey == name || $0.metadata.title == name }?.metadata
    }

    public func vaultExistsOnDisk() -> Bool {
        FileManager.default.fileExists(atPath: vaultURL.path)
    }

    // MARK: - SecretStore Conformance

    public func set(name: String, secret: String, policy: SecretPolicy) throws {
        _ = try putRecord(title: name, envKey: name, secret: secret, policy: policy)
    }

    public func set(name: String, secret: String, policy: SecretPolicy, domain: String?, username: String?) throws {
        _ = try putRecord(
            title: name,
            envKey: name,
            secret: secret,
            domain: domain,
            username: username,
            policy: policy
        )
    }

    public func get(name: String) throws -> String? {
        lock.lock()
        defer { lock.unlock() }

        let doc = try loadDocumentLocked()
        guard let record = doc.records.first(where: { $0.metadata.envKey == name || $0.metadata.title == name }) else {
            return nil
        }

        guard let masterKey = try masterKeyStore.loadMasterKey() else {
            throw SecretStoreError.cryptoError("Vault master key is missing from Keychain.")
        }

        let aad = Self.makeAAD(for: record.metadata)
        var plaintext: Data
        do {
            plaintext = try EnvelopeCrypto.open(record.encryptedPayload, masterKey: masterKey, aad: aad)
        } catch {
            throw SecretStoreError.cryptoError(String(describing: error))
        }
        defer { MemoryZeroizer.zeroize(&plaintext) }

        decryptionCount += 1
        guard let value = String(data: plaintext, encoding: .utf8) else {
            throw SecretStoreError.invalidUTF8(name: name)
        }
        return value
    }

    public func metadata(name: String) throws -> SecretMetadata? {
        try recordMetadata(forLookupName: name)?.toSecretMetadata()
    }

    public func list() throws -> [SecretMetadata] {
        try listRecords().map { $0.toSecretMetadata() }
    }

    @discardableResult
    public func delete(name: String) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }

        var doc = try loadDocumentLocked()
        let before = doc.records.count
        doc.records.removeAll { $0.metadata.envKey == name || $0.metadata.title == name }
        guard doc.records.count != before else {
            return false
        }
        try saveDocumentLocked(doc)
        return true
    }

    // MARK: - Private Helpers

    static func makeAAD(for metadata: SecretRecordMetadata) -> Data {
        Data("\(metadata.id.uuidString)|\(metadata.version)|\(metadata.envKey ?? metadata.title)".utf8)
    }

    private func loadDocumentLocked() throws -> EncryptedVaultDocument {
        guard FileManager.default.fileExists(atPath: vaultURL.path) else {
            return EncryptedVaultDocument()
        }
        let data: Data
        do {
            data = try Data(contentsOf: vaultURL)
        } catch {
            throw SecretStoreError.vaultIOError("Unable to read vault file: \(error.localizedDescription)")
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            let doc = try decoder.decode(EncryptedVaultDocument.self, from: data)
            guard doc.schemaVersion == EncryptedVaultDocument.currentSchemaVersion else {
                throw SecretStoreError.vaultCorrupted("Unsupported vault schema version \(doc.schemaVersion).")
            }
            return doc
        } catch let error as SecretStoreError {
            throw error
        } catch {
            throw SecretStoreError.vaultCorrupted("Failed to decode vault file: \(error.localizedDescription)")
        }
    }

    private func saveDocumentLocked(_ document: EncryptedVaultDocument) throws {
        let dir = vaultURL.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(
                at: dir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            throw SecretStoreError.vaultIOError("Unable to create vault directory: \(error.localizedDescription)")
        }

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys, .prettyPrinted]
        let data: Data
        do {
            data = try encoder.encode(document)
        } catch {
            throw SecretStoreError.vaultIOError("Unable to encode vault document: \(error.localizedDescription)")
        }

        do {
            try data.write(to: vaultURL, options: [.atomic])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: vaultURL.path)
        } catch {
            throw SecretStoreError.vaultIOError("Unable to persist vault file: \(error.localizedDescription)")
        }
    }
}

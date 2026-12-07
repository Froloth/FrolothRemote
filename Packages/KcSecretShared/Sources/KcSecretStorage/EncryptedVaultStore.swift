import CryptoKit
import Darwin
import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol

@_silgen_name("flock")
private func kcSecretFlock(_ fd: Int32, _ operation: Int32) -> Int32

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

public enum VaultDraftWriteError: LocalizedError {
    case recordChanged
    case missingSecret

    public var errorDescription: String? {
        switch self {
        case .recordChanged: "편집 중에 보관함 항목이 변경되었습니다."
        case .missingSecret: "저장할 비밀 값을 입력하세요."
        }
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

/// Encrypted Vault backed by an atomic 0600 file + Keyring Master Keys with per-item AES-256-GCM envelope encryption.
/// Supports immutable AAD metadata verification, Zero-Key-When-Locked single-item DEK opening,
/// and multi-device E2EE CloudKit sync envelopes.
public final class EncryptedVaultStore: SecretStore, @unchecked Sendable {
    public let vaultURL: URL
    public let masterKeyStore: any MasterKeyStore
    public let keyringStore: any MasterKeyringStore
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
        if let ring = masterKeyStore as? any MasterKeyringStore {
            self.keyringStore = ring
        } else {
            self.keyringStore = LegacyMasterKeyStoreAdapter(legacy: masterKeyStore)
        }
        self.now = now
    }

    public init(
        vaultURL: URL = EncryptedVaultStore.defaultVaultURL(),
        keyringStore: any MasterKeyringStore,
        now: @escaping () -> Date = { Date() }
    ) {
        self.vaultURL = vaultURL
        self.masterKeyStore = keyringStore
        self.keyringStore = keyringStore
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
        origin: SecretRecordOrigin = .vault,
        preservingID existingID: UUID? = nil
    ) throws -> SecretRecordMetadata {
        try putRecord(
            title: title, envKey: envKey, secret: secret, domain: domain, username: username, tags: tags,
            notes: notes, policy: policy, origin: origin, preservingID: existingID, kind: nil
        )
    }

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
        origin: SecretRecordOrigin = .vault,
        preservingID existingID: UUID? = nil,
        kind: VaultItemKind? = nil
    ) throws -> SecretRecordMetadata {
        try writeRecord(
            title: title, envKey: envKey, secret: secret, domain: domain, username: username,
            tags: tags, notes: notes, policy: policy, origin: origin, existingID: existingID, kind: kind
        )
    }

    /// Saves a feature edit only while the metadata used to construct it is still current.
    @discardableResult
    public func saveDraft(
        _ draft: NormalizedSecretDraft,
        replacing existing: SecretRecordMetadata?
    ) throws -> SecretRecordMetadata {
        try writeRecord(
            title: draft.title, envKey: draft.envKey, secret: draft.secret, domain: draft.domain,
            username: draft.username, tags: draft.tags, notes: draft.notes, policy: draft.policy,
            origin: existing?.origin ?? .vault, existingID: existing?.id ?? UUID(), kind: draft.kind,
            draftWrite: true, expected: existing
        )
    }

    private func writeRecord(
        title: String,
        envKey: String?,
        secret proposedSecret: String?,
        domain: String?,
        username: String?,
        tags: [String],
        notes: String?,
        policy: SecretPolicy,
        origin: SecretRecordOrigin,
        existingID: UUID?,
        kind: VaultItemKind?,
        draftWrite: Bool = false,
        expected: SecretRecordMetadata? = nil
    ) throws -> SecretRecordMetadata {
        lock.lock()
        defer { lock.unlock() }
        let writeLock = try acquireVaultWriteLock()
        defer { _ = Darwin.close(writeLock) }

        var doc = try loadDocumentLocked()
        let timestamp = now()

        let exactIndex = existingID.flatMap { id in
            doc.records.firstIndex { !$0.metadata.isDeleted && $0.metadata.id == id }
        }
        let existingIndex = exactIndex ?? (draftWrite ? nil : doc.records.firstIndex { record in
            guard !record.metadata.isDeleted else { return false }
            if let envKey, record.metadata.envKey == envKey { return true }
            return record.metadata.title == title && record.metadata.envKey == envKey
        })

        let existingRecord = existingIndex.map { doc.records[$0] }
        if draftWrite, existingRecord?.metadata != expected {
            throw VaultDraftWriteError.recordChanged
        }

        let secret: String
        if let proposedSecret {
            secret = proposedSecret
        } else if let existingRecord {
            secret = try decryptRecord(existingRecord, named: existingRecord.metadata.primaryLookupName)
        } else {
            throw VaultDraftWriteError.missingSecret
        }
        let (masterKeyID, masterKey) = try keyringStore.activeMasterKey()
        let id: UUID
        let createdAt: Date
        let version: Int
        let lamport: UInt64
        let resolvedDomain: String?
        let resolvedUsername: String?
        let resolvedKind: VaultItemKind?
        if let idx = existingIndex {
            let old = doc.records[idx].metadata
            id = old.id
            createdAt = old.createdAt
            version = old.version + 1
            lamport = max(old.lamportClock + 1, UInt64(version))
            resolvedDomain = draftWrite ? domain : (domain ?? old.domain)
            resolvedUsername = draftWrite ? username : (username ?? old.username)
            resolvedKind = kind ?? old.kind
        } else {
            // Keep the tombstone's ID reserved even if a caller supplies it.
            if let existingID, !doc.records.contains(where: { $0.metadata.id == existingID }) {
                id = existingID
            } else {
                id = UUID()
            }
            createdAt = timestamp
            version = 1
            lamport = 1
            resolvedDomain = domain
            resolvedUsername = username
            resolvedKind = kind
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
            updatedAt: timestamp,
            origin: origin,
            isDeleted: false,
            lamportClock: lamport,
            recordChangeTag: nil,
            kind: resolvedKind
        )

        var plaintext = Data(secret.utf8)
        defer { MemoryZeroizer.zeroize(&plaintext) }

        let aadHeader = ImmutableAADHeader(from: metadata)
        let envelope: EncryptedEnvelope
        do {
            envelope = try EnvelopeCrypto.sealV2(
                plaintext: plaintext,
                masterKey: masterKey,
                masterKeyID: masterKeyID,
                aadHeader: aadHeader
            )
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
            .filter { !$0.isDeleted }
            .sorted { $0.primaryLookupName < $1.primaryLookupName }
    }

    public func searchRecords(query: String, tag: String? = nil) throws -> [SecretRecordMetadata] {
        let query = VaultRecordQuery(text: query, tag: tag)
        return try listRecords().filter(query.matches)
    }

    public func recordMetadata(id: UUID) throws -> SecretRecordMetadata? {
        lock.lock()
        defer { lock.unlock() }
        return try loadDocumentLocked().records.first {
            !$0.metadata.isDeleted && $0.metadata.id == id
        }?.metadata
    }

    public func recordMetadata(forLookupName name: String) throws -> SecretRecordMetadata? {
        lock.lock()
        defer { lock.unlock() }
        let doc = try loadDocumentLocked()
        return doc.records.first {
            !$0.metadata.isDeleted && ($0.metadata.envKey == name || $0.metadata.title == name)
        }?.metadata
    }

    public func vaultExistsOnDisk() -> Bool {
        FileManager.default.fileExists(atPath: vaultURL.path)
    }

    // MARK: - Zero-Key-When-Locked & Sync Helpers

    /// Re-encrypts live records from the legacy master key before syncing the vault.
    public func rewrapLegacyMasterKeyRecordsIfNeeded() throws -> Int {
        lock.lock()
        defer { lock.unlock() }
        let writeLock = try acquireVaultWriteLock()
        defer { _ = Darwin.close(writeLock) }

        var doc = try loadDocumentLocked()
        let legacyID = LegacyMasterKeyStoreAdapter.legacyNamespaceID
        let legacyIndices = doc.records.indices.filter { index in
            let record = doc.records[index]
            let keyID = record.encryptedPayload.masterKeyID
            return !record.metadata.isDeleted && (keyID == nil || keyID == legacyID)
        }
        guard !legacyIndices.isEmpty else { return 0 }

        let (activeID, activeKey) = try keyringStore.activeMasterKey()
        guard activeID != legacyID else { return 0 }
        let timestamp = now()

        for index in legacyIndices {
            let record = doc.records[index]
            try validateMetadataIntegrity(record)
            let existing = record.metadata
            guard existing.version < Int.max, existing.lamportClock < UInt64.max else {
                throw SecretStoreError.vaultCorrupted("Vault record version or Lamport clock cannot be incremented.")
            }

            let legacyKey = try resolveMasterKey(for: record.encryptedPayload)
            var plaintext: Data
            do {
                plaintext = try EnvelopeCrypto.open(
                    record.encryptedPayload,
                    masterKey: legacyKey,
                    aad: Self.makeEffectiveAAD(for: record)
                )
            } catch {
                throw SecretStoreError.cryptoError(String(describing: error))
            }
            defer { MemoryZeroizer.zeroize(&plaintext) }
            decryptionCount += 1

            let metadata = SecretRecordMetadata(
                id: existing.id,
                title: existing.title,
                envKey: existing.envKey,
                domain: existing.domain,
                username: existing.username,
                tags: existing.tags,
                notes: existing.notes,
                policy: existing.policy,
                byteCount: existing.byteCount,
                maskedPreview: existing.maskedPreview,
                version: existing.version + 1,
                createdAt: existing.createdAt,
                updatedAt: timestamp,
                origin: existing.origin,
                isDeleted: existing.isDeleted,
                lamportClock: existing.lamportClock + 1,
                recordChangeTag: existing.recordChangeTag,
                kind: existing.kind
            )
            let payload: EncryptedEnvelope
            do {
                payload = try EnvelopeCrypto.sealV2(
                    plaintext: plaintext,
                    masterKey: activeKey,
                    masterKeyID: activeID,
                    aadHeader: ImmutableAADHeader(from: metadata)
                )
            } catch {
                throw SecretStoreError.cryptoError(String(describing: error))
            }
            doc.records[index] = EncryptedVaultRecord(metadata: metadata, encryptedPayload: payload)
        }

        try saveDocumentLocked(doc)
        return legacyIndices.count
    }

    /// Returns the wrapped DEK metadata for a single item WITHOUT touching any Master Key or decrypting anything.
    public func wrappedDEKDescriptor(forLookupName name: String) throws -> WrappedDEKDescriptor? {
        lock.lock()
        defer { lock.unlock() }
        let doc = try loadDocumentLocked()
        guard let record = doc.records.first(where: {
            !$0.metadata.isDeleted && ($0.metadata.envKey == name || $0.metadata.title == name)
        }) else {
            return nil
        }
        try validateMetadataIntegrity(record)
        return WrappedDEKDescriptor(
            recordID: record.metadata.id,
            lookupName: record.metadata.primaryLookupName,
            masterKeyID: record.encryptedPayload.masterKeyID,
            wrappedDEK: record.encryptedPayload.wrappedDEK,
            aadHeader: record.encryptedPayload.aadHeader
        )
    }

    /// Unwraps ONLY the 32-byte item DEK on an authenticating remote device without decrypting the secret payload.
    public func unwrapDEK(for recordID: UUID, descriptor: WrappedDEKDescriptor? = nil) throws -> Data? {
        let foundRecord = try lock.withLock {
            try loadDocumentLocked().records.first { !$0.metadata.isDeleted && $0.metadata.id == recordID }
        }

        if let record = foundRecord {
            try validateMetadataIntegrity(record)
            let key = try resolveMasterKey(for: record.encryptedPayload)
            let aad = Self.makeEffectiveAAD(for: record)
            return try EnvelopeCrypto.unwrapDEK(record.encryptedPayload, masterKey: key, aad: aad)
        }
        return try descriptor.map(unwrapRequestedDEK)
    }

    /// Opens the exact wrap the requester signed into its approval scope.
    func unwrapRequestedDEK(_ descriptor: WrappedDEKDescriptor) throws -> Data {
        let envelope = EncryptedEnvelope(
            version: descriptor.aadHeader == nil ? EncryptedEnvelope.currentVersion : EncryptedEnvelope.v2Version,
            masterKeyID: descriptor.masterKeyID,
            aadHeader: descriptor.aadHeader,
            wrappedDEK: descriptor.wrappedDEK,
            ciphertext: Data()
        )
        let key = try resolveMasterKey(for: envelope)
        let aad = descriptor.aadHeader?.canonicalBytes()
            ?? Data("\(descriptor.recordID.uuidString)|1|\(descriptor.lookupName)".utf8)
        return try EnvelopeCrypto.unwrapDEK(envelope, masterKey: key, aad: aad)
    }

    /// Opens a single record on a locked Mac using ONLY the 32-byte DEK returned inside an HPKE approval box.
    public func openWithUnwrappedDEK(name: String, dekData: Data) throws -> String? {
        var mutableDEK = dekData
        defer { MemoryZeroizer.zeroize(&mutableDEK) }

        lock.lock()
        defer { lock.unlock() }
        let doc = try loadDocumentLocked()
        guard let record = doc.records.first(where: {
            !$0.metadata.isDeleted && ($0.metadata.envKey == name || $0.metadata.title == name)
        }) else {
            return nil
        }
        try validateMetadataIntegrity(record)

        let aad = Self.makeEffectiveAAD(for: record)
        var plaintext: Data
        do {
            plaintext = try EnvelopeCrypto.openWithDEK(record.encryptedPayload, dekData: mutableDEK, aad: aad)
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

    /// Decrypts a `SyncRecordEnvelope` (including conflict copies created by `VaultSyncConflictResolver`).
    public func openSyncEnvelope(_ envelope: SyncRecordEnvelope) throws -> String? {
        guard let payload = envelope.encryptedPayload else { return nil }
        let key = try resolveMasterKey(for: payload)
        let aad: Data
        if let header = payload.aadHeader {
            aad = header.canonicalBytes()
        } else {
            let sourceID = envelope.conflictSourceRecordID ?? envelope.recordID
            aad = Data("\(sourceID.uuidString)|1".utf8)
        }
        var plaintext = try EnvelopeCrypto.open(payload, masterKey: key, aad: aad)
        defer { MemoryZeroizer.zeroize(&plaintext) }
        decryptionCount += 1
        return String(data: plaintext, encoding: .utf8)
    }

    /// Exports encrypted metadata + encrypted payload sync envelopes (zero plaintext).
    public func exportSyncEnvelopes() throws -> [SyncRecordEnvelope] {
        let doc = try lock.withLock { try loadDocumentLocked() }

        let (masterKeyID, masterKey) = try keyringStore.activeMasterKey()
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]

        return try doc.records.map { record in
            let metaJSON = try encoder.encode(record.metadata)
            let metaHeader = ImmutableAADHeader(
                recordID: record.metadata.id,
                envKey: record.metadata.envKey,
                title: record.metadata.title,
                domain: record.metadata.domain,
                username: record.metadata.username,
                authLevel: record.metadata.policy.authLevel,
                oneTime: record.metadata.policy.oneTime,
                expiresAtEpoch: record.metadata.policy.expiresAt.map { Int64($0.timeIntervalSince1970.rounded()) }
            )
            let encryptedMeta = try EnvelopeCrypto.sealV2(
                plaintext: metaJSON,
                masterKey: masterKey,
                masterKeyID: masterKeyID,
                aadHeader: metaHeader
            )
            return syncEnvelope(for: record, encryptedMetadata: encryptedMeta)
        }
    }

    /// Applies remote E2EE sync envelopes with conflict preservation and zero unauthenticated metadata trust.
    public func applyRemoteEnvelopes(_ remoteEnvelopes: [SyncRecordEnvelope]) throws {
        guard !remoteEnvelopes.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }
        let writeLock = try acquireVaultWriteLock()
        defer { _ = Darwin.close(writeLock) }

        var doc = try loadDocumentLocked()
        var changed = false
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        for remote in remoteEnvelopes {
            guard let encMeta = remote.encryptedMetadata,
                  let encPayload = remote.encryptedPayload else {
                continue
            }
            let metaKey = try resolveMasterKey(for: encMeta)
            let metaAAD = encMeta.aadHeader?.canonicalBytes() ?? Data(remote.recordID.uuidString.utf8)
            var metaBytes = try EnvelopeCrypto.open(encMeta, masterKey: metaKey, aad: metaAAD)
            defer { MemoryZeroizer.zeroize(&metaBytes) }
            let remoteMeta = try decoder.decode(SecretRecordMetadata.self, from: metaBytes)
            guard remoteMeta.id == remote.recordID,
                  remoteMeta.version == remote.version,
                  remoteMeta.lamportClock == remote.lamportClock,
                  remoteMeta.isDeleted == remote.isDeleted else {
                continue
            }

            let incoming = EncryptedVaultRecord(metadata: remoteMeta, encryptedPayload: encPayload)
            if let idx = doc.records.firstIndex(where: { $0.metadata.id == remote.recordID }) {
                let existing = doc.records[idx]
                let remoteEnv = syncEnvelope(for: incoming)
                switch VaultSyncConflictResolver.resolve(local: syncEnvelope(for: existing), remote: remoteEnv) {
                case .keepLocal:
                    continue
                case .acceptRemote:
                    guard existing != incoming else { continue }
                    try validateMetadataIntegrity(incoming)
                    doc.records[idx] = incoming
                    changed = true
                case let .keepWinnerWithConflictCopy(winner, copy):
                    try validateMetadataIntegrity(incoming)
                    let remoteWon = winner == remoteEnv
                    if remoteWon {
                        doc.records[idx] = incoming
                        changed = true
                    }
                    guard !doc.records.contains(where: { $0.metadata.id == copy.recordID }) else { continue }
                    let loser = remoteWon ? existing : incoming
                    let conflict = makeConflictRecord(copy, copying: loser)
                    try validateMetadataIntegrity(conflict)
                    doc.records.append(conflict)
                    changed = true
                }
            } else {
                try validateMetadataIntegrity(incoming)
                doc.records.append(incoming)
                changed = true
            }
        }

        if changed {
            try saveDocumentLocked(doc)
        }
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
        try getActiveRecord(named: name) { $0.envKey == name || $0.title == name }
    }

    public func get(id: UUID) throws -> String? {
        try getActiveRecord(named: id.uuidString) { $0.id == id }
    }

    /// Reads only the version whose policy was authorized by the caller.
    public func get(id: UUID, ifUnchangedFrom expected: SecretRecordMetadata) throws -> String? {
        try getActiveRecord(named: id.uuidString) { $0.id == id && $0 == expected }
    }

    private func getActiveRecord(
        named name: String,
        matching matches: (SecretRecordMetadata) -> Bool
    ) throws -> String? {
        lock.lock()
        defer { lock.unlock() }

        let doc = try loadDocumentLocked()
        guard let record = doc.records.first(where: { !$0.metadata.isDeleted && matches($0.metadata) }) else {
            return nil
        }

        return try decryptRecord(record, named: name)
    }

    private func decryptRecord(_ record: EncryptedVaultRecord, named name: String) throws -> String {
        try validateMetadataIntegrity(record)
        let masterKey = try resolveMasterKey(for: record.encryptedPayload)
        let aad = Self.makeEffectiveAAD(for: record)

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
        try deleteActiveRecords { $0.envKey == name || $0.title == name }
    }

    @discardableResult
    public func delete(id: UUID) throws -> Bool {
        try deleteActiveRecords { $0.id == id }
    }

    /// Atomically tombstones a one-time item only while it is the version that was read.
    @discardableResult
    public func delete(id: UUID, ifUnchangedFrom expected: SecretRecordMetadata) throws -> Bool {
        try deleteActiveRecords { $0.id == id && $0 == expected }
    }

    private func deleteActiveRecords(matching matches: (SecretRecordMetadata) -> Bool) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        let writeLock = try acquireVaultWriteLock()
        defer { _ = Darwin.close(writeLock) }

        var doc = try loadDocumentLocked()
        let matchingIndices = doc.records.indices.filter { index in
            let metadata = doc.records[index].metadata
            return !metadata.isDeleted && matches(metadata)
        }
        guard !matchingIndices.isEmpty else { return false }

        let timestamp = now()
        let (masterKeyID, masterKey) = try keyringStore.activeMasterKey()
        for index in matchingIndices {
            let record = doc.records[index]
            try validateMetadataIntegrity(record)
            let existing = record.metadata
            guard existing.version < Int.max, existing.lamportClock < UInt64.max else {
                throw SecretStoreError.vaultCorrupted("Vault record version or Lamport clock cannot be incremented.")
            }
            let tombstone = SecretRecordMetadata(
                id: existing.id,
                title: existing.title,
                envKey: existing.envKey,
                policy: existing.policy,
                byteCount: 0,
                maskedPreview: "",
                version: existing.version + 1,
                createdAt: existing.createdAt,
                updatedAt: timestamp,
                origin: existing.origin,
                isDeleted: true,
                lamportClock: existing.lamportClock + 1,
                kind: existing.kind
            )
            let payload: EncryptedEnvelope
            do {
                payload = try EnvelopeCrypto.sealV2(
                    plaintext: Data(),
                    masterKey: masterKey,
                    masterKeyID: masterKeyID,
                    aadHeader: ImmutableAADHeader(from: tombstone)
                )
            } catch {
                throw SecretStoreError.cryptoError(String(describing: error))
            }
            doc.records[index] = EncryptedVaultRecord(metadata: tombstone, encryptedPayload: payload)
        }

        try saveDocumentLocked(doc)
        return true
    }

    // MARK: - Private Helpers

    private func syncEnvelope(
        for record: EncryptedVaultRecord,
        encryptedMetadata: EncryptedEnvelope? = nil
    ) -> SyncRecordEnvelope {
        let metadata = record.metadata
        let sourceID = record.encryptedPayload.aadHeader?.recordID
        return SyncRecordEnvelope(
            recordID: metadata.id,
            version: metadata.version,
            lamportClock: metadata.lamportClock,
            updatedAt: metadata.updatedAt,
            isDeleted: metadata.isDeleted,
            conflictSourceRecordID: sourceID == metadata.id ? nil : sourceID,
            encryptedMetadata: encryptedMetadata,
            encryptedPayload: record.encryptedPayload
        )
    }

    private func makeConflictRecord(_ copy: SyncRecordEnvelope, copying loser: EncryptedVaultRecord) -> EncryptedVaultRecord {
        let original = loser.metadata
        let metadata = SecretRecordMetadata(
            id: copy.recordID,
            title: "\(original.title) (충돌 사본)",
            envKey: original.envKey.map { "\($0)_CONFLICT_\(copy.recordID.uuidString.prefix(4))" },
            domain: original.domain,
            username: original.username,
            tags: original.tags,
            notes: original.notes,
            policy: original.policy,
            byteCount: original.byteCount,
            maskedPreview: original.maskedPreview,
            version: copy.version,
            createdAt: original.createdAt,
            updatedAt: copy.updatedAt,
            origin: original.origin,
            isDeleted: copy.isDeleted,
            lamportClock: copy.lamportClock,
            kind: original.kind
        )
        return EncryptedVaultRecord(metadata: metadata, encryptedPayload: loser.encryptedPayload)
    }

    static func makeAAD(for metadata: SecretRecordMetadata) -> Data {
        ImmutableAADHeader(from: metadata).canonicalBytes()
    }

    static func makeEffectiveAAD(for record: EncryptedVaultRecord) -> Data {
        if let header = record.encryptedPayload.aadHeader {
            return header.canonicalBytes()
        }
        return Data("\(record.metadata.id.uuidString)|\(record.metadata.version)|\(record.metadata.envKey ?? record.metadata.title)".utf8)
    }

    private func resolveMasterKey(for envelope: EncryptedEnvelope) throws -> SymmetricKey {
        if let keyID = envelope.masterKeyID {
            if let key = try keyringStore.loadMasterKey(id: keyID) {
                return key
            }
            throw SecretStoreError.cryptoError("Vault master key \(keyID.uuidString) is missing or locked.")
        }
        guard let legacyKey = try keyringStore.loadMasterKey(id: LegacyMasterKeyStoreAdapter.legacyNamespaceID)
            ?? keyringStore.loadMasterKey() else {
            throw SecretStoreError.cryptoError("Vault master key is missing from Keychain.")
        }
        return legacyKey
    }

    /// Prevents unauthenticated plaintext metadata tampering in `vault.v2.json`
    /// (e.g., downgrading `.strict` -> `.standard` or changing `domain` without failing decryption).
    private func validateMetadataIntegrity(_ record: EncryptedVaultRecord) throws {
        guard let header = record.encryptedPayload.aadHeader else {
            return
        }
        let m = record.metadata
        let expected = ImmutableAADHeader(from: m)
        // Conflict copies keep `header.recordID` equal to the original record ID and append " (충돌 사본)" to title.
        let isConflictCopy = m.id != header.recordID && m.title.hasSuffix(" (충돌 사본)")
        if isConflictCopy {
            guard expected.domain == header.domain,
                  expected.username == header.username,
                  expected.authLevel == header.authLevel,
                  expected.oneTime == header.oneTime,
                  expected.expiresAtEpoch == header.expiresAtEpoch else {
                throw SecretStoreError.vaultCorrupted("Vault conflict-copy metadata failed AAD integrity check.")
            }
            return
        }
        guard expected == header else {
            throw SecretStoreError.vaultCorrupted("Vault metadata failed AAD integrity check (possible tampering).")
        }
    }

    /// Read-only callers can use the atomic file snapshot. Writers also hold the sibling file lock.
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

    /// Locks a stable inode through the entire read-modify-write transaction.
    private func acquireVaultWriteLock() throws -> Int32 {
        let directory = vaultURL.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(
                at: directory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            throw SecretStoreError.vaultIOError("Unable to create vault directory: \(error.localizedDescription)")
        }

        let lockURL = vaultURL.appendingPathExtension("lock")
        let fd = Darwin.open(lockURL.path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            let code = errno
            let error = POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO)
            throw SecretStoreError.vaultIOError("Unable to open vault lock file: \(error.localizedDescription)")
        }
        while kcSecretFlock(fd, LOCK_EX) != 0 {
            let code = errno
            if code == EINTR { continue }
            _ = Darwin.close(fd)
            let error = POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO)
            throw SecretStoreError.vaultIOError("Unable to lock vault file: \(error.localizedDescription)")
        }
        return fd
    }

    private func saveDocumentLocked(_ document: EncryptedVaultDocument) throws {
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

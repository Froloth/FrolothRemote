import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol

/// Outcome of resolving a local vs remote encrypted vault record during E2EE sync.
public enum SyncConflictResolution: Equatable, Sendable {
    case keepLocal(SyncRecordEnvelope)
    case acceptRemote(SyncRecordEnvelope)
    case keepWinnerWithConflictCopy(winner: SyncRecordEnvelope, conflictCopy: SyncRecordEnvelope)
}

/// Optimistic version-based conflict resolver for E2EE vault records.
/// Operates exclusively on ciphertext envelopes and version metadata without ever decrypting secrets.
public enum VaultSyncConflictResolver {
    public static func resolve(
        local: SyncRecordEnvelope,
        remote: SyncRecordEnvelope
    ) -> SyncConflictResolution {
        if remote.version > local.version {
            return .acceptRemote(remote)
        }
        if local.version > remote.version {
            return .keepLocal(local)
        }
        // Equal version numbers: if ciphertexts match, no conflict.
        if local.encryptedPayload == remote.encryptedPayload && local.isDeleted == remote.isDeleted {
            return local.updatedAt >= remote.updatedAt ? .keepLocal(local) : .acceptRemote(remote)
        }
        // Divergent concurrent edit at the same version -> preserve both (LWW winner + conflict copy).
        if remote.updatedAt > local.updatedAt {
            let copy = SyncRecordEnvelope(
                recordID: UUID(),
                version: 1,
                updatedAt: local.updatedAt,
                isDeleted: local.isDeleted,
                encryptedMetadata: local.encryptedMetadata,
                encryptedPayload: local.encryptedPayload
            )
            return .keepWinnerWithConflictCopy(winner: remote, conflictCopy: copy)
        } else {
            let copy = SyncRecordEnvelope(
                recordID: UUID(),
                version: 1,
                updatedAt: remote.updatedAt,
                isDeleted: remote.isDeleted,
                encryptedMetadata: remote.encryptedMetadata,
                encryptedPayload: remote.encryptedPayload
            )
            return .keepWinnerWithConflictCopy(winner: local, conflictCopy: copy)
        }
    }
}

/// Transport abstraction over CloudKit Private Database so OSS builds compile without CloudKit entitlements
/// and unit tests can verify E2EE zero-knowledge serialization and conflict resolution offline.
public protocol CloudKitEnvelopeTransport: Sendable {
    func uploadEncryptedBlobs(_ blobs: [UUID: Data]) throws
    func fetchEncryptedBlobs(since: Date?) throws -> [Data]
}

/// Optional CloudKit Private Database E2EE `SyncProvider` (opt-in; disabled by default in free OSS builds).
/// Uploads ONLY `SyncRecordEnvelope` ciphertext blobs — Apple/CloudKit servers never receive plaintext or master keys.
public final class CloudKitSyncProvider: SyncProvider, @unchecked Sendable {
    public let containerIdentifier: String
    public let providerName: String = "cloudkit_private_e2ee"
    private let transport: any CloudKitEnvelopeTransport
    private let lock = NSLock()
    private var enabled: Bool
    private var lastSyncedAt: Date?
    private var pendingCount: Int = 0
    private let now: @Sendable () -> Date

    public init(
        containerIdentifier: String = "iCloud.io.kc-secret.vault",
        isEnabled: Bool = false,
        transport: any CloudKitEnvelopeTransport,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.containerIdentifier = containerIdentifier
        self.enabled = isEnabled
        self.transport = transport
        self.now = now
    }

    public var isEnabled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return enabled
    }

    public func setEnabled(_ value: Bool) {
        lock.lock()
        self.enabled = value
        lock.unlock()
    }

    public func status() -> SyncStatus {
        lock.lock()
        defer { lock.unlock() }
        return SyncStatus(
            providerName: providerName,
            isEnabled: enabled,
            lastSyncedAt: lastSyncedAt,
            pendingOutboundCount: pendingCount
        )
    }

    public func push(envelopes: [SyncRecordEnvelope]) throws {
        guard isEnabled, !envelopes.isEmpty else { return }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]

        var blobs: [UUID: Data] = [:]
        for envelope in envelopes {
            blobs[envelope.recordID] = try encoder.encode(envelope)
        }

        try transport.uploadEncryptedBlobs(blobs)
        lock.lock()
        lastSyncedAt = now()
        pendingCount = 0
        lock.unlock()
    }

    public func pull(since: Date?) throws -> [SyncRecordEnvelope] {
        guard isEnabled else { return [] }
        let rawBlobs = try transport.fetchEncryptedBlobs(since: since)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        let envelopes = try rawBlobs.map { data in
            try decoder.decode(SyncRecordEnvelope.self, from: data)
        }
        lock.lock()
        lastSyncedAt = now()
        lock.unlock()
        return envelopes
    }
}

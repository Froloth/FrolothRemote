import CryptoKit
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
            if local.lamportClock != remote.lamportClock {
                return local.lamportClock > remote.lamportClock ? .keepLocal(local) : .acceptRemote(remote)
            }
            return local.updatedAt >= remote.updatedAt ? .keepLocal(local) : .acceptRemote(remote)
        }

        let remoteWins: Bool
        if local.updatedAt != remote.updatedAt {
            remoteWins = remote.updatedAt > local.updatedAt
        } else if local.encryptedPayload != remote.encryptedPayload {
            remoteWins = payloadOrderKey(local.encryptedPayload)
                .lexicographicallyPrecedes(payloadOrderKey(remote.encryptedPayload)) { lhs, rhs in
                    lhs.lexicographicallyPrecedes(rhs)
                }
        } else {
            remoteWins = remote.isDeleted
        }

        let winner = remoteWins ? remote : local
        let loser = remoteWins ? local : remote
        let sourceID = loser.conflictSourceRecordID ?? loser.recordID
        let clock = max(local.lamportClock, remote.lamportClock)
        let copy = SyncRecordEnvelope(
            recordID: conflictCopyID(sourceID: sourceID, ciphertext: loser.encryptedPayload?.ciphertext),
            version: loser.version,
            lamportClock: clock == .max ? clock : clock + 1,
            updatedAt: loser.updatedAt,
            isDeleted: loser.isDeleted,
            conflictSourceRecordID: sourceID,
            encryptedMetadata: loser.encryptedMetadata,
            encryptedPayload: loser.encryptedPayload
        )
        return .keepWinnerWithConflictCopy(winner: winner, conflictCopy: copy)
    }

    private static func payloadOrderKey(_ payload: EncryptedEnvelope?) -> [Data] {
        guard let payload else { return [] }
        return [
            payload.ciphertext,
            payload.wrappedDEK,
            Data(String(payload.version).utf8),
            Data(payload.algorithm.utf8),
            Data((payload.masterKeyID?.uuidString ?? "").utf8),
            payload.aadHeader?.canonicalBytes() ?? Data(),
        ]
    }

    private static func conflictCopyID(sourceID: UUID, ciphertext: Data?) -> UUID {
        var hasher = SHA256()
        withUnsafeBytes(of: sourceID.uuid) { hasher.update(bufferPointer: $0) }
        hasher.update(data: ciphertext ?? Data())
        var bytes = Array(hasher.finalize().prefix(16))
        bytes[6] = (bytes[6] & 0x0f) | 0x80
        bytes[8] = (bytes[8] & 0x3f) | 0x80
        return UUID(uuid: (
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
        ))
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

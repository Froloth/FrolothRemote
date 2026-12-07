import Foundation
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import Observation

public enum LockState: Equatable, Sendable {
    case locked
    case unlocking
    case unlocked(since: Date)
}

public enum VaultLoadState: Equatable, Sendable {
    case idle
    case loaded
    case failed(String)
}

public enum VaultSessionError: LocalizedError, Equatable {
    case locked
    case superseded
    case recordUnavailable
    case freshAuthenticationRequired
    case remoteUnlockDenied

    public var errorDescription: String? {
        switch self {
        case .locked: "보관함 잠금을 먼저 해제하세요."
        case .superseded: "보관함 잠금 상태가 변경되었습니다."
        case .recordUnavailable: "항목이 만료되었거나 변경되었습니다."
        case .freshAuthenticationRequired: "이번 작업에 새 본인 인증이 필요합니다."
        case .remoteUnlockDenied: "원격 잠금 해제 승인을 받지 못했습니다."
        }
    }
}

@MainActor @Observable
public final class VaultSession {
    public private(set) var lockState: LockState = .locked
    public private(set) var lockGeneration: UInt64 = 0
    public private(set) var records: [SecretRecordMetadata] = []
    public private(set) var loadState: VaultLoadState = .idle
    public var query = VaultRecordQuery()
    public private(set) var lastCopiedRecordID: UUID?
    @ObservationIgnored public var onLockStateChanged: (@MainActor (Bool) -> Void)?

    public var isUnlocked: Bool {
        if case .unlocked = lockState { return true }
        return false
    }

    public var visibleRecords: [SecretRecordMetadata] {
        records.filter(query.matches)
    }

    private let store: EncryptedVaultStore
    private let authenticator: any UserPresenceAuthenticator
    private let clipboard: any SecretClipboard
    private let reauthPolicy: ReauthPolicy
    private let sync: SyncService?
    private let now: @Sendable () -> Date

    public init(
        vault: EncryptedVaultStore,
        authenticator: any UserPresenceAuthenticator,
        clipboard: any SecretClipboard,
        reauthPolicy: ReauthPolicy = .unifiedStandardDirect,
        sync: SyncService? = nil,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.store = vault
        self.authenticator = authenticator
        self.clipboard = clipboard
        self.reauthPolicy = reauthPolicy
        self.sync = sync
        self.now = now
    }

    public func reload() {
        do {
            records = try store.listRecords()
            loadState = .loaded
        } catch {
            loadState = .failed(error.localizedDescription)
        }
    }

    public func unlock(reason: String) async throws {
        try await performUnlock {
            try await AppPresence.authenticate(using: self.authenticator, reason: reason)
        }
    }

    public func unlockRemotely(using requestApproval: @MainActor () async throws -> ApprovalDecision) async throws {
        try await performUnlock {
            guard case let .approved(method, _, _, _) = try await requestApproval(),
                  method != .cachedSession else { throw VaultSessionError.remoteUnlockDenied }
        }
    }

    private func performUnlock(_ authorize: @MainActor () async throws -> Void) async throws {
        guard !isUnlocked else { return }
        lockGeneration &+= 1
        let generation = lockGeneration
        lockState = .unlocking
        defer {
            if lockGeneration == generation, lockState == .unlocking {
                lockState = .locked
            }
        }

        try Task.checkCancellation()
        try await authorize()
        try Task.checkCancellation()
        guard lockGeneration == generation else { throw VaultSessionError.superseded }
        lockState = .unlocked(since: now())
        reload()
        onLockStateChanged?(true)
        if isUnlocked { requestSync(.unlock) }
    }

    public func lock() {
        lockGeneration &+= 1
        lockState = .locked
        clipboard.clear()
        store.keyringStore.evictCachedKeys()
        lastCopiedRecordID = nil
        records = []
        loadState = .idle
        onLockStateChanged?(false)
    }

    @discardableResult
    public func save(_ draft: SecretDraft, preservingID: UUID? = nil) throws -> SecretRecordMetadata {
        guard isUnlocked else { throw VaultSessionError.locked }
        let existing = try preservingID.flatMap { try store.recordMetadata(id: $0) }
        if preservingID != nil, existing == nil { throw VaultSessionError.recordUnavailable }
        let normalized = try draft.normalized(existingPolicy: existing?.policy, now: now())
        let saved = try store.saveDraft(normalized, replacing: existing)
        didWrite()
        return saved
    }

    @discardableResult
    public func delete(id: UUID) throws -> Bool {
        guard isUnlocked else { throw VaultSessionError.locked }
        guard try store.delete(id: id) else { return false }
        didWrite()
        return true
    }

    public func copy(id: UUID, clearAfterSeconds: Int = 30) async throws {
        try await withAuthorizedSecret(id: id, reason: "클립보드에 복사") { secret in
            clipboard.copy(secret, clearAfterSeconds: clearAfterSeconds)
            lastCopiedRecordID = id
        }
    }

    public func reveal(id: UUID) async throws -> String {
        try await withAuthorizedSecret(id: id, reason: "비밀 값 보기") { $0 }
    }

    private func withAuthorizedSecret<Value>(
        id: UUID, reason: String, _ use: (String) -> Value
    ) async throws -> Value {
        let generation = lockGeneration
        guard let record = try store.recordMetadata(id: id), !record.policy.isExpired(asOf: now()) else {
            throw VaultSessionError.recordUnavailable
        }
        if reauthPolicy.requiresReauthentication(for: record, isUnlocked: isUnlocked) {
            try await AppPresence.authenticate(using: authenticator, reason: reason)
        }
        try Task.checkCancellation()
        guard lockGeneration == generation else { throw VaultSessionError.superseded }
        guard !record.policy.isExpired(asOf: now()),
              let secret = try store.get(id: id, ifUnchangedFrom: record) else {
            throw VaultSessionError.recordUnavailable
        }
        if record.policy.oneTime {
            guard try store.delete(id: record.id, ifUnchangedFrom: record) else {
                throw VaultSessionError.recordUnavailable
            }
            didWrite()
        }
        return use(secret)
    }

    private func didWrite() {
        reload()
        requestSync(.localWrite)
    }

    private func requestSync(_ trigger: SyncTrigger) {
        if let sync {
            Task { _ = try? await sync.request(trigger) }
        }
    }
}

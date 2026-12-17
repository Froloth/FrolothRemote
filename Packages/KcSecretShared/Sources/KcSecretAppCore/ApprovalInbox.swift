import Foundation
import KcSecretCrypto
import KcSecretProtocol
import KcSecretStorage
import Observation

public struct ApprovalPresentation: Equatable, Sendable {
    public let request: ApprovalRequest
    public let requesterLabel: String

    public init(request: ApprovalRequest, trustedDevices: [DeviceKeyDescriptor] = []) {
        self.request = request
        if let id = request.requesterDeviceID {
            requesterLabel = trustedDevices.first { $0.deviceID == id }?.deviceName
                ?? "Mac (\(id.uuidString.prefix(8)))"
        } else {
            requesterLabel = "Mac"
        }
    }

    public var actionTitle: String {
        if request.isPermanentLease {
            return "영구 리스 · 만료 없음 · 횟수 제한 없음"
        }
        return request.actionKind?.displayTitle ?? request.action ?? "승인 요청"
    }
    public var systemImage: String {
        if request.isPermanentLease {
            return "infinity.circle.fill"
        }
        return request.actionKind?.systemImage ?? "key.fill"
    }

    public var targetSummary: String {
        let targets: [String?] = [
            request.domain,
            request.keys.isEmpty ? nil : request.keys.joined(separator: ", "),
            request.commandSummary ?? request.reason
        ]
        return targets.compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
    }

    public var allowsSessionApproval: Bool {
        !request.requiresHighAssuranceApproval && request.actionKind != .unlockMacVault
            && request.actionKind != .proxyAuth && request.actionKind != .requestSecretEntry
    }

    public func approvableOn(deviceClass: AppleDeviceClass, settings: DeviceSettings) -> Bool {
        blockReason(deviceClass: deviceClass, settings: settings) == nil
    }

    public func blockReason(deviceClass: AppleDeviceClass, settings: DeviceSettings) -> String? {
        if !request.hasValidProxyAuthScope { return "대리 인증 요청 정보가 일치하지 않습니다." }
        if request.actionKind == .unlockMacVault {
            if !request.allowRemoteUnlock { return "이 요청은 원격 잠금 해제를 허용하지 않습니다." }
            if (deviceClass == .iPhone || deviceClass == .iPad), !settings.allowRemoteIOSUnlock {
                return "이 기기의 원격 잠금 해제가 꺼져 있습니다."
            }
        }
        if request.requiresEphemeralSecretInput {
            if deviceClass == .watch {
                return request.actionKind == .hostGate
                    ? "Mac, iPhone 또는 iPad에서 관리자 암호를 입력해 승인하세요."
                    : "Apple Watch에서는 비밀 값을 입력할 수 없습니다. iPhone, iPad 또는 Mac에서 응답하세요."
            }
            if request.macEphemeralPublicKey == nil {
                return "이 요청에 암호화 수신 공개 키가 없어 안전하게 전달할 수 없습니다."
            }
        }
        if deviceClass == .watch, request.requiresHighAssuranceApproval,
           !(settings.allowWatchHighRiskApprovals && request.allowWatchHighRiskApprovals) {
            return "이 요청을 승인하려면 Mac, iPhone 또는 iPad가 필요합니다."
        }
        return nil
    }
}

public enum InboxItemSubmissionState: Equatable, Sendable {
    case idle
    case submitting
    case waitingRelay
    case failed(String)
}

public struct InboxItem: Identifiable, Equatable, Sendable {
    public let envelope: ApprovalRelayEnvelope
    public let presentation: ApprovalPresentation
    public fileprivate(set) var submissionState: InboxItemSubmissionState
    public var id: UUID { envelope.request.id }
}

@MainActor @Observable
public final class ApprovalInbox {
    public private(set) var items: [InboxItem] = []
    public private(set) var isRefreshing = false
    public private(set) var lastRefreshedAt: Date?
    public private(set) var lastRefreshError: String?

    private nonisolated static let relayBlockingQueue = DispatchQueue(
        label: "io.kc-secret.approval-inbox.cloudkit-bridge",
        qos: .userInitiated,
        attributes: .concurrent
    )
    private static let trustedDevicesRefreshInterval: TimeInterval = 60

    private let identity: DeviceIdentity
    private let policy: RelayInboxPolicy
    private let authenticator: any UserPresenceAuthenticator
    private let responder: ApprovalResponder
    private let selector: RelayTransportSelector
    private let directory: TrustedDeviceDirectory
    private let settings: @MainActor () -> DeviceSettings
    private let companion: (any CompanionLink)?
    private let status: StatusFeed
    private let now: @Sendable () -> Date
    @ObservationIgnored private var trustedDevices: [DeviceKeyDescriptor] = []
    @ObservationIgnored private var lastDevicesRefreshedAt: Date?
    @ObservationIgnored private var settledUntil: [UUID: Date] = [:]
    @ObservationIgnored private var queuedRelayResponses: [UUID: Data] = [:]
    @ObservationIgnored private var snapshotGeneration: UInt64 = 0
    @ObservationIgnored private var activeRefreshTask: Task<Void, Error>?
    @ObservationIgnored private var pendingTrailingRefresh = false

    public init(
        vault: EncryptedVaultStore,
        identity: DeviceIdentity,
        authenticator: any UserPresenceAuthenticator,
        trustedDirectory: TrustedDeviceDirectory,
        transportSelector: RelayTransportSelector,
        settings: @escaping @MainActor () -> DeviceSettings,
        companion: (any CompanionLink)? = nil,
        status: StatusFeed,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.identity = identity
        self.policy = RelayInboxPolicy(localDeviceID: identity.id)
        self.authenticator = authenticator
        self.responder = ApprovalResponder(
            vault: vault, signer: identity.signer, deviceID: identity.id, deviceClass: identity.deviceClass
        )
        self.selector = transportSelector
        self.directory = trustedDirectory
        self.settings = settings
        self.companion = companion
        self.status = status
        self.now = now
    }

    /// Replaces the visible relay snapshot with admitted envelopes from CloudKit or the companion.
    public func receive(_ raws: [Data]) {
        snapshotGeneration &+= 1
        lastRefreshError = nil
        lastRefreshedAt = now()
        applySnapshot(raws)
    }

    /// Adds an unsolicited envelope without replacing the existing relay snapshot.
    public func receivePeerEnvelope(_ raw: Data) {
        applySnapshot([raw], keepingMissing: true)
    }

    /// Coalesces overlapping refreshes so push, foreground, and polling triggers share one
    /// in-flight CloudKit fetch without discarding results or starving Swift's cooperative pool.
    public func refresh(forceTrailing: Bool = false) async throws {
        guard selector.activeTransport() != nil else {
            lastRefreshError = nil
            return
        }
        if let activeRefreshTask {
            if forceTrailing { pendingTrailingRefresh = true }
            return try await activeRefreshTask.value
        }

        let task = Task<Void, Error> { @MainActor [weak self] in
            guard let self else { return }
            self.isRefreshing = true
            defer {
                self.activeRefreshTask = nil
                self.pendingTrailingRefresh = false
                self.isRefreshing = false
            }

            repeat {
                self.pendingTrailingRefresh = false
                guard let transport = self.selector.activeTransport() else {
                    self.lastRefreshError = nil
                    return
                }
                let generation = self.snapshotGeneration
                let unresolved = self.items.filter { $0.submissionState != .idle }
                do {
                    let (raws, confirmed) = try await Self.fetchSnapshot(from: transport, tracking: unresolved)
                    try Task.checkCancellation()
                    guard self.selector.isCloudKitEnabled else { return }
                    if generation == self.snapshotGeneration {
                        for item in confirmed { self.settle(item.envelope) }
                        self.applySnapshot(raws)
                    }
                    self.lastRefreshError = nil
                    self.lastRefreshedAt = self.now()

                    // Best-effort device-name refresh: cached for 60s and never blocks or discards pending approvals.
                    let shouldRefreshDevices = self.trustedDevices.isEmpty
                        || self.lastDevicesRefreshedAt.map {
                            self.now().timeIntervalSince($0) >= Self.trustedDevicesRefreshInterval
                        } ?? true
                    if shouldRefreshDevices, self.selector.isCloudKitEnabled {
                        let localID = self.identity.id
                        let directory = self.directory
                        if let devices = try? await Self.fetchTrustedDevices(
                            directory: directory, excluding: localID, via: transport
                        ) {
                            self.trustedDevices = devices
                            self.lastDevicesRefreshedAt = self.now()
                            if generation == self.snapshotGeneration, self.selector.isCloudKitEnabled {
                                self.applySnapshot(raws)
                            }
                        }
                    }
                } catch is CancellationError {
                    throw CancellationError()
                } catch {
                    self.lastRefreshError = StatusFeed.redact(error.localizedDescription)
                    throw error
                }
            } while self.pendingTrailingRefresh && !Task.isCancelled && self.selector.isCloudKitEnabled
        }
        activeRefreshTask = task
        return try await task.value
    }

    private nonisolated static func fetchSnapshot(
        from transport: any CloudKitApprovalRelayTransport, tracking unresolved: [InboxItem]
    ) async throws -> ([Data], [InboxItem]) {
        try await withCheckedThrowingContinuation { continuation in
            relayBlockingQueue.async {
                do {
                    let raws = try transport.fetchPendingApprovalRequests(since: nil)
                    let confirmed = try unresolved.filter { try transport.fetchApprovalResponse(requestID: $0.id) != nil }
                    continuation.resume(returning: (raws, confirmed))
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private nonisolated static func fetchTrustedDevices(
        directory: TrustedDeviceDirectory,
        excluding localDeviceID: UUID,
        via transport: any CloudKitApprovalRelayTransport
    ) async throws -> [DeviceKeyDescriptor] {
        // Offload the blocking CloudKit fetch off Swift's cooperative pool, then filter locally.
        let allDevices: [DeviceKeyDescriptor] = try await withCheckedThrowingContinuation { continuation in
            relayBlockingQueue.async {
                do {
                    continuation.resume(returning: try transport.fetchTrustedDevices())
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
        _ = directory
        return allDevices.filter { $0.deviceID != localDeviceID }
    }

    private func applySnapshot(_ raws: [Data], keepingMissing: Bool = false) {
        let now = now()
        settledUntil = settledUntil.filter { $0.value > now }
        let previous = Dictionary(uniqueKeysWithValues: items.map { ($0.id, $0) })
        var unique: [UUID: InboxItem] = [:]
        for envelope in ApprovalRelayCodec.decodeAdmitted(raws, policy: policy, now: now) {
            let id = envelope.request.id
            guard settledUntil[id] == nil, unique[id] == nil else { continue }
            let old = previous[id]
            unique[id] = InboxItem(
                envelope: envelope,
                presentation: ApprovalPresentation(request: envelope.request, trustedDevices: trustedDevices),
                submissionState: old.map { Self.sameRequest($0.envelope, envelope) } == true
                    ? old?.submissionState ?? .idle : .idle
            )
        }
        for item in items where unique[item.id] == nil && settledUntil[item.id] == nil {
            guard (keepingMissing || item.submissionState != .idle), policy.admits(item.envelope, now: now) else {
                continue
            }
            unique[item.id] = item
        }
        queuedRelayResponses = queuedRelayResponses.filter { unique[$0.key]?.submissionState == .waitingRelay }
        items = unique.values.sorted {
            if $0.envelope.request.createdAt == $1.envelope.request.createdAt { return $0.id.uuidString < $1.id.uuidString }
            return $0.envelope.request.createdAt > $1.envelope.request.createdAt
        }
    }

    @discardableResult
    public func respond(id: UUID, action: RemoteApprovalAction, secret: String? = nil) async -> Bool {
        guard let item = items.first(where: { $0.id == id }),
              item.submissionState != .submitting, item.submissionState != .waitingRelay else { return false }
        setState(.submitting, for: item.envelope)
        do {
            try validate(item, action: action)
            try await AppPresence.authenticate(using: authenticator, reason: item.envelope.request.displayReason)
            guard isSubmitting(item.envelope) else { return false }
            try validate(item, action: action)
            let data = try await makeResponse(for: item.envelope, action: action, secret: secret)
            try Task.checkCancellation()
            guard isSubmitting(item.envelope) else { return false }
            try validate(item, action: action)
            return await deliver(data, for: item.envelope)
        } catch is CancellationError {
            setState(.idle, for: item.envelope)
            return false
        } catch {
            setFailure(error.localizedDescription, for: item.envelope)
            return false
        }
    }

    private func validate(_ item: InboxItem, action: RemoteApprovalAction) throws {
        guard policy.admits(item.envelope, now: now()) else { throw InboxError.blocked("요청이 만료되었거나 유효하지 않습니다.") }
        if action != .deny,
           let block = item.presentation.blockReason(deviceClass: identity.deviceClass, settings: settings()) {
            throw InboxError.blocked(block)
        }
        if action == .approveForSession, !item.presentation.allowsSessionApproval {
            throw InboxError.blocked("이 요청에서는 세션 승인을 사용할 수 없습니다.")
        }
        if item.envelope.request.requiresEphemeralSecretInput {
            if action != .deny && action != .submitSecret {
                throw InboxError.blocked("이 요청은 암호화 값을 입력해 응답해야 합니다.")
            }
        } else if action == .submitSecret {
            throw InboxError.blocked("이 요청에서는 비밀 값을 전송할 수 없습니다.")
        }
    }

    private nonisolated func makeResponse(
        for envelope: ApprovalRelayEnvelope, action: RemoteApprovalAction, secret: String?
    ) async throws -> Data {
        let box: E2EESealedBox?
        if action == .submitSecret {
            guard var secret, !secret.isEmpty, let recipient = envelope.request.macEphemeralPublicKey else {
                throw InboxError.blocked("비밀 값과 수신 기기의 공개 키가 필요합니다.")
            }
            if envelope.request.isDesignStudioPairingConsent {
                guard let number = DesignStudioPairingConsent.normalize(secret) else {
                    throw InboxError.blocked("확인 숫자 6자리를 입력하세요.")
                }
                secret = number
            }
            box = try EphemeralSecretHandoffCodec.seal(
                secret: secret,
                recipientPublicKeyData: recipient,
                requestID: envelope.request.id
            )
        } else {
            box = nil
        }
        return try responder.makeResponse(for: envelope, action: action, encryptedSecret: box, now: now())
    }

    private func deliver(_ data: Data, for envelope: ApprovalRelayEnvelope) async -> Bool {
        do {
            guard let transport = selector.activeTransport() else {
                throw InboxError.blocked("CloudKit 연결을 사용할 수 없습니다.")
            }
            let commit = try await commit(data, requestID: envelope.request.id, via: transport)
            settle(envelope)
            switch commit {
            case .committed:
                status.post(.success, "승인 요청에 응답했습니다.")
                return true
            case .alreadyAnswered:
                status.post(.info, "다른 기기에서 먼저 응답했습니다.")
                return false
            }
        } catch {
            guard isSubmitting(envelope) else { return false }
            guard !Task.isCancelled else {
                setState(.idle, for: envelope)
                return false
            }
            if identity.deviceClass == .watch, let companion, policy.admits(envelope, now: now()) {
                if companion.send(.approvalResponse(requestID: envelope.request.id, responseData: data, needsRelay: true)) {
                    queuedRelayResponses[envelope.request.id] = data
                    setState(.waitingRelay, for: envelope)
                } else {
                    setFailure("iPhone에 응답을 전달하지 못했습니다.", for: envelope)
                }
            } else {
                setFailure(error.localizedDescription, for: envelope)
            }
            return false
        }
    }

    nonisolated func commit(
        _ data: Data, requestID: UUID, via transport: any CloudKitApprovalRelayTransport
    ) async throws -> ResponderCommit {
        let responder = self.responder
        return try await withCheckedThrowingContinuation { continuation in
            Self.relayBlockingQueue.async {
                do {
                    continuation.resume(returning: try responder.commit(data, requestID: requestID, via: transport))
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    func settle(_ envelope: ApprovalRelayEnvelope) {
        settledUntil[envelope.request.id] = envelope.request.expiresAt
        queuedRelayResponses.removeValue(forKey: envelope.request.id)
        items.removeAll { $0.id == envelope.request.id }
    }

    func acknowledgeCompanionResponse(requestID: UUID, data: Data) {
        guard queuedRelayResponses[requestID] == data,
              let item = items.first(where: { $0.id == requestID }), item.submissionState == .waitingRelay else { return }
        settle(item.envelope)
        status.post(.success, "iPhone에서 응답을 전달했습니다.")
    }

    private func isSubmitting(_ envelope: ApprovalRelayEnvelope) -> Bool {
        items.contains { Self.sameRequest($0.envelope, envelope) && $0.submissionState == .submitting }
    }

    private func setState(_ state: InboxItemSubmissionState, for envelope: ApprovalRelayEnvelope) {
        guard let index = items.firstIndex(where: { Self.sameRequest($0.envelope, envelope) }) else { return }
        items[index].submissionState = state
    }

    private func setFailure(_ message: String, for envelope: ApprovalRelayEnvelope) {
        setState(.failed(StatusFeed.redact(message)), for: envelope)
    }

    private static func sameRequest(_ lhs: ApprovalRelayEnvelope, _ rhs: ApprovalRelayEnvelope) -> Bool {
        lhs.request == rhs.request && lhs.challengeNonce == rhs.challengeNonce
    }
}

private enum InboxError: LocalizedError {
    case blocked(String)

    var errorDescription: String? {
        switch self { case .blocked(let message): message }
    }
}
